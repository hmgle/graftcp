# Architecture and Technical Details

**English** | [简体中文](./architecture.zh-CN.md) | [Back to README](../README.md)

This document explains how `graftcp` intercepts TCP, DNS, and UDP traffic in Linux user space, along with proxy selection semantics, kernel interactions, and known edge cases.

## Overview

`graftcp` runs as a single process that combines:

- A `ptrace(2)` syscall tracer (accelerated by seccomp-BPF on supported kernels)
- An embedded local proxy forwarding intercepted traffic over SOCKS5, HTTP CONNECT, or direct connections

Because interception happens at the Linux syscall boundary rather than via `LD_PRELOAD`, `graftcp` works with dynamically linked and statically linked binaries alike (including Go and Rust executables).

## How Traffic Interception Works

### TCP

1. `graftcp` starts an embedded local TCP listener and traces the target command with `ptrace(2)`.
2. When the tracee invokes `connect(2)`, `graftcp` checks local-address filtering and `--blackip-file` / `--whiteip-file` rules.
3. For redirected connections, `graftcp` records the original destination IP and port in an in-process route table and allocates a unique loopback token IP from `127.0.0.0/8`.
4. The tracee's destination `sockaddr` is rewritten to `<token-ip>:<local-listener-port>`.
5. When the embedded listener calls `accept()`, it reads the token IP from `LocalAddr()`, looks up the original destination in the route table, and dials it via the configured SOCKS5, HTTP proxy, or direct path.
6. After `connect(2)` returns, `graftcp` restores the tracee's original `sockaddr` buffer on a best-effort basis.

For IPv6 TCP `connect(2)`, `graftcp` rewrites the destination to an IPv4-mapped loopback address (`::ffff:127.x.y.z`) so the same token registry can be reused.

Loopback-token registrations are reclaimed when the connection is accepted or during idle cleanup, rather than on every failed or abandoned `connect(2)`.

### DNS (`--enable-dns`)

DNS proxying is disabled by default. When enabled:

1. `graftcp` starts an embedded UDP DNS listener on `127.0.0.1` and binds an independent `[::1]` listener when IPv6 loopback is available (falling back to `::ffff:127.0.0.1` on the IPv4 DNS port otherwise).
2. UDP destinations on port `53` in `connect()`, `sendto()`, `sendmsg()`, and `sendmmsg()` are rewritten to that embedded DNS listener.
3. Each DNS query payload is forwarded to `--dns-server` (default `1.1.1.1:53`) over **DNS-over-TCP** using the same proxy selection path as TCP traffic.

Important DNS details:

- **Precedence over IP and local filters**: UDP/53 rewrites apply before local-address filtering (`--ignore-local`) and before `--blackip-file` / `--whiteip-file` checks, so local stub resolvers such as `127.0.0.53:53` are redirected as well.
- **Precedence over generic UDP**: When both `--enable-dns` and `--enable-udp` are enabled, UDP/53 always uses the DNS-over-TCP proxy.
- **Preserved `sockaddr` buffer**: Unlike TCP and generic UDP, DNS `sockaddr` rewrites are intentionally left in place after the syscall returns so resolvers such as musl—which validate replies against the send-side `sockaddr` buffer—continue to recognize the embedded DNS proxy as the expected peer.

### Generic UDP (`--enable-udp`)

Generic UDP proxying is disabled by default. When enabled:

1. `graftcp` starts a separate embedded UDP listener.
2. UDP targets in `connect()`, `sendto()`, `sendmsg()`, and `sendmmsg()` are rewritten to loopback token endpoints.
3. The embedded UDP listener maps each token back to the original destination and forwards datagrams through **SOCKS5 UDP ASSOCIATE** when SOCKS5 is selected, or direct UDP in `direct` mode and fallback cases.

Important UDP caveats:

- **Mapping retention for connected / corked sockets**: Generic UDP mappings that the kernel may retain after a successful `connect()` or corked send stay allocated until `graftcp` exits, even after the socket closes. Once `graftcp` observes `UDP_CORK` being enabled on a socket, it retains mappings from subsequent sends on that socket even after corking is disabled. A short `sendmmsg()` result can hide a send whose `msg_len` writeback failed, so a corked batch can retain one additional mapping. Long-running processes contacting many distinct IP:port endpoints this way can accumulate mappings because idle cleanup only scans transient routes.
- **Peer address transparency**: Syscall address buffers are restored after `connect()` / `sendto()` / `sendmsg()` / `sendmmsg()` returns on a best-effort basis, but clients that require `recvfrom()` to report the original remote address may not see full transparency.
- **IPv6 mapped-token limit**: A UDP socket connected to an IPv4-mapped loopback token can only send to IPv4 destinations, including within a `sendmmsg()` batch.

## IP Forwarding Semantics and Upstream Routing

Because `graftcp` intercepts traffic at the socket syscall layer, name resolution has already occurred inside the traced process before `connect(2)` runs. Consequently:

- `graftcp` always sends an **IP destination** (`ip:port`), never a hostname, to the upstream SOCKS5 or HTTP proxy.
- With `--enable-dns`, `graftcp` intercepts UDP/53 queries and forwards them over DNS-over-TCP to `--dns-server` using the configured proxy selection path. The tracee receives whatever addresses the upstream resolver returns, and `graftcp` does not rewrite subsequent proxy targets back into hostnames.
- Upstream rule-based proxies (such as Clash/mihomo or sing-box) will not match domain rules directly from the SOCKS5/HTTP target address. They either rely on protocol sniffing (TLS SNI / HTTP `Host`) or fall back to IP/GeoIP rules.

See [FAQ and Troubleshooting](./faq.md#using-graftcp-with-rule-based-proxies-and-tun-fake-ip) for practical guidance when running `graftcp` alongside TUN Fake-IP or rule-based proxies.

## Proxy Selection and Endpoint Rules

`--select_proxy_mode` controls how upstream connections are dialed (unconfigured proxies are skipped):

| Mode | TCP & DNS-over-TCP | Generic UDP (`--enable-udp`) |
| :--- | :--- | :--- |
| `auto` (default) | SOCKS5 → HTTP → direct | SOCKS5 → direct |
| `random` | Randomly pick one configured proxy (SOCKS5 or HTTP; no fallback on dial error) | SOCKS5 → direct |
| `only_socks5` | SOCKS5 only | SOCKS5 only |
| `only_http_proxy` | HTTP only | Rejected (HTTP CONNECT does not support UDP) |
| `direct` | Direct only | Direct only |

> **Note on `auto` fallback**: In `auto` mode, if every configured proxy fails to dial, TCP, DNS-over-TCP, and generic UDP connections fall back to **direct** connections. If traffic must never bypass the proxy, use `--select_proxy_mode only_socks5` or `only_http_proxy`.

Additional endpoint rules:

- **Implicit SOCKS5 fallback**: When neither `--socks5` nor `--http_proxy` is configured and `--select_proxy_mode` is not `direct`, `graftcp` defaults to SOCKS5 `127.0.0.1:1080`. Configuring any proxy or choosing `direct` disables this default, so `--http_proxy` alone never dials SOCKS5 and `direct` mode never resolves proxy hostnames.
- **SOCKS5 Unix sockets**: `--socks5` accepts TCP endpoints (`127.0.0.1:1080`) or Unix domain sockets (`unix:/path/tor.sock` or `/path/tor.sock`) for TCP CONNECT traffic. SOCKS5 UDP ASSOCIATE still requires a TCP SOCKS5 endpoint.
- **HTTP proxy URLs**: `--http_proxy` accepts `host:port` or `http://[user:pass@]host:port`. TLS (`https://`) to the proxy itself is not supported.

## Kernel, Tracing, and Edge-Case Semantics

- **Minimum kernel**: Requires Linux 3.8 or later for `PTRACE_O_EXITKILL`. If the tracer dies, the kernel terminates the traced processes.
- **seccomp-BPF acceleration**: On supported kernels, `graftcp` installs a seccomp-BPF filter so only the required network, descriptor-management (`close`, `close_range`, `dup*`, `fcntl`, `ioctl`), and process-creation (`clone`, `clone3`, `fork`, `vfork`, `unshare`) syscalls trap into the tracer—while allowing connected `send()`/`sendto()` calls without a destination address and unhandled `i386` `SYS_socketcall` subcalls directly in BPF. On kernels without seccomp filtering, it falls back to stopping on every syscall automatically.
- **Permissions**: Standard `ptrace(2)` restrictions apply (Yama `ptrace_scope`, setuid binaries, capabilities).
- **IPv6 dual-stack requirement**: Token-routed TCP and generic UDP rely on IPv4-mapped loopback addresses (`::ffff:127.x.y.z`) and require dual-stack sockets. Sockets requiring `IPV6_V6ONLY=1` are out of scope for token-routed TCP/UDP (native IPv6 UDP/53 DNS uses the independent `[::1]` listener when available).
- **Descriptor tracking and `CLONE_FILES`**: `graftcp` tracks socket descriptors across `dup*`, `fcntl` (`F_DUPFD*`, `F_SETFD`), `ioctl` (`FIOCLEX`, `FIONCLEX`), `close`, and (when build headers expose it) `close_range()` including `CLOSE_RANGE_UNSHARE` and `CLOSE_RANGE_CLOEXEC`. Tasks created with `CLONE_FILES` (`clone`/`clone3`) share a reference-counted descriptor table—split back into a private copy on `unshare(CLONE_FILES)`, `close_range(..., CLOSE_RANGE_UNSHARE)`, or `execve()`—while `fork`/`vfork` and clones without `CLONE_FILES` copy the parent's table. Descriptors received over `SCM_RIGHTS` are not tracked at receipt time; when an intercepted connect, send, or `UDP_CORK` operation later uses an untracked descriptor, `graftcp` queries its domain/type/protocol via `pidfd_open(2)`/`pidfd_getfd(2)` and learns IPv4/IPv6 UDP sockets on demand (including existing cork state). Other descriptor types remain untracked, and operations on untracked descriptors are left unchanged if that lookup is unavailable. Socket operations submitted through `io_uring` bypass syscall-level interception.
- **Fork and creation-event races**: When a child stops before its parent's creation event arrives, `graftcp` holds the child until the parent reports the event so inherited sockets stay tracked. If a child creation event is lost or concurrent forks reuse a PID ambiguously, `graftcp` warns and resumes the child, and inherited sockets may bypass redirection.
- **32-bit compatibility**: Native `i386` builds handle both direct syscalls and `SYS_socketcall` multiplexing. On `x86_64` and `arm64`, `graftcp` also traces 32-bit compat processes (`i386` including `SYS_socketcall`, and 32-bit ARM EABI) with 32-bit `msghdr`/`mmsghdr` decoding; unsupported ABIs (such as `x32`) are safely allowed without mismatching syscall numbers.

## Planned Improvements

- Virtualize `getpeername()` / `getsockname()` so traced programs observe the original remote address instead of the loopback token endpoint.
