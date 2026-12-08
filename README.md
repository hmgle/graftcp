# graftcp

**English** | [简体中文](./README.zh-CN.md)

## Introduction

`graftcp` redirects TCP connections from an arbitrary Linux process to SOCKS5 or HTTP proxies by tracing socket syscalls with `ptrace(2)`. It can also redirect UDP/53 DNS queries to an embedded DNS-over-TCP forwarder and proxy generic UDP through SOCKS5 UDP ASSOCIATE or direct UDP when explicitly enabled.

The old `graftcp` + `graftcp-local` split runtime has been merged into a single command:

- `graftcp` is now the primary entrypoint.
- `mgraftcp` remains available as a compatibility alias.
- There is no standalone local daemon.
- There is no FIFO, `/proc` scan, or `netlink` socket reverse lookup.
- Each intercepted connection gets a unique loopback token IP, and the embedded local proxy resolves that token in-process.

Compared with `tsocks`, `proxychains`, or `proxychains-ng`, this still does not depend on `LD_PRELOAD`, so statically linked binaries such as most Go programs can be traced as well.

## Installation

Download `.deb`, `.rpm`, or `.tar.gz` packages for Linux `amd64`, `arm64`,
`armv7`, and `386`, along with `SHA256SUMS`, from the
[latest GitHub release](https://github.com/hmgle/graftcp/releases/latest).

Arch Linux `x86_64` users can install the stable release from
[the `graftcp` AUR package](https://aur.archlinux.org/packages/graftcp).

Building from source requires Linux, the Go version specified in
[`local/go.mod`](./local/go.mod), and a C toolchain.

```sh
git clone https://github.com/hmgle/graftcp.git
cd graftcp
make
```

The build output is `local/graftcp`. `local/mgraftcp` is created as a compatibility alias.

To install it:

```sh
sudo make install
```

## Usage

```console
$ ./local/graftcp --help
Usage: graftcp [-hn] [-b value] [--config value] [--disable-dns] [--disable-udp] [--dns-server value] [--enable-debug-log] [--enable-dns] [--enable-udp] [--http_proxy value] [--ignore-local] [--select_proxy_mode value] [--socks5 value] [--socks5_password value] [--socks5_username value] [-u value] [--version] [-w value] [parameters ...]
 -b, --blackip-file=value
                    Destinations in the black-ip-file connect directly
     --config=value
                    Path to the configuration file
     --disable-dns  Disable DNS proxy
     --disable-udp  Disable generic UDP proxy
     --dns-server=value
                    DNS upstream server address, e.g.: 1.1.1.1:53 [1.1.1.1:53]
     --enable-debug-log
                    Enable debug log
     --enable-dns   Enable DNS proxy for UDP/53 queries
     --enable-udp   Enable generic UDP proxy
 -h, --help         Display this help and exit
     --http_proxy=value
                    HTTP proxy address, e.g.: 127.0.0.1:8080 or
                    http://user:pass@127.0.0.1:8080
     --ignore-local
                    Ignore loopback and unspecified local destinations (default)
 -n, --not-ignore-local
                    Redirect loopback and unspecified local destinations through
                    the proxy as well
     --select_proxy_mode=value
                    Set the mode for select a proxy [auto | random |
                    only_http_proxy | only_socks5 | direct] [auto]
     --socks5=value
                    SOCKS5 address, e.g.: 127.0.0.1:1080 or unix:/path/tor.sock
                    (default 127.0.0.1:1080 when no proxy is configured)
     --socks5_password=value
                    SOCKS5 password
     --socks5_username=value
                    SOCKS5 username
 -u, --username=value
                    Run command as USERNAME handling setuid and/or setgid
     --version      Print version information
 -w, --whiteip-file=value
                    Only redirect traffic whose destination IP is in the
                    white-ip-file
```

Examples:

```sh
./local/graftcp --socks5 127.0.0.1:1080 curl https://example.com
./local/graftcp --select_proxy_mode only_socks5 --socks5 unix:/path/tor.sock curl https://example.com
./local/graftcp --enable-dns --dns-server 1.1.1.1:53 curl https://example.com
./local/graftcp --enable-udp --socks5 127.0.0.1:1080 your-udp-client
./local/graftcp --http_proxy 127.0.0.1:8080 git clone https://github.com/hmgle/graftcp.git
./local/graftcp bash --rcfile <(echo 'PS1="(graftcp) $PS1"')
```

`mgraftcp` can be used in the same way for users who adopted the merged binary before this command name was restored.

## Configuration

`graftcp` looks for configuration files in this order:

1. The file passed by `--config`
2. `<executable-dir>/graftcp.conf` (next to the resolved binary)
3. `<executable-dir>/mgraftcp.conf`
4. `$XDG_CONFIG_HOME/graftcp/graftcp.conf`
5. `$XDG_CONFIG_HOME/mgraftcp/mgraftcp.conf`
6. `$HOME/.config/graftcp/graftcp.conf`
7. `$HOME/.config/mgraftcp/mgraftcp.conf`
8. `/etc/graftcp/graftcp.conf`
9. `/etc/mgraftcp/mgraftcp.conf`

An example config is available in [`example-graftcp.conf`](./example-graftcp.conf). [`example-mgraftcp.conf`](./example-mgraftcp.conf) is kept for compatibility with the alias name.

Config keys mirror the CLI flags: `dns_proxy = true` -> `--enable-dns`, `udp_proxy = true` -> `--enable-udp`, `ignore_local = false` -> `--not-ignore-local` (override with `--ignore-local`), and `enable_debug_log = true` -> `--enable-debug-log`. CLI flags override config values. Unknown keys or invalid values emit a warning on stderr.

## How It Works

1. `graftcp` starts an embedded local TCP listener and then traces the target command with `ptrace(2)`.
2. For every intercepted `connect(2)`, it records the original destination in an in-process route table and allocates a unique loopback token IP from `127.0.0.0/8`.
3. The tracee's destination sockaddr is rewritten to that token IP plus the embedded listener port.
4. When the embedded listener accepts the connection, it reads the token from `LocalAddr()`, resolves the original destination from the route table, then dials the configured SOCKS5/HTTP/direct path.
5. After the syscall returns, `graftcp` restores the tracee's original sockaddr buffer on a best-effort basis.

For IPv6 `connect(2)`, `graftcp` rewrites to an IPv4-mapped loopback address (`::ffff:127.x.y.z`) so the same token registry can be reused.

When DNS proxying is enabled, `graftcp` also starts an embedded UDP DNS listener (binding an independent `[::1]` port when IPv6 loopback is available, and falling back to `::ffff:127.0.0.1` on the IPv4 DNS port otherwise). UDP destinations on port 53 in `connect()`, `sendto()`, `sendmsg()`, and `sendmmsg()` are rewritten to that listener, and each DNS payload is forwarded to the configured upstream DNS server over TCP through the same proxy selection path. DNS sockaddr rewrites are intentionally left in place after the syscall returns so resolvers such as musl, which validate replies against the send-side sockaddr buffer, continue to see the embedded DNS proxy as the expected peer.

When generic UDP proxying is enabled, `graftcp` starts a separate UDP listener. UDP `connect()`, `sendto()`, `sendmsg()`, and `sendmmsg()` targets are rewritten to loopback token endpoints; the embedded listener maps each token back to the original destination and forwards packets through SOCKS5 UDP ASSOCIATE when SOCKS5 is selected, or direct UDP in `direct` mode and fallback cases.

## Notes

- Requires Linux 3.8 or later for `PTRACE_O_EXITKILL`. If the tracer dies, the kernel kills the processes it is tracing.
- `ptrace(2)` permissions still apply. If tracing is blocked, check Yama `ptrace_scope`, capabilities, or run as root when appropriate.
- If a child creation event is lost or concurrent forks report a reused PID and the creator is ambiguous, graftcp warns and resumes the child. Connections on inherited sockets can bypass redirection. With `CLONE_FILES`, the kernel still shares the descriptor table, but graftcp tracks the tasks separately. One task can miss a socket opened by another or use stale socket type information after a descriptor is reused.
- On supported kernels `graftcp` installs a seccomp-BPF filter so only socket-related syscalls trap into the tracer, reducing tracing overhead; on kernels without seccomp filtering it falls back to stopping on every syscall. This is automatic and needs no configuration.
- Loopback and unspecified local destinations (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::/128`) are ignored by default. Private LAN ranges (such as RFC 1918 `10.0.0.0/8` or `192.168.0.0/16`) are not ignored unless listed in `--blackip-file`. Use `--not-ignore-local` to proxy loopback/unspecified destinations as well. Both `--blackip-file` and `--whiteip-file` ignore `#` comments and surrounding whitespace.
- DNS proxying is disabled by default. Use `--enable-dns` to enable the UDP/53 DNS-over-TCP path, and `--dns-server` to choose the upstream server. When enabled, UDP/53 rewrites apply before `--blackip-file` / `--whiteip-file` checks so stub resolvers such as `127.0.0.53:53` are redirected as well.
- Generic UDP proxying is disabled by default. Use `--enable-udp` to enable it.
- Generic UDP mappings that the kernel may retain after a successful `connect()` or corked send stay allocated until graftcp exits, even after the socket closes. Once graftcp observes `UDP_CORK` being enabled, it also retains mappings from subsequent sends on that socket after corking is disabled. A short `sendmmsg()` result can hide a send whose `msg_len` writeback failed, so a corked batch can retain one additional mapping. Long-running commands that use many distinct IP:port pairs this way can accumulate mappings. Idle cleanup scans only transient routes.
- HTTP proxy mode accepts `host:port` or `http://[user:pass@]host:port` (TLS `https://` to the proxy is unsupported) and does not support generic UDP. `auto` prefers SOCKS5 UDP when available and falls back to direct UDP if the SOCKS5 UDP association fails; `only_http_proxy` rejects generic UDP sessions.
- SOCKS5 can use a TCP endpoint (`127.0.0.1:1080`) or a Unix socket endpoint (`unix:/path/tor.sock` or `/path/tor.sock`) for TCP CONNECT traffic. SOCKS5 UDP ASSOCIATE still requires a TCP SOCKS5 endpoint.
- When neither `--socks5` nor `--http_proxy` is configured (and `--select_proxy_mode` is not `direct`), graftcp falls back to SOCKS5 `127.0.0.1:1080`. Configuring any proxy or selecting `direct` disables this implicit default, so `--http_proxy` alone never dials a SOCKS5 endpoint and `direct` mode does not require resolving proxy addresses.
- DNS proxying has precedence over generic UDP for UDP/53 when both are enabled.
- The proxy configuration file covers proxy endpoints and the common routing flags. CLI flags still override config values.
- TCP and generic UDP syscall address buffers are restored after `connect()` / `sendto()` / `sendmsg()` / `sendmmsg()` returns on a best-effort basis; DNS proxy rewrites are kept in place for resolver source-address checks. Clients that require `recvfrom()` to report the original remote address may still not be fully transparent.
- IPv6 token routing uses IPv4-mapped loopback addresses and requires a dual-stack socket; sockets that require `IPV6_V6ONLY=1` are out of scope for token-routed TCP/generic UDP (native IPv6 UDP/53 DNS uses the independent `[::1]` listener when available). A UDP socket connected to a mapped token can only send to IPv4 destinations, including within a batch.
- Socket tracking uses the descriptor operations graftcp observes. It tracks aliases created by `dup*` and `fcntl(F_DUPFD*)`. A successful `unshare(CLONE_FILES)` separates the caller’s tracked table. When the build headers expose `close_range()`, graftcp handles successful range closes, including `CLOSE_RANGE_UNSHARE` and `CLOSE_RANGE_CLOEXEC`. Descriptors received via `SCM_RIGHTS` can go untracked.
- Loopback-token registrations are reclaimed on accept or by idle cleanup, not on every failed or abandoned connect.
- The design intentionally favors a single in-process tracer/proxy and loopback-token routing over the old daemon/FIFO/socket-lookup model.

## FAQ and Tips

### Will `graftcp` redirect a connection whose target is localhost?

Not by default. Local destinations are ignored. Use `--not-ignore-local` to redirect them too. To ignore more addresses, add them to a black-ip file (`-b`); to redirect only certain addresses, add them to a white-ip file (`-w`). See `graftcp --help`.

### I am suffering a DNS cache-poisoning attack. Does `graftcp` handle DNS?

It can. Use `--enable-dns` to forward UDP/53 queries as DNS-over-TCP through the selected proxy, and `--dns-server` to choose the upstream resolver. Tools like [`dnscrypt-proxy`](https://github.com/jedisct1/dnscrypt-proxy) remain good complements.

### Running `graftcp yay` or `graftcp sudo ...` errors out and exits. How to fix?

`yay` on Arch Linux actually invokes `sudo pacman ...`, which requires the tracer to have privileges to trace the child process. Start `graftcp` with `sudo` and drop back to your user for the command: `sudo graftcp sudo -u $USER yay`, or `sudo graftcp -u $USER sudo ...`.

If that is too verbose, give a copy of the binary the needed capabilities:

```sh
cp local/graftcp sumg
sudo setcap 'cap_sys_ptrace,cap_sys_admin+ep' ./sumg
# ./sumg yay
# ./sumg sudo ...
```

### `clone(2)` has a `CLONE_UNTRACED` flag to avoid being traced. How does `graftcp` force tracing?

On x86-64, `graftcp` attempts to clear `CLONE_UNTRACED` in the flags register for legacy `clone(2)`. This rewrite is specific to that syscall and architecture. Linux can also restrict `ptrace(2)` via [`/proc/sys/kernel/yama/ptrace_scope`](https://www.kernel.org/doc/Documentation/security/Yama.txt). If tracing fails, check this value.

### Does it support macOS?

No. macOS's `ptrace(2)` is not capable enough for this. See [issue 12](https://github.com/hmgle/graftcp/issues/12).

## TODO

- [ ] Virtualize `getpeername()` / `getsockname()` so traced programs observe the original remote address

## Acknowledgements

- [maybe](https://github.com/p-e-w/maybe), [proxychains](http://proxychains.sourceforge.net/) and [proxychains-ng](https://github.com/rofl0r/proxychains-ng) for inspiration
- [strace](https://strace.io/)
- [uthash](https://troydhanson.github.io/uthash/)

## LICENSE

Copyright &copy; 2016, 2018-2026 Hmgle &lt;dustgle@gmail.com&gt;

Released under the terms of the [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html).
