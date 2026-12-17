# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [v0.12.0] - 2026-12-17

### Added

- Support 64-bit tracing of 32-bit compat tracees (`i386` on `x86_64`,
  including `SYS_socketcall`, and 32-bit ARM EABI on `arm64`) with 32-bit
  `msghdr`/`mmsghdr` decoding for `sendmsg` and `sendmmsg`, while safely
  allowing unsupported ABIs such as `x32`.
- Support `SYS_socketcall` multiplexing on `i386` with seccomp-BPF subcall
  filtering so handled socket operations trap while data-plane calls such as
  `send` and `recv` pass directly in BPF.
- Add bilingual `doc/architecture` and `doc/faq` guides shipped with release
  packages, along with automated Markdown link and packaged-doc validation in
  CI.

### Changed

- Reduce tracing overhead in seccomp-BPF and the tracer hot path: skip
  `sendto` traps when `addrlen` is outside valid sockaddr bounds (with a fast
  path ahead of the BST in DNS/UDP modes), streamline the seccomp-BPF binary
  search tree, replace linear syscall lookup with `O(1)` switch dispatch,
  cache the hottest TID lookup, and check `PTRACE_EVENT_SECCOMP` first.
- Consolidate C tracer state into `struct tracer_ctx` with explicit cleanup,
  and scope `process_vm_readv`/`process_vm_writev` `EPERM` fallback per TID
  (reset on `execve`) while keeping `ENOSYS` global.
- Streamline `README.md` and `README.zh-CN.md`, and update technical docs to
  accurately cover `CLONE_FILES` shared descriptor tables, seccomp-BPF
  filtering, and 32-bit ABI support.

## [v0.11.1] - 2026-12-12

### Fixed

- Cancel in-flight HTTP CONNECT handshakes promptly when the caller or DNS
  proxy context is canceled instead of waiting for the handshake timeout.
- Skip direct UDP fallback for superseded SOCKS5 UDP sessions, report
  consistent `net.ErrClosed` vs eviction errors during shutdown, keep
  uninitialized UDP sessions private, and allow closing partially populated
  SOCKS5 UDP associations safely.
- Suppress spurious DNS cancellation error logs during proxy shutdown while
  continuing to report upstream timeouts.

### Changed

- Simplify proxy lifecycle management across DNS, UDP, SOCKS5 UDP, HTTP
  CONNECT, TCP selection, and CLI startup: tie DNS upstream sockets directly
  to the proxy context, run UDP session initialization in packet workers with
  single-lock SOCKS5 destination tracking and a single packet write path,
  share SOCKS5 address encoding, and unify HTTP CONNECT dialer construction.

## [v0.11.0] - 2026-12-08

### Added

- Support `http://[user:pass@]host:port` credentials for `--http_proxy` and
  `http_proxy`, rejecting unsupported `https://` proxy URLs.
- Add `--ignore-local` CLI flag to override `ignore_local = false`, add
  `enable_debug_log` config-file support, and support `#` comments and leading
  whitespace in `--blackip-file` / `--whiteip-file`.
- Add a GitHub Actions CI workflow running formatting, static analysis, C/Go
  tests, race detection, and build-configuration checks on pushes and pull
  requests.

### Fixed

- Preserve interactive `SIGINT` (Ctrl+C) delivery to traced foreground
  processes instead of terminating the tracer early, and exit with status `1`
  when invoked without a target command.
- Fix 64-bit syscall argument truncation in `ioctl`, `addrlen`, and
  `msg_namelen`; close shared-FD `dup`/`fcntl`/`ioctl` tracking races; guard
  `0.0.0.0` and `::/128` against local/proxy recursion; normalize IPv4-mapped
  IPv6 CIDRs in IP lists; and set `errno` consistently in ptrace helpers.
- Use monotonic idle timestamps for UDP routes and sessions so wall-clock jumps
  cannot evict active traffic, and unmap IPv4-mapped IPv6 destinations before
  HTTP CONNECT and UDP routing.
- Bind SOCKS5 UDP relay sockets using the reply's `BND.ADDR` family, validate
  relay and remote source addresses on replies, enforce HTTP CONNECT response
  size/header/`1xx` limits, cancel in-flight DNS/UDP dials on shutdown, and
  skip proxy fallback after context cancellation.
- Fix `make DEBUG=1` stripping Go debug symbols, warn on unknown/invalid
  configuration entries, skip directory paths when searching default config
  files, and avoid proxy resolution or default SOCKS5 fallback in `direct`
  mode.

### Changed

- Multiplex SOCKS5 UDP traffic over a single `UDP ASSOCIATE` control connection
  and local UDP socket per client socket, and start UDP forwarders only after
  session registration.
- Replace the C-side `getopt_long` / `usage()` CLI layer with a typed
  `graftcp_config` handoff from Go, tier DNS frame buffer pools, and restrict
  `PTRACE_GETSIGINFO` group-stop checks to job-control signals.
- Harden the release workflow by pinning Node 24 Actions, making manual
  `aur=check` runs read-only, and scoping the AUR SSH key to the push step.
- Remove the unused `demo.gif` asset and obsolete default issue templates.

## [v0.10.0] - 2026-12-07

### Added

- Proxy UDP and DNS traffic sent through Linux `sendmmsg(2)` batches, including
  corked datagrams and batches that partially succeed (#96).
- Publish each stable release to the `graftcp` AUR package after an Arch Linux
  `x86_64` build verifies the packaging recipe.

### Fixed

- Keep UDP routes usable when traced threads share a rewritten socket address.
  Retain DNS address rewrites so resolvers can validate replies, and track
  exposed UDP routes when a later socket operation can retain them.
- Bind the IPv6 DNS listener independently of IPv4. When the IPv6 listener is
  unavailable, use IPv4 loopback for dual-stack sockets and preserve
  fail-closed behavior for IPv6-only sockets.
- Respect the longest match in IP lists and make an empty whitelist bypass
  proxying. Keep ptrace reads and writes within mapped memory, and stop
  restoring socket addresses after a traced thread disappears.
- Send proxy credentials using `Proxy-Authorization`. Skip duplicate direct
  dial attempts and clean up UDP sessions when the SOCKS5 control connection
  closes.

### Changed

- Reduce tracing overhead by filtering syscalls by architecture and enabled
  features, reading syscall arguments in one call, and batching tracee memory
  access. Keep ptrace fallbacks for older kernels and read-only memory.
- Reduce routing and relay overhead with indexed socket tracking, pooled DNS
  connections, and fewer allocations and copies in UDP and SOCKS5 forwarding.
- Register the HTTP CONNECT dialer only for `http://` proxy URLs. TLS to the
  proxy endpoint is unsupported.

## [v0.9.0] - 2026-11-19

### Fixed

- Use the default SOCKS5 endpoint `127.0.0.1:1080` only when neither SOCKS5 nor
  HTTP is configured. With only an HTTP proxy configured, `auto` and `random`
  skip SOCKS5, and `only_socks5` reports a configuration error at startup.
  Supersedes the SOCKS5-fallback half of #93.
- Preserve responses after a TCP half-close so servers can reply to requests
  delimited by EOF.
- Handle informational HTTP CONNECT responses and preserve tunnel bytes that
  arrive with the final response. Bound the TCP proxy dial and handshake with
  a single deadline so a stalled proxy can trigger fallback in `auto` mode.
- Retain routes for connected and corked UDP sockets across idle cleanup.
  Failed UDP connects leave existing routes usable. Keep stale cleanup from
  closing replacement sessions and block new sessions during shutdown.
- Follow Linux file descriptor sharing and close-on-exec behavior across clone,
  unshare, exec, and `FIOCLEX` / `FIONCLEX` calls so UDP routes remain available
  through live descriptors.
- Require ptrace setup before running the target, reconcile child stops that
  arrive before their creation events, and preserve the root command's exit
  status when another traced task disappears.
- Rebuild C objects and invalidate the cgo cache when compilation settings or
  linked C inputs change. Use the Go version from `local/go.mod` for release
  builds.
- Label ARMv7 release packages `armhf` for Debian and `armv7hl` for RPM.
- Validate release binaries using their ELF headers so valid 386 builds pass
  on hosts that describe them as `Intel i386`.

## [v0.8.3] - 2026-07-15

### Fixed

- Build release packages with the requested target architecture instead of
  silently falling back to the host compiler.
- Verify the binary architecture before creating release packages.

## [v0.8.2] - 2026-07-01

### Added

- SOCKS5 proxy endpoints can now use Unix sockets for TCP CONNECT traffic, for example `unix:/path/tor.sock`.

### Fixed

- Keep DNS proxy sockaddr rewrites in place after `sendto()` returns so musl-based resolvers can validate DNS replies when DNS proxying is enabled, fixing issue #90.

## [v0.8.1] - 2026-06-07

### Added

- GitHub Actions release packaging for Linux `amd64`, `arm64`, `armv7`, and `386`.
- Release assets now include `.deb`, `.rpm`, and `.tar.gz` packages plus SHA-256 checksums.

## [v0.8.0] - 2026-05-30

### Added

- Single-binary `graftcp` entrypoint: tracer and local proxy are merged into one process, no daemon required.
- `mgraftcp` compatibility alias for users who adopted the merged command name before the merge back to `master`.
- Loopback token routing: each intercepted `connect(2)` gets a unique `127.x.y.z` token IP; the embedded listener resolves the original destination in-process.
- DNS-over-TCP proxy for UDP/53 queries (`--enable-dns`, `--dns-server`).
- Generic UDP proxy via SOCKS5 UDP ASSOCIATE or direct UDP (`--enable-udp`).
- seccomp-BPF filter to reduce ptrace overhead on supported kernels, with automatic per-syscall fallback on older kernels.
- XDG-style config file search path, preferring `graftcp.conf` while keeping `mgraftcp.conf` fallback paths.
- `--config` flag to override the default config path.
- `--disable-dns` and `--disable-udp` flags to override config-file defaults at runtime.
- `--select_proxy_mode=direct` option.

### Removed

- Standalone `graftcp-local` daemon; proxy functionality is embedded in `graftcp`.
- FIFO-based address passing (`/tmp/graftcplocal.fifo`).
- `netlink` / `/proc/<pid>/fd` socket inode reverse lookup.
- Fixed local listen port (`:2233`); replaced by ephemeral port plus in-process token routing.
- `make install_systemd` / `make enable_systemd` targets and the associated systemd unit.
- File logging, syslog, and log-level flags (`-logfile`, `-loglevel`, `-syslog`); `--enable-debug-log` to stderr remains.
- `kardianos/service`, `vishvananda/netlink`/`netns`, and `jedisct1/dlog` dependencies.
- C-side config layer (`conf.c` / `conf.h`, `-c` flag); configuration is now Go-side only.

### Migration from v0.7.x

Replace the two-step daemon workflow with a single command:

```sh
# Before (v0.7.x)
graftcp-local -listen :2233 -socks5 127.0.0.1:1080 &
graftcp curl https://example.com

# After (v0.8.0)
graftcp --socks5 127.0.0.1:1080 curl https://example.com
```

`mgraftcp` remains available as an alias, so existing `mgraftcp ...` commands continue to work.

**Config file**: prefer `graftcp.conf`. The `mgraftcp.conf` fallback paths are still recognized. Remove the old daemon keys `listen`, `pipepath`, `logfile`, `loglevel`, `use_syslog`, `local_addr`, and `local_port`; they are no longer recognized. See [`example-graftcp.conf`](./example-graftcp.conf) for the current key set.

**systemd**: the old unit installed by `make install_systemd` is gone. To run a command at boot, wrap it with `graftcp` in your own unit or `@reboot` cron entry.

**Logging**: replace `-logfile` / `-loglevel` with shell redirection:

```sh
graftcp --enable-debug-log ... 2>>/var/log/graftcp.log
```

[Unreleased]: https://github.com/hmgle/graftcp/compare/v0.11.1...HEAD
[v0.11.1]: https://github.com/hmgle/graftcp/compare/v0.11.0...v0.11.1
[v0.11.0]: https://github.com/hmgle/graftcp/compare/v0.10.0...v0.11.0
[v0.10.0]: https://github.com/hmgle/graftcp/compare/v0.9.0...v0.10.0
[v0.9.0]: https://github.com/hmgle/graftcp/compare/v0.8.3...v0.9.0
