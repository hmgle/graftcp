# graftcp

**English** | [简体中文](./README.zh-CN.md)

`graftcp` redirects TCP connections from any Linux command through a SOCKS5 or HTTP proxy without `LD_PRELOAD`, with optional DNS-over-TCP forwarding and SOCKS5 UDP proxying.

## Highlights

- **No `LD_PRELOAD` required**: Traces syscalls with `ptrace(2)` and seccomp-BPF, so statically linked binaries (Go, Rust, etc.) work out of the box.
- **Flexible upstream support**: SOCKS5 (TCP or Unix domain socket), HTTP CONNECT (with optional `user:pass` auth), or `direct` mode.
- **Optional DNS and UDP**: Forward UDP/53 via DNS-over-TCP (`--enable-dns`) and generic UDP via SOCKS5 UDP ASSOCIATE (`--enable-udp`).
- **IP/CIDR routing filters**: Bypass listed ranges with `--blackip-file` or proxy only selected ranges with `--whiteip-file`.
- **Single-command workflow**: No separate daemon to start or manage; wrap a single command or an interactive shell.
- **Follow background connections** even after a script exits. Use `--enable-debug-log` to see the destinations of TCP connections that `graftcp` handles.

## Installation

### Prebuilt Packages (`.deb`, `.rpm`, `.tar.gz`)

Download prebuilt packages for Linux `amd64`, `arm64`, `armv7`, and `386` (with `SHA256SUMS`) from [GitHub Releases](https://github.com/hmgle/graftcp/releases/latest).

### Arch Linux (AUR)

Install the stable release from the [AUR `graftcp` package](https://aur.archlinux.org/packages/graftcp):

```sh
yay -S graftcp
```

### Build from Source

Requires Linux, a C toolchain (`gcc`, `make`), and the Go version specified in [`local/go.mod`](https://github.com/hmgle/graftcp/blob/master/local/go.mod):

```sh
git clone https://github.com/hmgle/graftcp.git
cd graftcp
make
sudo make install
```

`make` produces `local/graftcp` (if running from the build tree without installing, replace `graftcp` with `./local/graftcp` below).

## Quick Start

When no proxy is configured, `graftcp` defaults to SOCKS5 at `127.0.0.1:1080`.

```bash
# Route a command through a SOCKS5 proxy
graftcp --socks5 127.0.0.1:1080 curl https://example.com

# Route through an HTTP proxy (credentials optional)
graftcp --http_proxy http://user:pass@127.0.0.1:8080 git clone https://github.com/hmgle/graftcp.git

# Proxy UDP/53 DNS queries via DNS-over-TCP (default upstream: 1.1.1.1:53)
graftcp --enable-dns --dns-server 1.1.1.1:53 curl https://example.com

# Start a proxied interactive Bash shell
graftcp bash --rcfile <(echo 'PS1="(graftcp) $PS1"')

# Strict SOCKS5 over a Unix socket (e.g., Tor; never falls back to direct)
graftcp --select_proxy_mode only_socks5 --socks5 unix:/path/tor.sock curl https://example.com

# Enable generic UDP proxying (SOCKS5 UDP ASSOCIATE)
graftcp --enable-udp --socks5 127.0.0.1:1080 your-udp-client

# Connect directly to listed IPs/CIDRs (e.g., private LAN ranges)
graftcp --blackip-file /usr/share/doc/graftcp/examples/blacklist-ip.txt curl https://example.com
```

> **Direct fallback in `auto` mode**: By default (`--select_proxy_mode auto`), if every configured proxy fails to dial, TCP, DNS-over-TCP, and generic UDP connections fall back to **direct** connections. Use `--select_proxy_mode only_socks5` or `only_http_proxy` if traffic must never bypass the proxy.

### Still Connecting After Your Script Exits?

An installer prints `script done`. Is it really finished? Try this offline example. The flags `--select_proxy_mode direct` and `--not-ignore-local` let you trace a loopback connection without an upstream proxy.

```bash
graftcp --select_proxy_mode direct --not-ignore-local --enable-debug-log \
  bash -c '(sleep 2; : >/dev/tcp/127.0.0.1/9) >/dev/null 2>&1 & echo "script done"'
```

Bash prints `script done` and exits immediately. `graftcp` keeps tracing the silent background job. After about one second it prints a one-time warning to stderr listing the remaining traced processes, and about two seconds in—just before the prompt returns—you see the TCP connection log:

```text
graftcp: warning: command exited; waiting for 2 traced processes
graftcp:   PID ... (bash)
graftcp:   PID ... (sleep)
graftcp: proxying remains active; stopping graftcp also terminates remaining traced processes
[INFO] Request Token: ..., Source Addr: ..., Dest Addr: 127.0.0.1:9
```

Even if nothing listens on port 9 and the connection is refused, you can still see the attempt. To check your own script, use your usual proxy settings.

```bash
graftcp --enable-debug-log -- bash your-script.sh
```

`graftcp` waits for all traced descendants to exit and preserves the main command's exit status. It usually keeps tracing processes launched with `&`, `nohup`, or `setsid`; services started independently by systemd are typically outside the trace. If background descendants are still running one second after the main command exits, `graftcp` warns once on stderr with up to 10 remaining processes sorted by PID (threads are merged by process; short-lived helpers stay quiet). This warning is best-effort and may be skipped when stderr is full, non-writable, or on a FUSE, network, or unrecognized mount. The remaining process list and the TCP log are two independent clues—the process list does not attribute a specific TCP connection to a particular PID.

### Common Options

Run `graftcp --help` for the complete list of flags.

| Option | Config Key | Description |
| :--- | :--- | :--- |
| `--socks5 <addr>` | `socks5` | SOCKS5 endpoint (`127.0.0.1:1080` or `unix:/path/tor.sock`) |
| `--socks5_username` / `--socks5_password` | `socks5_username` / `socks5_password` | SOCKS5 credentials |
| `--http_proxy <addr>` | `http_proxy` | HTTP proxy (`host:port` or `http://[user:pass@]host:port`) |
| `--select_proxy_mode <mode>` | `select_proxy_mode` | `auto` (default), `random`, `only_socks5`, `only_http_proxy`, or `direct` |
| `--enable-dns` / `--disable-dns` | `dns_proxy` | Enable or disable UDP/53 DNS-over-TCP proxying (default: off) |
| `--dns-server <addr>` | `dns_server` | Upstream DNS server for `--enable-dns` (default: `1.1.1.1:53`) |
| `--enable-udp` / `--disable-udp` | `udp_proxy` | Enable or disable generic UDP proxying (default: off) |
| `-b, --blackip-file <path>` | `blackip_file_path` | Bypass proxy (connect directly) for listed IPs/CIDRs |
| `-w, --whiteip-file <path>` | `whiteip_file_path` | Proxy only traffic matching listed IPs/CIDRs |
| `--ignore-local` / `-n, --not-ignore-local` | `ignore_local` | Ignore loopback/unspecified destinations (default: ignore) |
| `-u, --username <user>` | `username` | Drop privileges and run the traced command as `<user>` |
| `--config <path>` | — | Load a specific configuration file (fails if missing; no fallback) |
| `--enable-debug-log` | `enable_debug_log` | Enable debug logs on stderr |

When `--enable-dns` is enabled, UDP/53 redirection takes precedence over `--blackip-file`, `--whiteip-file`, and local-address filtering.

## Configuration

Create `~/.config/graftcp/graftcp.conf` to avoid repeating proxy flags on every command:

```ini
socks5 = 127.0.0.1:1080
dns_proxy = true
dns_server = 1.1.1.1:53
```

Example files are available on GitHub ([`example-graftcp.conf`](https://github.com/hmgle/graftcp/blob/master/example-graftcp.conf), [`example-blacklist-ip.txt`](https://github.com/hmgle/graftcp/blob/master/example-blacklist-ip.txt), [`example-whitelist-ip.txt`](https://github.com/hmgle/graftcp/blob/master/example-whitelist-ip.txt)) and in `/usr/share/doc/graftcp/examples/` when installed from release packages.

Without `--config`, `graftcp` searches these standard locations in order (CLI flags always override config file values):

1. `<executable-dir>/graftcp.conf`
2. `$XDG_CONFIG_HOME/graftcp/graftcp.conf`
3. `$HOME/.config/graftcp/graftcp.conf`
4. `/etc/graftcp/graftcp.conf`

*(Legacy `mgraftcp.conf` paths are also checked for compatibility; see the [FAQ](./doc/faq.md#what-is-mgraftcp-and-what-is-the-full-configuration-search-order) for the exact search order.)*

## Key Notes

- **Linux & `ptrace` requirements**: Requires Linux 3.8+ (`PTRACE_O_EXITKILL`) and permission to `ptrace(2)` the target process. For `sudo` / `yay` or Yama `ptrace_scope` errors, see the [FAQ](./doc/faq.md#permissions-and-process-tracing).
- **Local vs. LAN traffic**: Loopback and unspecified local addresses (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::/128`) are ignored by default. Private LAN ranges (`10.0.0.0/8`, `192.168.0.0/16`, etc.) are **not** ignored unless listed in `--blackip-file`.
- **IP-based forwarding & rule-based proxies**: Because `graftcp` intercepts socket syscalls after name resolution, it always forwards `IP:port`—not hostnames—to the upstream proxy. With `--enable-dns`, UDP/53 queries are sent to `--dns-server` over DNS-over-TCP, which under common TUN Fake-IP setups usually bypasses local UDP DNS hijacking; see the [FAQ](./doc/faq.md#using-graftcp-with-rule-based-proxies-and-tun-fake-ip) for upstream domain routing and sniffing guidance.
- **DNS and UDP are opt-in**: Both DNS proxying and generic UDP proxying are disabled by default; enable them via CLI flags (`--enable-dns` / `--enable-udp`) or the config file (`dns_proxy = true` / `udp_proxy = true`).
- **32-bit compatibility**: Native `i386` builds support both direct syscalls and `SYS_socketcall`, and 64-bit `graftcp` also traces 32-bit compat processes (`i386` on `x86_64` and 32-bit ARM EABI on `arm64`).

## Documentation

- [**Architecture & Technical Details**](./doc/architecture.md) — TCP, DNS-over-TCP, generic UDP, proxy selection matrix, IPv6, syscall/FD tracking, and edge cases.
- [**FAQ & Troubleshooting**](./doc/faq.md) — Rule-based proxies and TUN Fake-IP, DNS spoofing, `sudo`/`yay`, `ptrace_scope`, macOS, and `mgraftcp` compatibility.
- [**Changelog**](./CHANGELOG.md) — Release history.

## Acknowledgements

- [maybe](https://github.com/p-e-w/maybe), [proxychains](http://proxychains.sourceforge.net/), and [proxychains-ng](https://github.com/rofl0r/proxychains-ng) for inspiration
- [strace](https://strace.io/)
- [uthash](https://troydhanson.github.io/uthash/)

## License

Copyright &copy; 2016, 2018-2026 Hmgle &lt;dustgle@gmail.com&gt;

Released under the terms of the [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html).
