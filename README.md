# graftcp

**English** | [简体中文](./README.zh-CN.md)

`graftcp` redirects TCP, DNS (UDP/53), and UDP traffic from any Linux command through a SOCKS5 or HTTP proxy—without relying on `LD_PRELOAD`.

Because it intercepts socket syscalls directly with `ptrace(2)` and seccomp-BPF, it works with both dynamically linked and statically linked binaries (such as Go and Rust programs), and runs as a single self-contained command with no separate daemon to manage.

## Features

- **Works with any Linux binary**: No `LD_PRELOAD` required; supports static binaries like Go programs.
- **Flexible upstream proxies**: SOCKS5 (TCP or Unix domain socket), HTTP CONNECT (with optional `user:pass` auth), or `direct` mode.
- **Optional DNS and UDP proxying**: Forward UDP/53 queries via DNS-over-TCP (`--enable-dns`) and generic UDP via SOCKS5 UDP ASSOCIATE (`--enable-udp`).
- **IP/CIDR routing filters**: Bypass specific networks with `--blackip-file` or proxy only selected ranges with `--whiteip-file`.
- **Single-command workflow**: Start proxying a single command or an interactive shell immediately.

## Installation

### Prebuilt Packages (`.deb`, `.rpm`, `.tar.gz`)

Download prebuilt packages for Linux `amd64`, `arm64`, `armv7`, and `386` (with `SHA256SUMS`) from [GitHub Releases](https://github.com/hmgle/graftcp/releases/latest).

### Arch Linux (AUR)

Install the stable release from the [AUR `graftcp` package](https://aur.archlinux.org/packages/graftcp), for example:

```sh
yay -S graftcp
```

### Build from Source

Requires Linux, a C toolchain (`gcc`, `make`), and the Go version specified in [`local/go.mod`](./local/go.mod):

```sh
git clone https://github.com/hmgle/graftcp.git
cd graftcp
make
sudo make install
```

`make` produces `local/graftcp` (if you run it without installing, replace `graftcp` with `./local/graftcp` in the examples below).

## Quick Start

When no proxy is configured, `graftcp` defaults to SOCKS5 at `127.0.0.1:1080`.

```sh
# Route a command through a SOCKS5 proxy
graftcp --socks5 127.0.0.1:1080 curl https://example.com

# Use a Unix socket SOCKS5 proxy (e.g., Tor)
graftcp --select_proxy_mode only_socks5 --socks5 unix:/path/tor.sock curl https://example.com

# Route through an HTTP proxy (credentials optional)
graftcp --http_proxy http://user:pass@127.0.0.1:8080 git clone https://github.com/hmgle/graftcp.git

# Proxy UDP/53 DNS queries over TCP through the proxy (default upstream: 1.1.1.1:53)
graftcp --enable-dns --dns-server 1.1.1.1:53 curl https://example.com

# Enable generic UDP proxying (SOCKS5 UDP ASSOCIATE)
graftcp --enable-udp --socks5 127.0.0.1:1080 your-udp-client

# Connect directly to IPs/CIDRs listed in a file (e.g., LAN ranges)
graftcp --blackip-file example-blacklist-ip.txt curl https://example.com

# Start a proxied shell session
graftcp bash --rcfile <(echo 'PS1="(graftcp) $PS1"')
```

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
| `--config <path>` | — | Load a specific configuration file |
| `--enable-debug-log` | `enable_debug_log` | Enable debug logs on stderr |

## Configuration

Create `~/.config/graftcp/graftcp.conf` to avoid repeating proxy flags on every command:

```ini
socks5 = 127.0.0.1:1080
dns_proxy = true
dns_server = 1.1.1.1:53
```

See [`example-graftcp.conf`](./example-graftcp.conf) for all supported keys, and [`example-blacklist-ip.txt`](./example-blacklist-ip.txt) / [`example-whitelist-ip.txt`](./example-whitelist-ip.txt) for IP/CIDR list formats (`#` comments are supported).

`graftcp` searches for a configuration file in this order (first match wins, and CLI flags always override config file values):

1. Path passed via `--config`
2. `<executable-dir>/graftcp.conf`
3. `$XDG_CONFIG_HOME/graftcp/graftcp.conf`
4. `$HOME/.config/graftcp/graftcp.conf`
5. `/etc/graftcp/graftcp.conf`

*(For backward compatibility, `mgraftcp.conf` is also checked alongside each location above when `graftcp.conf` is absent.)*

## Key Notes

- **Linux & `ptrace` requirements**: Requires Linux 3.8+ (`PTRACE_O_EXITKILL`) and permission to `ptrace(2)` the target process. For `sudo` / `yay` or Yama `ptrace_scope` errors, see the [FAQ](./doc/faq.md#permissions-and-process-tracing).
- **Local vs. LAN traffic**: Loopback and unspecified local addresses (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::/128`) are ignored by default. Private LAN ranges (`10.0.0.0/8`, `192.168.0.0/16`, etc.) are **not** ignored unless listed in `--blackip-file`.
- **IP-based forwarding & rule-based proxies (Clash/mihomo, sing-box, TUN Fake-IP)**: Because `graftcp` intercepts socket syscalls after name resolution, it always forwards **`IP:port`**—not hostnames—to the upstream proxy. When `--enable-dns` is enabled, UDP/53 queries also bypass TUN DNS hijacking (such as Fake-IP) and resolve to real IPs via `--dns-server`. As a result, upstream domain rules will not match on the proxy target alone; enable TLS SNI / HTTP `Host` sniffing on your upstream proxy (or rely on IP/GeoIP rules), and use `--blackip-file` to bypass direct networks. See the [FAQ](./doc/faq.md#using-graftcp-with-rule-based-proxies-and-tun-fake-ip) for details.
- **DNS and UDP are opt-in**: Both `--enable-dns` and `--enable-udp` are disabled by default.

## Documentation

- [**Architecture & Technical Details**](./doc/architecture.md) — How TCP, DNS-over-TCP, generic UDP, IPv6, proxy selection, and syscall/FD tracking work, plus edge cases and limitations.
- [**FAQ & Troubleshooting**](./doc/faq.md) — Using `graftcp` with rule-based proxies and TUN Fake-IP, DNS poisoning, `sudo`/`yay`, `ptrace_scope`, macOS, and `mgraftcp` compatibility.
- [**Changelog**](./CHANGELOG.md) — Release history.

## Acknowledgements

- [maybe](https://github.com/p-e-w/maybe), [proxychains](http://proxychains.sourceforge.net/), and [proxychains-ng](https://github.com/rofl0r/proxychains-ng) for inspiration
- [strace](https://strace.io/)
- [uthash](https://troydhanson.github.io/uthash/)

## License

Copyright &copy; 2016, 2018-2026 Hmgle &lt;dustgle@gmail.com&gt;

Released under the terms of the [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html).
