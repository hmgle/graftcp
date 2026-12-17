# FAQ and Troubleshooting

**English** | [简体中文](./faq.zh-CN.md) | [Back to README](../README.md)

## Using `graftcp` with Rule-Based Proxies and TUN Fake-IP

### Why don't domain rules in my upstream proxy (Clash/mihomo, sing-box, etc.) match when using `graftcp`?

`graftcp` intercepts `connect(2)` at the Linux syscall level, after the application has already resolved hostnames to IP addresses. As a result, `graftcp` always forwards `IP:port` (never a hostname) to the upstream SOCKS5 or HTTP proxy.

When `--enable-dns` is also enabled, `graftcp` forwards UDP/53 queries over DNS-over-TCP to `--dns-server` (default `1.1.1.1:53`) through the configured proxy selection path, and the traced process connects to whichever IPs the upstream resolver returns.

Because the upstream proxy only receives an IP target:

- Pure target-address domain rules (`DOMAIN`, `DOMAIN-SUFFIX`, `GEOSITE`) will not match from the SOCKS5/HTTP request alone.
- For HTTPS/HTTP traffic, **enable traffic sniffing (`sniffer`)** on the upstream proxy so it can extract the hostname from TLS SNI or HTTP `Host` headers and match domain rules again.
- For non-TLS/non-HTTP traffic (or without sniffing), the upstream proxy falls back to IP/GeoIP rules.
- To keep specific networks or direct destinations from going through the proxy at all, list their IP/CIDR ranges in `--blackip-file` (`-b`).

### Why does `graftcp --enable-dns` often return real IPs instead of Fake-IPs in TUN mode?

In a typical TUN + Fake-IP setup, the TUN driver hijacks outbound UDP/53 traffic and replies with synthetic Fake-IPs from a configured address pool (commonly `198.18.0.0/15`).

With `--enable-dns`, `graftcp` intercepts the traced process's UDP/53 queries on `127.0.0.1` and forwards them via DNS-over-TCP to `--dns-server`. Under common TUN Fake-IP configurations, this usually bypasses local UDP DNS hijacking and returns the upstream resolver's records—though the final result still depends on the upstream resolver, whether `auto` mode falls back to a direct TCP connection, and whether TUN is configured to hijack TCP/53 as well.

- **When this helps**: Useful per command for tools that reject reserved Fake-IP ranges (e.g., SSRF guards), cache resolved IPs across proxy restarts, or need upstream IPv4/IPv6 DNS records for debugging.
- **When to turn it off**: If you prefer the host's normal TUN DNS handling and domain routing, either run without `graftcp` or pass `--disable-dns`.

## DNS and Local Addresses

### I am suffering from DNS cache poisoning. Can `graftcp` help?

It can help mitigate common UDP DNS spoofing or hijacking. Pass `--enable-dns` to forward UDP/53 queries as DNS-over-TCP through the configured proxy, and use `--dns-server` to pick the upstream resolver (default `1.1.1.1:53`). Note that plain DNS-over-TCP does not provide transport encryption or cryptographic DNS data authenticity (see [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033)); dedicated DNS tools such as [`dnscrypt-proxy`](https://github.com/jedisct1/dnscrypt-proxy) remain good complements.

### Does `graftcp` redirect connections to `localhost` or LAN addresses?

- **Loopback and unspecified local addresses** (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::/128`) are ignored by default. Pass `--not-ignore-local` (`-n`) to forward loopback connections initiated by the traced process through the upstream proxy as well (`graftcp`'s own embedded proxy outbound connections are not traced).
- **Private LAN ranges** (such as RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are **not** ignored by default. Put them in `--blackip-file` (`-b`) to connect directly.
- To proxy **only** specific IP/CIDR ranges, use `--whiteip-file` (`-w`). Both files support `#` comments and surrounding whitespace. If both files are set, `--blackip-file` takes precedence (and an empty `--whiteip-file` connects all destinations directly).

## Permissions and Process Tracing

### Running `graftcp yay` or `graftcp sudo ...` fails and exits. How do I fix it?

Setuid binaries such as `sudo` (which `yay` invokes internally for `pacman`) ignore or block unprivileged `ptrace(2)` attachment. Start `graftcp` as root and drop back to your user for the traced command:

```sh
sudo graftcp -u "$USER" sudo pacman -Syu
sudo graftcp sudo -u "$USER" yay
```

Alternatively, grant `cap_sys_ptrace` and `cap_sys_admin` to a dedicated copy of the binary (be mindful of the security implications on multi-user machines):

```sh
cp "$(command -v graftcp)" ./graftcp-cap
sudo setcap 'cap_sys_ptrace,cap_sys_admin+ep' ./graftcp-cap
./graftcp-cap yay
```

### Tracing fails with permission errors or `CLONE_UNTRACED`. What should I check?

- Linux can restrict `ptrace(2)` via [`/proc/sys/kernel/yama/ptrace_scope`](https://www.kernel.org/doc/Documentation/security/Yama.txt). Check its value if tracing is denied.
- On `x86-64`, `graftcp` attempts to clear `CLONE_UNTRACED` in the flags register for legacy `clone(2)` syscalls (both native 64-bit and compat `i386` tracees). This rewrite is specific to that syscall and architecture.

## Platform and Compatibility

### Does `graftcp` support macOS?

No. macOS's `ptrace(2)` does not provide the tracing primitives `graftcp` requires. See [issue #12](https://github.com/hmgle/graftcp/issues/12).

### What is `mgraftcp`, and what is the full configuration search order?

`mgraftcp` is a compatibility symlink to `graftcp` kept for existing scripts and configurations. New setups should use `graftcp` and `graftcp.conf`.

When `--config` is passed explicitly, `graftcp` reads only that file and fails if it cannot be opened (no fallback to default paths). Otherwise, it searches the following paths in order and loads the first regular file found:

1. `<executable-dir>/graftcp.conf`
2. `<executable-dir>/mgraftcp.conf`
3. `$XDG_CONFIG_HOME/graftcp/graftcp.conf` *(when `XDG_CONFIG_HOME` is set)*
4. `$XDG_CONFIG_HOME/mgraftcp/mgraftcp.conf` *(when `XDG_CONFIG_HOME` is set)*
5. `$HOME/.config/graftcp/graftcp.conf`
6. `$HOME/.config/mgraftcp/mgraftcp.conf`
7. `/etc/graftcp/graftcp.conf`
8. `/etc/mgraftcp/mgraftcp.conf`
