# FAQ and Troubleshooting

**English** | [简体中文](./faq.zh-CN.md) | [Back to README](../README.md)

## Using `graftcp` with Rule-Based Proxies and TUN Fake-IP

### Why don't domain rules in my upstream proxy (Clash/mihomo, sing-box, etc.) match when using `graftcp`?

`graftcp` intercepts `connect(2)` at the Linux syscall level, after the application has already resolved hostnames to IP addresses. As a result, `graftcp` always forwards `IP:port` (never a hostname) to the upstream SOCKS5 or HTTP proxy.

When you also enable `--enable-dns`, UDP/53 DNS queries are redirected to `graftcp`'s embedded local listener and forwarded over the proxy to `--dns-server` (default `1.1.1.1:53`), returning real IP addresses.

Because the upstream proxy only receives an IP target:

- Pure target-address domain rules (`DOMAIN`, `DOMAIN-SUFFIX`, `GEOSITE`) will not match from the SOCKS5/HTTP request alone.
- For HTTPS/HTTP traffic, **enable traffic sniffing (`sniffer`)** on the upstream proxy so it can extract the hostname from TLS SNI or HTTP `Host` headers and match domain rules again.
- For non-TLS/non-HTTP traffic (or without sniffing), the upstream proxy falls back to IP/GeoIP rules.
- To keep specific networks or direct destinations from going through the proxy at all, list their IP/CIDR ranges in `--blackip-file` (`-b`).

### Why does `graftcp --enable-dns` resolve real IPs instead of Fake-IPs (`198.18.0.0/15`) in TUN mode?

In a TUN + Fake-IP setup, the TUN driver hijacks UDP/53 traffic leaving the host and replies with synthetic Fake-IPs (such as `198.18.0.0/15`).

With `--enable-dns`, `graftcp` rewrites UDP/53 queries to `127.0.0.1` before packets ever reach the TUN interface, then forwards them over TCP through your proxy to `--dns-server`. This gives you real A/AAAA records rather than Fake-IPs.

- **When this helps**: Useful per command for tools that reject reserved `198.18.0.0/15` addresses (e.g., SSRF guards), cache resolved IPs across proxy restarts, or need real IPv4/IPv6 DNS records for debugging.
- **When to turn it off**: For everyday browsing behind a TUN proxy where you want zero-RTT Fake-IP lookups and full upstream domain/domestic CDN routing, either run without `graftcp` or pass `--disable-dns`.

## DNS and Local Addresses

### I am suffering from DNS cache poisoning. Can `graftcp` protect DNS?

Yes. Pass `--enable-dns` to forward UDP/53 queries as DNS-over-TCP through the configured proxy, and use `--dns-server` to pick the upstream resolver (default `1.1.1.1:53`). Dedicated DNS tools such as [`dnscrypt-proxy`](https://github.com/jedisct1/dnscrypt-proxy) also remain good complements.

### Does `graftcp` redirect connections to `localhost` or LAN addresses?

- **Loopback and unspecified local addresses** (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::/128`) are ignored by default. Pass `--not-ignore-local` (`-n`) to proxy them too (avoid this if your proxy itself listens on loopback, or traffic may loop).
- **Private LAN ranges** (such as RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are **not** ignored by default. Put them in `--blackip-file` (`-b`) to connect directly.
- To proxy **only** specific IP/CIDR ranges, use `--whiteip-file` (`-w`). Both files support `#` comments and surrounding whitespace.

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
- On `x86-64`, `graftcp` attempts to clear `CLONE_UNTRACED` in the flags register for legacy `clone(2)` syscalls. This rewrite is specific to that syscall and architecture.

## Platform and Compatibility

### Does `graftcp` support macOS?

No. macOS's `ptrace(2)` does not provide the tracing primitives `graftcp` requires. See [issue #12](https://github.com/hmgle/graftcp/issues/12).

### What is `mgraftcp`?

`mgraftcp` is a compatibility symlink to `graftcp` kept for existing scripts and configurations. `graftcp` also continues to search `mgraftcp.conf` paths (and ships `example-mgraftcp.conf`) as fallbacks if no `graftcp.conf` is found. New setups should use `graftcp` and `graftcp.conf`.
