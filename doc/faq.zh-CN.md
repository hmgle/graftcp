# 常见问题与排障

[English](./faq.md) | **简体中文** | [返回 README](../README.zh-CN.md)

## 与规则分流代理或 TUN Fake-IP 同时使用

### 为什么配合规则分流代理（Clash/mihomo、sing-box 等）使用时，上游域名规则没有命中？

`graftcp` 在 Linux syscall 层拦截 `connect(2)`，此时目标进程已经把域名解析成 IP 地址，因此 `graftcp` 发给上游 SOCKS5 / HTTP 代理的目标始终是 `IP:port`，而不是域名。

同时开启 `--enable-dns` 时，`graftcp` 会按当前代理选择策略将 UDP/53 查询经 DNS-over-TCP 转发给 `--dns-server`（默认 `1.1.1.1:53`），目标进程随后连向上游解析器返回的 IP。

由于上游代理收到的目标是纯 IP：

- 仅依赖请求目标地址的域名规则（`DOMAIN`、`DOMAIN-SUFFIX`、`GEOSITE`）无法直接命中。
- 对于 HTTPS/HTTP 流量，建议在**上游代理开启流量嗅探（`sniffer`）**，通过提取 TLS SNI 或 HTTP `Host` 还原域名，即可恢复域名分流。
- 对于非 TLS/HTTP 流量（或未开嗅探时），上游代理会退化为按 IP / GeoIP 规则分流。
- 如需让特定网段或直连目标完全不经过代理，可将其 IP/CIDR 写入 `--blackip-file`（`-b`）。

### 为什么在 TUN Fake-IP 模式下，开启 `graftcp --enable-dns` 后通常会解析出真实 IP 而不是 Fake-IP？

在常见的 TUN + Fake-IP 配置下，TUN 网卡会劫持发往外部的 UDP/53 查询，并从配置的 Fake-IP 地址池（常见为 `198.18.0.0/15`）返回假 IP。

开启 `--enable-dns` 后，`graftcp` 会截获目标进程的 UDP/53 查询，并通过 DNS-over-TCP 转发至 `--dns-server`。在常见的 TUN Fake-IP 配置下，这通常可以绕过本地 UDP DNS 劫持并返回上游解析器的记录；最终解析结果仍取决于上游解析器本身、`auto` 模式是否回退到直连，以及 TUN 是否同时配置了 TCP/53 劫持。

- **适用场景**：单个命令遇到拒绝 Fake-IP 保留网段的工具（如带 SSRF 防护的 SDK）、需要跨代理重启缓存解析结果、或排查上游 IPv4/IPv6 解析记录时非常有用。
- **何时关闭**：如果希望沿用宿主 TUN 默认的 DNS 处理与分流行为，直接不使用 `graftcp` 运行，或传 `--disable-dns` 即可。

## DNS 与本地地址

### 遇到 DNS 缓存投毒，`graftcp` 能处理吗？

可以缓解常见的 UDP DNS 投毒或劫持问题。使用 `--enable-dns` 将 UDP/53 查询以 DNS-over-TCP 经代理转发，并用 `--dns-server` 指定上游解析器（默认 `1.1.1.1:53`）。需要注意的是，普通 DNS-over-TCP 本身不提供传输加密，也不提供 DNS 数据真实性校验（参见 [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033)）；[`dnscrypt-proxy`](https://github.com/jedisct1/dnscrypt-proxy) 等专用工具同样是很好的补充。

### `graftcp` 会重定向 `localhost` 或局域网地址吗？

- **回环与未指定本地地址**（`127.0.0.0/8`、`0.0.0.0`、`::1`、`::/128`）默认忽略。传入 `--not-ignore-local`（`-n`）可将目标进程自身发起的回环连接也一并转发至上游代理（`graftcp` 内嵌代理自身的出站连接不在跟踪范围内）。
- **私有局域网网段**（如 RFC 1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）默认**不会**忽略，如需直连请写入 `--blackip-file`（`-b`）。
- 如果只想代理特定 IP/CIDR，可使用 `--whiteip-file`（`-w`）。两类文件均支持 `#` 注释和前后空白；同时指定两类文件时 `--blackip-file` 优先（空的 `--whiteip-file` 会使所有目标直连）。

## 权限与进程跟踪

### 运行 `graftcp yay` 或 `graftcp sudo ...` 报错退出怎么办？

`sudo` 等 setuid 程序（`yay` 内部会调用 `sudo pacman`）会限制非特权进程对其进行 `ptrace(2)` 跟踪。可以用 root 启动 `graftcp`，再降权执行目标命令：

```sh
sudo graftcp -u "$USER" sudo pacman -Syu
sudo graftcp sudo -u "$USER" yay
```

也可以给一份二进制副本授予 `cap_sys_ptrace` 和 `cap_sys_admin`（多用户机器上请注意安全影响）：

```sh
cp "$(command -v graftcp)" ./graftcp-cap
sudo setcap 'cap_sys_ptrace,cap_sys_admin+ep' ./graftcp-cap
./graftcp-cap yay
```

### 跟踪报权限错误，或者进程使用了 `CLONE_UNTRACED` 怎么办？

- Linux 可能通过 [`/proc/sys/kernel/yama/ptrace_scope`](https://www.kernel.org/doc/Documentation/security/Yama.txt) 限制 `ptrace(2)`，遇到权限拒绝时请先检查该值。
- 在 `x86-64` 上，`graftcp` 会尝试清除传统 `clone(2)` 系统调用标志寄存器中的 `CLONE_UNTRACED`（涵盖原生 64 位与 `i386` 兼容进程），该处理仅针对该架构与该系统调用。

## 平台与兼容性

### 支持 macOS 吗？

不支持。macOS 的 `ptrace(2)` 缺少 `graftcp` 所需的跟踪能力，详见 [issue #12](https://github.com/hmgle/graftcp/issues/12)。

### `mgraftcp` 是什么？完整的配置文件查找顺序是什么？

`mgraftcp` 是指向 `graftcp` 的兼容别名符号链接，用于兼容既有脚本和配置。新配置直接使用 `graftcp` 和 `graftcp.conf` 即可。

显式指定 `--config` 时，`graftcp` 只读取该文件，若无法打开会直接报错，不会自动回退到默认路径。未指定 `--config` 时，按以下完整顺序查找并加载第一个存在的普通文件：

1. `<可执行文件目录>/graftcp.conf`
2. `<可执行文件目录>/mgraftcp.conf`
3. `$XDG_CONFIG_HOME/graftcp/graftcp.conf` *（当 `XDG_CONFIG_HOME` 非空时）*
4. `$XDG_CONFIG_HOME/mgraftcp/mgraftcp.conf` *（当 `XDG_CONFIG_HOME` 非空时）*
5. `$HOME/.config/graftcp/graftcp.conf`
6. `$HOME/.config/mgraftcp/mgraftcp.conf`
7. `/etc/graftcp/graftcp.conf`
8. `/etc/mgraftcp/mgraftcp.conf`
