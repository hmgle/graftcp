# 常见问题与排障

[English](./faq.md) | **简体中文** | [返回 README](../README.zh-CN.md)

## 与规则分流代理或 TUN Fake-IP 同时使用

### 为什么配合规则分流代理（Clash/mihomo、sing-box 等）使用时，上游域名规则没有命中？

`graftcp` 在 Linux syscall 层拦截 `connect(2)`，此时目标进程已经把域名解析成 IP 地址，因此 `graftcp` 发给上游 SOCKS5 / HTTP 代理的目标始终是 `IP:port`，而不是域名。

开启 `--enable-dns` 后，UDP/53 查询会被重定向到 `graftcp` 内嵌本地端口并经代理发给 `--dns-server`（默认 `1.1.1.1:53`），返回真实 IP。

由于上游代理收到的目标是纯 IP：

- 仅依赖请求目标地址的域名规则（`DOMAIN`、`DOMAIN-SUFFIX`、`GEOSITE`）无法直接命中。
- 对于 HTTPS/HTTP 流量，建议在**上游代理开启流量嗅探（`sniffer`）**，通过提取 TLS SNI 或 HTTP `Host` 还原域名，即可恢复域名分流。
- 对于非 TLS/HTTP 流量（或未开嗅探时），上游代理会退化为按 IP / GeoIP 规则分流。
- 如需让特定网段或直连目标完全不经过代理，可将其 IP/CIDR 写入 `--blackip-file`（`-b`）。

### 为什么在 TUN Fake-IP 模式下，开启 `graftcp --enable-dns` 后会解析出真实 IP 而不是 `198.18.0.0/15`？

在 TUN + Fake-IP 模式下，TUN 网卡会劫持发往外部的 UDP/53 查询，直接返回 `198.18.0.0/15` 假 IP。

开启 `--enable-dns` 后，`graftcp` 在数据包进入 TUN 之前就把 UDP/53 改写到 `127.0.0.1` 本地端口，再经代理以 TCP 发往 `--dns-server`，从而绕过 TUN 的 DNS 劫持，拿到真实 A/AAAA 记录。

- **适用场景**：单个命令遇到拒绝 `198.18.0.0/15` 保留地址的工具（如带 SSRF 防护的 SDK）、需要跨代理重启缓存真实 IP、或排查真实 IPv4/IPv6 解析记录时非常有用。
- **何时关闭**：日常访问且希望享受 TUN Fake-IP 零延迟解析和完整国内直连/CDN 调度时，直接走 TUN 即可，或给 `graftcp` 传 `--disable-dns`。

## DNS 与本地地址

### 遇到 DNS 缓存投毒，`graftcp` 能处理吗？

可以。使用 `--enable-dns` 将 UDP/53 查询以 DNS-over-TCP 经代理转发，并用 `--dns-server` 指定上游解析器（默认 `1.1.1.1:53`）。[`dnscrypt-proxy`](https://github.com/jedisct1/dnscrypt-proxy) 等专用工具同样是很好的补充。

### `graftcp` 会重定向 `localhost` 或局域网地址吗？

- **回环与未指定本地地址**（`127.0.0.0/8`、`0.0.0.0`、`::1`、`::/128`）默认忽略。传入 `--not-ignore-local`（`-n`）可一并代理（如果代理本身监听在回环地址上，请避免开启，以免产生回环死循环）。
- **私有局域网网段**（如 RFC 1918 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）默认**不会**忽略，如需直连请写入 `--blackip-file`（`-b`）。
- 如果只想代理特定 IP/CIDR，可使用 `--whiteip-file`（`-w`）。两类文件均支持 `#` 注释和前后空白。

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
- 在 `x86-64` 上，`graftcp` 会尝试清除传统 `clone(2)` 系统调用标志寄存器中的 `CLONE_UNTRACED`，该处理仅针对该架构与该系统调用。

## 平台与兼容性

### 支持 macOS 吗？

不支持。macOS 的 `ptrace(2)` 缺少 `graftcp` 所需的跟踪能力，详见 [issue #12](https://github.com/hmgle/graftcp/issues/12)。

### `mgraftcp` 是什么？

`mgraftcp` 是指向 `graftcp` 的兼容别名符号链接，用于兼容既有脚本和配置。在找不到 `graftcp.conf` 时，`graftcp` 也会继续按顺序查找 `mgraftcp.conf`（仓库中也保留了 `example-mgraftcp.conf`）。新配置直接使用 `graftcp` 和 `graftcp.conf` 即可。
