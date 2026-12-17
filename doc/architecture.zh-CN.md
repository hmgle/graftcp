# 架构原理与技术细节

[English](./architecture.md) | **简体中文** | [返回 README](../README.zh-CN.md)

本文档介绍 `graftcp` 在 Linux 用户态拦截 TCP、DNS 和 UDP 流量的实现原理、代理选择策略、内核交互以及已知边界行为。

## 总体结构

`graftcp` 以单进程方式运行，集成了两部分能力：

- 基于 `ptrace(2)` 的系统调用跟踪器（在支持的内核上自动启用 seccomp-BPF 过滤加速）
- 内嵌本地代理，将被拦截的连接按配置转发到 SOCKS5、HTTP CONNECT 或直连目标

由于拦截发生在 Linux syscall 层而不依赖 `LD_PRELOAD`，`graftcp` 同样适用于静态链接程序（例如 Go、Rust 编译出的二进制文件）。

## 流量拦截原理

### TCP

1. `graftcp` 启动内嵌本地 TCP listener，并用 `ptrace(2)` 跟踪目标命令。
2. 当目标进程调用 `connect(2)` 时，`graftcp` 按本地地址规则及 `--blackip-file` / `--whiteip-file` 判断是否需要重定向。
3. 需要代理的连接会在进程内路由表中记录原始目标 IP 和端口，并从 `127.0.0.0/8` 分配一个唯一 Loopback token IP。
4. `graftcp` 将目标进程的 `sockaddr` 改写为 `<token-ip>:<local-listener-port>`。
5. 内嵌 listener `accept()` 连接后，从 `LocalAddr()` 读取 token IP，查路由表还原原始目标，再通过配置的 SOCKS5、HTTP 代理或直连发起出站连接。
6. `connect(2)` 返回后，`graftcp` 会 best-effort 恢复目标进程原本的 `sockaddr` 缓冲区。

对于 IPv6 TCP `connect(2)`，`graftcp` 会将其改写为 IPv4-mapped loopback 地址（`::ffff:127.x.y.z`），从而复用同一套 token 路由表。

Loopback token 登记项会在本地 listener 成功 `accept()` 或空闲清理时回收，不保证覆盖每一个失败或放弃的连接。

### DNS（`--enable-dns`）

DNS 代理默认关闭。启用后：

1. `graftcp` 在 `127.0.0.1` 启动内嵌 UDP DNS listener；若 IPv6 回环可用，还会独立绑定 `[::1]` 端口（不可用时回退到 IPv4 DNS 端口对应的 `::ffff:127.0.0.1`）。
2. UDP `connect()`、`sendto()`、`sendmsg()`、`sendmmsg()` 中目的端口为 `53` 的请求会被改写到该内嵌 DNS listener。
3. 每个 DNS 查询 payload 会通过与 TCP 相同的代理选择路径，以 **DNS-over-TCP** 方式转发到 `--dns-server`（默认 `1.1.1.1:53`）。

DNS 关键行为：

- **优先于 IP 黑白名单与本地地址过滤**：UDP/53 改写先于本地地址过滤（`--ignore-local`）以及 `--blackip-file` / `--whiteip-file` 生效，以确保 `127.0.0.53:53` 等本机 stub resolver 查询也能被代理。
- **优先于通用 UDP**：同时启用 `--enable-dns` 与 `--enable-udp` 时，UDP/53 始终走 DNS-over-TCP 路径。
- **保留 `sockaddr` 改写**：与 TCP 和通用 UDP 不同，DNS 的 `sockaddr` 改写在 syscall 返回后会被刻意保留，以确保 musl 等会对照发送侧 `sockaddr` 校验响应来源的 resolver 能继续把内嵌 DNS 代理视为预期 peer。

### 通用 UDP（`--enable-udp`）

通用 UDP 代理默认关闭。启用后：

1. `graftcp` 启动一个独立的内嵌 UDP listener。
2. UDP `connect()`、`sendto()`、`sendmsg()`、`sendmmsg()` 的目的地址会被改写为 loopback token endpoint。
3. 内嵌 UDP listener 将 token 映射回原始目标地址：选中 SOCKS5 时通过 **SOCKS5 UDP ASSOCIATE** 转发；在 `direct` 模式或回退场景下通过直连 UDP 转发。

UDP 注意事项：

- **connected / corked socket 的映射保留**：成功执行 `connect()` 或使用 cork 发送后，内核可能保留目的地址，相应映射会保留至 `graftcp` 退出（即使 socket 已关闭）。一旦观察到 socket 启用 `UDP_CORK`，即使随后关闭 cork，该 socket 后续发送的映射也会保留。`sendmmsg()` 部分成功时可能隐藏 `msg_len` 回写失败的发送项，因此 corked 批次可能多保留一条映射。长运行进程如果持续以这种方式访问大量不同 IP:port，映射会累积（空闲清理仅扫描临时路由）。
- **对端地址透明性**：`connect()` / `sendto()` / `sendmsg()` / `sendmmsg()` 返回后会 best-effort 恢复地址缓冲区，但强依赖 `recvfrom()` 返回原始远端地址的客户端仍可能无法获得完整透明性。
- **IPv6 mapped-token 限制**：UDP socket 连接到 IPv4-mapped loopback token 后只能向 IPv4 目的地址发送数据，批量 `sendmmsg()` 也受此限制。

## 纯 IP 转发语义与上游分流影响

因为 `graftcp` 在 socket syscall 层工作，目标进程在调用 `connect(2)` 前就已经完成了域名解析。因此：

- `graftcp` 发往上游 SOCKS5 / HTTP 代理的目标地址始终是 **IP:port**，而不是域名。
- 开启 `--enable-dns` 后，`graftcp` 会截获目标进程的 UDP/53 查询，并按当前代理选择策略以 DNS-over-TCP 转发至 `--dns-server`；目标进程拿到的是上游解析器实际返回的地址，后续建连时 `graftcp` 不会把代理目标还原回域名。
- 上游如果是规则分流代理（如 Clash/mihomo、sing-box），基于请求目标的域名规则无法直接命中，需要依赖上游的流量嗅探（TLS SNI / HTTP `Host`）或回退到 IP/GeoIP 规则。

关于与 TUN Fake-IP 或规则分流代理配合使用的实践建议，请参见 [常见问题与排障](./faq.zh-CN.md#与规则分流代理或-tun-fake-ip-同时使用)。

## 代理选择策略与地址规则

`--select_proxy_mode` 决定出站拨号策略（未配置的代理会被跳过）：

| 模式 | TCP 与 DNS-over-TCP | 通用 UDP（`--enable-udp`） |
| :--- | :--- | :--- |
| `auto`（默认） | SOCKS5 → HTTP → 直连 | SOCKS5 → 直连 |
| `random` | 在已配置的 SOCKS5 / HTTP 中随机选一个（拨号失败不回退） | SOCKS5 → 直连 |
| `only_socks5` | 仅 SOCKS5 | 仅 SOCKS5 |
| `only_http_proxy` | 仅 HTTP | 拒绝（HTTP CONNECT 不支持 UDP） |
| `direct` | 仅直连 | 仅直连 |

> **关于 `auto` 模式直连回退**：在 `auto` 模式下，如果已配置的所有代理都拨号失败，TCP、DNS-over-TCP 以及通用 UDP 最终都会回退为**直连**。如果不允许流量意外绕过代理，请使用 `--select_proxy_mode only_socks5` 或 `only_http_proxy`。

其他地址规则：

- **隐含 SOCKS5 默认值**：当 `--socks5` 与 `--http_proxy` 均未配置且模式不是 `direct` 时，默认回退到 SOCKS5 `127.0.0.1:1080`。配置任意代理或设为 `direct` 都会禁用该隐含默认值，因此单独配置 `--http_proxy` 时不会去连 SOCKS5，`direct` 模式也无需解析代理地址。
- **SOCKS5 Unix socket**：`--socks5` 对 TCP CONNECT 同时支持 TCP 地址（`127.0.0.1:1080`）和 Unix socket（`unix:/path/tor.sock` 或 `/path/tor.sock`）。SOCKS5 UDP ASSOCIATE 仍要求 TCP SOCKS5 endpoint。
- **HTTP 代理格式**：`--http_proxy` 支持 `host:port` 或 `http://[user:pass@]host:port`；不支持连向代理本身的 `https://` TLS。

## 内核要求、跟踪机制与边界行为

- **最低内核版本**：需要 Linux 3.8+（依赖 `PTRACE_O_EXITKILL`；如果 tracer 异常退出，内核会终止被跟踪进程）。
- **seccomp-BPF 加速**：在支持的内核上自动安装 seccomp-BPF 过滤器，仅让必要的网络、描述符管理（`close`、`close_range`、`dup*`、`fcntl`、`ioctl`）以及进程创建（`clone`、`clone3`、`fork`、`vfork`、`unshare`）相关 syscall 陷入 tracer，同时在 BPF 中直接放行不带目标地址的已连接 `send()`/`sendto()` 以及无需处理的 `i386` `SYS_socketcall` 子调用；不支持时自动回退为全 syscall 停点，无需手动配置。
- **权限限制**：受标准 `ptrace(2)` 权限约束（Yama `ptrace_scope`、setuid 程序、Linux capabilities）。
- **IPv6 双栈要求**：TCP 与通用 UDP 的 token 路由使用 `::ffff:127.x.y.z`，要求双栈 socket；强依赖 `IPV6_V6ONLY=1` 的 socket 不在 token 路由支持范围内（原生 IPv6 UDP/53 DNS 在 `[::1]` 可用时走独立 listener）。
- **文件描述符跟踪与 `CLONE_FILES`**：跟踪 `dup*`、`fcntl`（`F_DUPFD*`、`F_SETFD`）、`ioctl`（`FIOCLEX`、`FIONCLEX`）、`close`，以及编译头文件支持时的 `close_range()`（含 `CLOSE_RANGE_UNSHARE` 和 `CLOSE_RANGE_CLOEXEC`）。通过 `CLONE_FILES` 创建的任务（`clone`/`clone3`）共享同一份带引用计数的描述符表，并在 `unshare(CLONE_FILES)`、`close_range(..., CLOSE_RANGE_UNSHARE)` 或 `execve()` 时拆分为独立副本；`fork`/`vfork` 以及不带 `CLONE_FILES` 的 `clone` 则复制父任务的描述符表。通过 `SCM_RIGHTS` 接收的描述符以及经 `io_uring` 提交的 socket 操作会绕过 syscall 级拦截。
- **fork 与创建事件竞态**：若子进程在父进程创建事件到达前先停下，`graftcp` 会暂缓恢复子进程以等待父进程同步描述符表；若创建事件丢失，或并发 fork 复用 PID 导致无法确定创建者，`graftcp` 会告警并恢复子进程，继承的 socket 可能绕过重定向。
- **32 位兼容支持**：原生 `i386` 构建同时支持直接 syscall 与 `SYS_socketcall` 多路复用；在 `x86_64` 与 `arm64` 上，`graftcp` 还支持跟踪 32 位兼容进程（`i386` 含 `SYS_socketcall`，以及 32 位 ARM EABI）并解析 32 位 `msghdr`/`mmsghdr` 布局；不支持的 ABI（如 `x32`）安全放行，不与原生 syscall 编号冲突。

## 后续计划

- 虚拟化 `getpeername()` / `getsockname()`，使被跟踪程序看到原始远端地址而非 loopback token 地址。
