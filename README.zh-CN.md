# graftcp

[English](./README.md) | **简体中文**

`graftcp` 可以将任意 Linux 命令发起的 TCP 连接重定向到 SOCKS5 或 HTTP 代理，无需 `LD_PRELOAD`，并支持可选的 DNS-over-TCP 转发和 SOCKS5 UDP 代理。

## 特性

- **不依赖 `LD_PRELOAD`**：通过 `ptrace(2)` 与 seccomp-BPF 在系统调用层拦截网络请求，Go、Rust 等静态编译程序同样适用。
- **灵活的上游代理**：支持 SOCKS5（TCP 或 Unix domain socket）、HTTP CONNECT（支持可选账号密码认证）以及 `direct` 直连模式。
- **可选的 DNS 与 UDP**：支持通过 `--enable-dns` 以 DNS-over-TCP 转发 UDP/53 查询，通过 `--enable-udp` 经 SOCKS5 UDP ASSOCIATE 转发通用 UDP 流量。
- **IP/CIDR 分流过滤**：支持 `--blackip-file`（指定网段直连）与 `--whiteip-file`（仅代理指定网段）。
- **单命令即用**：无需额外守护进程，可直接包装单条命令或启动带代理环境的交互式 shell。
- **跟踪后台连接**，即使脚本已经退出。开启 `--enable-debug-log`，即可查看 `graftcp` 处理的 TCP 连接的目标地址。

## 安装

### 预编译安装包（`.deb` / `.rpm` / `.tar.gz`）

可从 [GitHub Releases](https://github.com/hmgle/graftcp/releases/latest) 下载适用于 Linux `amd64`、`arm64`、`armv7`、`386` 的安装包（附 `SHA256SUMS`）。

### Arch Linux（AUR）

可直接安装 [AUR `graftcp` 稳定版包](https://aur.archlinux.org/packages/graftcp)：

```sh
yay -S graftcp
```

### 从源码编译

需要 Linux、C 编译工具链（`gcc`、`make`）以及 [`local/go.mod`](https://github.com/hmgle/graftcp/blob/master/local/go.mod) 中指定的 Go 版本：

```sh
git clone https://github.com/hmgle/graftcp.git
cd graftcp
make
sudo make install
```

`make` 会生成 `local/graftcp`（如果未执行安装，将下面示例中的 `graftcp` 替换为 `./local/graftcp` 即可）。

## 快速上手

未配置任何代理时，`graftcp` 默认连接 `127.0.0.1:1080` 上的 SOCKS5 代理。

```bash
# 通过 SOCKS5 代理运行命令
graftcp --socks5 127.0.0.1:1080 curl https://example.com

# 通过 HTTP 代理运行（账号密码可选）
graftcp --http_proxy http://user:pass@127.0.0.1:8080 git clone https://github.com/hmgle/graftcp.git

# 开启 DNS 代理，将 UDP/53 查询以 DNS-over-TCP 经代理转发（默认上游 1.1.1.1:53）
graftcp --enable-dns --dns-server 1.1.1.1:53 curl https://example.com

# 启动一个带代理的交互式 Bash shell
graftcp bash --rcfile <(echo 'PS1="(graftcp) $PS1"')

# 通过 Unix socket SOCKS5 代理运行（如 Tor，且禁止失败回退直连）
graftcp --select_proxy_mode only_socks5 --socks5 unix:/path/tor.sock curl https://example.com

# 开启通用 UDP 代理（SOCKS5 UDP ASSOCIATE）
graftcp --enable-udp --socks5 127.0.0.1:1080 your-udp-client

# 对黑名单文件中的 IP/CIDR 直连（例如局域网网段）
graftcp --blackip-file /usr/share/doc/graftcp/examples/blacklist-ip.txt curl https://example.com
```

> **`auto` 模式的直连回退**：在默认模式（`--select_proxy_mode auto`）下，如果所有已配置代理都拨号失败，TCP、DNS-over-TCP 和通用 UDP 会回退为**直连**。若不允许流量意外绕过代理，请使用 `--select_proxy_mode only_socks5` 或 `only_http_proxy`。

### 脚本退出了，后台还在连哪里？

安装脚本打印了 `script done`，它的工作就结束了吗？试试这个离线示例。这里用 `--select_proxy_mode direct` 和 `--not-ignore-local` 跟踪本机回环连接，无需上游代理。

```bash
graftcp --select_proxy_mode direct --not-ignore-local --enable-debug-log \
  bash -c '(sleep 2; : >/dev/tcp/127.0.0.1/9) >/dev/null 2>&1 & echo "script done"'
```

Bash 打印 `script done` 后立即退出，`graftcp` 还在跟踪没有任何输出的后台任务。等待约 1 秒后，它会向 stderr 输出一次提示，列出仍在运行的被跟踪进程；约 2 秒后日志里会出现连接记录，随后终端提示符才会重新出现：

```text
graftcp: warning: command exited; waiting for 2 traced processes
graftcp:   PID ... (bash)
graftcp:   PID ... (sleep)
graftcp: proxying remains active; stopping graftcp also terminates remaining traced processes
[INFO] Request Token: ..., Source Addr: ..., Dest Addr: 127.0.0.1:9
```

即使本机 9 端口没有程序监听，连接被拒绝，你也能看到这次尝试。排查自己的脚本时，沿用平时的代理配置即可。

```bash
graftcp --enable-debug-log -- bash your-script.sh
```

`graftcp` 会等待所有被跟踪的后代进程退出，并保留主命令的退出码。`&`、`nohup` 和 `setsid` 通常不会解除跟踪；由 systemd 独立启动的服务通常不在跟踪范围内。若主命令退出 1 秒后仍有后台后代存活，`graftcp` 会向 stderr 提示一次，按 PID 排序最多列出 10 个进程（多线程按进程合并，短命辅助任务保持静默）。该提示为尽力输出（best-effort）：当 stderr 已满、不可写，或位于 FUSE、网络或无法识别的挂载时可能跳过。仍在运行的进程列表与 TCP 目标地址日志是两条独立线索，进程列表不能归因某次具体的 TCP 连接由哪个 PID 发起。

### 常用选项

完整参数列表可运行 `graftcp --help` 查看。

| 命令行选项 | 配置文件键名 | 说明 |
| :--- | :--- | :--- |
| `--socks5 <addr>` | `socks5` | SOCKS5 代理地址（`127.0.0.1:1080` 或 `unix:/path/tor.sock`） |
| `--socks5_username` / `--socks5_password` | `socks5_username` / `socks5_password` | SOCKS5 用户名 / 密码 |
| `--http_proxy <addr>` | `http_proxy` | HTTP 代理地址（`host:port` 或 `http://[user:pass@]host:port`） |
| `--select_proxy_mode <mode>` | `select_proxy_mode` | 代理选择模式：`auto`（默认）、`random`、`only_socks5`、`only_http_proxy`、`direct` |
| `--enable-dns` / `--disable-dns` | `dns_proxy` | 启用或禁用 UDP/53 DNS-over-TCP 代理（默认关闭） |
| `--dns-server <addr>` | `dns_server` | DNS 代理上游服务器（默认 `1.1.1.1:53`） |
| `--enable-udp` / `--disable-udp` | `udp_proxy` | 启用或禁用通用 UDP 代理（默认关闭） |
| `-b, --blackip-file <path>` | `blackip_file_path` | 文件中列出的 IP/CIDR 走直连 |
| `-w, --whiteip-file <path>` | `whiteip_file_path` | 仅代理文件中列出的 IP/CIDR |
| `--ignore-local` / `-n, --not-ignore-local` | `ignore_local` | 是否忽略回环与未指定本地地址（默认忽略） |
| `-u, --username <user>` | `username` | 降权并以指定用户运行目标命令 |
| `--config <path>` | — | 指定配置文件路径（文件不存在时直接报错，不回退默认路径） |
| `--enable-debug-log` | `enable_debug_log` | 输出调试日志到 stderr |

启用 `--enable-dns` 后，UDP/53 重定向优先于 `--blackip-file`、`--whiteip-file` 和本地地址过滤生效。

## 配置文件

可以创建 `~/.config/graftcp/graftcp.conf`，免去每次手敲代理参数：

```ini
socks5 = 127.0.0.1:1080
dns_proxy = true
dns_server = 1.1.1.1:53
```

示例文件可在 GitHub 查看（[`example-graftcp.conf`](https://github.com/hmgle/graftcp/blob/master/example-graftcp.conf)、[`example-blacklist-ip.txt`](https://github.com/hmgle/graftcp/blob/master/example-blacklist-ip.txt)、[`example-whitelist-ip.txt`](https://github.com/hmgle/graftcp/blob/master/example-whitelist-ip.txt)）；通过发行包安装后位于 `/usr/share/doc/graftcp/examples/`。

未指定 `--config` 时，`graftcp` 按以下顺序查找标准配置文件（命令行参数始终覆盖配置文件）：

1. `<可执行文件目录>/graftcp.conf`
2. `$XDG_CONFIG_HOME/graftcp/graftcp.conf`
3. `$HOME/.config/graftcp/graftcp.conf`
4. `/etc/graftcp/graftcp.conf`

*（为保持兼容，也会检查旧版 `mgraftcp.conf` 路径，完整查找顺序见 [常见问题](./doc/faq.zh-CN.md#mgraftcp-是什么完整的配置文件查找顺序是什么)。）*

## 重要说明

- **Linux 与 `ptrace` 权限**：需要 Linux 3.8+（`PTRACE_O_EXITKILL`）以及对目标进程执行 `ptrace(2)` 的权限。运行 `sudo` / `yay` 或遇到 `ptrace_scope` 报错时，请参阅 [常见问题](./doc/faq.zh-CN.md#权限与进程跟踪)。
- **回环与局域网流量**：默认忽略回环与未指定本地目标地址（`127.0.0.0/8`、`0.0.0.0`、`::1`、`::/128`）；私有局域网网段（`10.0.0.0/8`、`192.168.0.0/16` 等）默认**不会**忽略，如需直连请写入 `--blackip-file`。
- **纯 IP 转发与规则分流代理**：由于 `graftcp` 在域名解析完成后才拦截 socket syscall，发给上游代理的目标始终是 `IP:port` 而不是域名。开启 `--enable-dns` 后，UDP/53 查询会经 DNS-over-TCP 发往 `--dns-server`，在常见 TUN Fake-IP 配置下通常可以绕过本地 UDP DNS 劫持；关于上游域名分流与嗅探配置，请参见 [常见问题](./doc/faq.zh-CN.md#与规则分流代理或-tun-fake-ip-同时使用)。
- **DNS 与 UDP 默认关闭**：DNS 代理与通用 UDP 代理均需按需显式启用，可通过命令行参数（`--enable-dns` / `--enable-udp`）或在配置文件中设置（`dns_proxy = true` / `udp_proxy = true`）。
- **32 位兼容**：原生 `i386` 构建同时支持直接 syscall 与 `SYS_socketcall`，64 位 `graftcp` 也可跟踪 32 位兼容进程（`x86_64` 上的 `i386` 与 `arm64` 上的 32 位 ARM EABI）。

## 更多文档

- [**架构原理与技术细节**](./doc/architecture.zh-CN.md) — TCP、DNS-over-TCP、通用 UDP、代理选择矩阵、IPv6、描述符跟踪机制及边界限制。
- [**常见问题与排障**](./doc/faq.zh-CN.md) — 与规则分流代理 / TUN Fake-IP 配合、DNS 防投毒、`sudo`/`yay`、`ptrace_scope`、macOS 与 `mgraftcp` 兼容说明。
- [**更新日志**](./CHANGELOG.md) — 版本变更记录。

## 致谢

- [maybe](https://github.com/p-e-w/maybe)、[proxychains](http://proxychains.sourceforge.net/) 和 [proxychains-ng](https://github.com/rofl0r/proxychains-ng) 提供的灵感
- [strace](https://strace.io/)
- [uthash](https://troydhanson.github.io/uthash/)

## 许可证

Copyright &copy; 2016, 2018-2026 Hmgle &lt;dustgle@gmail.com&gt;

本项目依据 [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html) 开源发布。
