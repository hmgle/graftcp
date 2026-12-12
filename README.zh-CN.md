# graftcp

[English](./README.md) | **简体中文**

`graftcp` 可以把任意 Linux 命令发起的 TCP、DNS（UDP/53）和 UDP 流量重定向到 SOCKS5 或 HTTP 代理，且**不依赖 `LD_PRELOAD`**。

它通过 `ptrace(2)` 和 seccomp-BPF 在系统调用层直接拦截网络请求，因此对动态链接和静态链接程序（如 Go、Rust 编译出的二进制文件）都有效，且以单命令运行，无需额外常驻守护进程。

## 特性

- **适用于任意 Linux 可执行文件**：不依赖 `LD_PRELOAD`，同样支持 Go 等静态编译程序。
- **灵活的上游代理支持**：支持 SOCKS5（TCP 或 Unix domain socket）、HTTP CONNECT（支持可选账号密码认证）以及 `direct` 直连模式。
- **可选的 DNS 与 UDP 代理**：支持通过 `--enable-dns` 以 DNS-over-TCP 转发 UDP/53 查询，通过 `--enable-udp` 经 SOCKS5 UDP ASSOCIATE 转发通用 UDP 流量。
- **IP/CIDR 分流过滤**：支持 `--blackip-file`（指定网段直连）与 `--whiteip-file`（仅代理指定网段）。
- **单命令即用**：可直接包装单条命令，也可启动一个带代理环境的交互式 shell。

## 安装

### 预编译安装包（`.deb` / `.rpm` / `.tar.gz`）

可从 [GitHub Releases](https://github.com/hmgle/graftcp/releases/latest) 下载适用于 Linux `amd64`、`arm64`、`armv7`、`386` 的安装包（附 `SHA256SUMS`）。

### Arch Linux（AUR）

可直接安装 [AUR `graftcp` 稳定版包](https://aur.archlinux.org/packages/graftcp)，例如：

```sh
yay -S graftcp
```

### 从源码编译

需要 Linux、C 编译工具链（`gcc`、`make`）以及 [`local/go.mod`](./local/go.mod) 中指定的 Go 版本：

```sh
git clone https://github.com/hmgle/graftcp.git
cd graftcp
make
sudo make install
```

`make` 会生成 `local/graftcp`（如果未执行安装，将下面示例中的 `graftcp` 替换为 `./local/graftcp` 即可）。

## 快速上手

未配置任何代理时，`graftcp` 默认连接 `127.0.0.1:1080` 上的 SOCKS5 代理。

```sh
# 通过 SOCKS5 代理运行命令
graftcp --socks5 127.0.0.1:1080 curl https://example.com

# 通过 Unix socket SOCKS5 代理运行（例如 Tor）
graftcp --select_proxy_mode only_socks5 --socks5 unix:/path/tor.sock curl https://example.com

# 通过 HTTP 代理运行（账号密码可选）
graftcp --http_proxy http://user:pass@127.0.0.1:8080 git clone https://github.com/hmgle/graftcp.git

# 开启 DNS 代理，将 UDP/53 查询经代理以 TCP 发往上游（默认 1.1.1.1:53）
graftcp --enable-dns --dns-server 1.1.1.1:53 curl https://example.com

# 开启通用 UDP 代理（SOCKS5 UDP ASSOCIATE）
graftcp --enable-udp --socks5 127.0.0.1:1080 your-udp-client

# 对黑名单文件中的 IP/CIDR 直连（例如局域网网段）
graftcp --blackip-file example-blacklist-ip.txt curl https://example.com

# 启动一个带代理的交互式 shell
graftcp bash --rcfile <(echo 'PS1="(graftcp) $PS1"')
```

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
| `--config <path>` | — | 指定配置文件路径 |
| `--enable-debug-log` | `enable_debug_log` | 输出调试日志到 stderr |

## 配置文件

可以创建 `~/.config/graftcp/graftcp.conf`，免去每次手敲代理参数：

```ini
socks5 = 127.0.0.1:1080
dns_proxy = true
dns_server = 1.1.1.1:53
```

完整配置项参见 [`example-graftcp.conf`](./example-graftcp.conf)，IP/CIDR 列表格式参见 [`example-blacklist-ip.txt`](./example-blacklist-ip.txt) 与 [`example-whitelist-ip.txt`](./example-whitelist-ip.txt)（支持 `#` 注释）。

`graftcp` 按以下顺序查找配置文件（命中第一个即生效，命令行参数始终覆盖配置文件）：

1. `--config` 指定的路径
2. `<可执行文件目录>/graftcp.conf`
3. `$XDG_CONFIG_HOME/graftcp/graftcp.conf`
4. `$HOME/.config/graftcp/graftcp.conf`
5. `/etc/graftcp/graftcp.conf`

*（为保持兼容，上述位置不存在 `graftcp.conf` 时也会顺带检查对应的 `mgraftcp.conf`。）*

## 重要说明

- **Linux 与 `ptrace` 权限**：需要 Linux 3.8+（`PTRACE_O_EXITKILL`）以及对目标进程执行 `ptrace(2)` 的权限。运行 `sudo` / `yay` 或遇到 `ptrace_scope` 报错时，请参阅 [常见问题](./doc/faq.zh-CN.md#权限与进程跟踪)。
- **回环与局域网流量**：默认忽略回环与未指定本地目标地址（`127.0.0.0/8`、`0.0.0.0`、`::1`、`::/128`）；私有局域网网段（`10.0.0.0/8`、`192.168.0.0/16` 等）默认**不会**忽略，如需直连请写入 `--blackip-file`。
- **纯 IP 转发与规则分流代理（Clash/mihomo、sing-box、TUN Fake-IP）**：由于 `graftcp` 在域名解析完成后才拦截 socket syscall，发给上游代理的目标始终是 **`IP:port`** 而不是域名。同时启用 `--enable-dns` 时，UDP/53 查询还会绕过 TUN 的 DNS 劫持（如 Fake-IP），经 `--dns-server` 返回真实 IP。因此上游代理无法仅凭目标地址直接命中域名规则；建议在上游代理开启 TLS SNI / HTTP `Host` 流量嗅探（或依赖 IP/GeoIP 规则），并配合 `--blackip-file` 跳过直连网段。详见 [常见问题](./doc/faq.zh-CN.md#与规则分流代理或-tun-fake-ip-同时使用)。
- **DNS 与 UDP 默认关闭**：`--enable-dns` 与 `--enable-udp` 均需按需显式启用。

## 更多文档

- [**架构原理与技术细节**](./doc/architecture.zh-CN.md) — TCP、DNS-over-TCP、通用 UDP、IPv6、代理选择、描述符跟踪机制及边界限制。
- [**常见问题与排障**](./doc/faq.zh-CN.md) — 与规则分流代理 / TUN Fake-IP 配合、DNS 防投毒、`sudo`/`yay`、`ptrace_scope`、macOS 与 `mgraftcp` 兼容说明。
- [**更新日志**](./CHANGELOG.md) — 版本变更记录。

## 致谢

- [maybe](https://github.com/p-e-w/maybe)、[proxychains](http://proxychains.sourceforge.net/) 和 [proxychains-ng](https://github.com/rofl0r/proxychains-ng) 提供的灵感
- [strace](https://strace.io/)
- [uthash](https://troydhanson.github.io/uthash/)

## 许可证

Copyright &copy; 2016, 2018-2026 Hmgle &lt;dustgle@gmail.com&gt;

本项目依据 [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html) 开源发布。
