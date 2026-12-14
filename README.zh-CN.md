# usque-rs

[English](README.md) | 简体中文

一个基于 Rust 实现的独立 Cloudflare WARP MASQUE 客户端。支持在 Linux、macOS 和 Windows 上创建原生 TUN 网卡、通过 HTTP/3 或 HTTP/2 CONNECT 代理 TCP 流量，或运行内置用户态 IP 协议栈（支持 SOCKS5 UDP 与隧道内 DNS）。可直接读取 [usque Go v5](https://github.com/Diniboy1123/usque/tree/v5.0.0) 及早期 Rust 版本的设备配置文件。

## 快速开始

你可以直接[下载 Linux 预编译版本](https://github.com/imYangliu/usque-rs/releases/latest)，或从源码编译。如需全部代理模式，请选择名称中**不带 `-tun`** 的 x86-64 或 AArch64 压缩包。将 `SHA256SUMS` 与压缩包下载到同一目录，解压前先执行 `sha256sum --check --ignore-missing SHA256SUMS` 校验完整性。小内存/路由器设备请参见[选择构建方式](#选择构建方式)。

如果已有私有的设备配置文件，以下命令会编译全功能版本、离线校验配置文件，并执行一次端到端连通性测试。使用预编译包时，将前两行替换为 `bin=./usque-rs` 即可。这些检查无需 TUN 设备，也无需 root 权限。

```sh
cargo build --locked --release --all-features
bin=./target/release/usque-rs
"$bin" -c config.json doctor --offline --json
"$bin" -c config.json doctor --probe --require-pq --json
"$bin" -c config.json socks -b 127.0.0.1 -p 1080
```

在另一个终端中，通过 SOCKS5（由代理端解析域名）发送测试请求：

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
```

确认输出中包含 `warp=on` 或 `warp=plus`。注意 trace 结果会包含你的公网 IP 地址，分享前请脱敏。如需测试 HTTP 代理，可运行 `http-proxy`，并在 curl 中使用 `--proxy http://127.0.0.1:8000`。

## 选择构建方式

在仓库根目录编译需要 Rust 1.88+、CMake 3.22+、C++17 编译器、Perl、Clang 与 libclang。关于编译依赖、各平台路由配置、OpenWrt 部署和隔离测试，请参见 [SETUP_NOTES.md](SETUP_NOTES.md)。

| `cargo build --locked --release` 后的参数 | 包含的子命令 |
| --- | --- |
| `--no-default-features` | Linux、macOS 和 Windows 下的 `nativetun`、`doctor`、`export`、`version` |
| 默认（不加参数） | 以上全部，外加 `register`、`enroll`、`account`、`l4-socks`、`l4-http-proxy` |
| `--features netstack` 或 `--all-features` | 以上全部，外加 `socks`、`http-proxy` 与 `doctor --probe` |

对于已预先配置好凭据的网关设备，可使用 `--no-default-features --features netstack`，包含全部代理模式，不含注册和账号管理功能。用户态 IP 代理和 L4 代理均不依赖内核 TUN 支持。运行 `usque-rs <command> --help` 可查看当前构建支持的选项。

## 选择数据路径

| 子命令 | 传输方式与用途 | 目标域名默认 DNS |
| --- | --- | --- |
| `nativetun` | 基于 CONNECT-IP 的原生 TUN 网卡，支持路由 IPv4 与 IPv6 | 由操作系统管理 |
| `l4-socks` | 多路复用 HTTP/3 或 HTTP/2 流上的 SOCKS5 CONNECT，仅支持 TCP | 宿主机直连 Quad9 |
| `l4-http-proxy` | 同上 L4 传输上的明文 HTTP/1 与 HTTPS CONNECT 代理 | 宿主机直连 Quad9 |
| `socks` | 基于 CONNECT-IP 的用户态 TCP 与 SOCKS5 UDP ASSOCIATE | 隧道内请求 Quad9 |
| `http-proxy` | 基于用户态 IP 协议栈的明文 HTTP/1 与 HTTPS CONNECT 代理 | 隧道内请求 Quad9 |

如果应用需要 UDP 或隧道内 DNS，请选择 `socks`；如果只有 TCP 流量且可以接受本地 DNS，请选择 `l4-socks`。所有代理模式默认仅监听回环地址（loopback），SOCKS 默认端口 1080，HTTP 默认端口 8000。若绑定到非回环地址，**必须**配置用户名和密码。代理认证凭据在本地客户端连接中以明文传输，请仅在可信网络中使用。

- 通过 `-b` 和 `-p` 修改监听地址和端口；`-p 0` 由系统分配可用端口（从启动日志读取实际绑定地址）。建议使用 `-u NAME --password-file FILE` 避免密码暴露在进程列表中；密码文件须为单行，并像设备配置文件一样妥善保护权限。
- 可重复指定 `-d IP` 来设置 DNS 服务器。用户态 IP 模式默认通过隧道发送这些 DNS 查询，除非显式加上 `-l`；配合 `-l --system-dns` 可改用宿主机系统解析器。L4 模式下只需 `--system-dns`，而 `--local-dns=false` 会限制客户端仅能连接纯 IP 目标。
- 可用 `-t 2s` 设置 DNS 超时、`--connect-timeout 15s` 设置建连超时、`--max-connections 256` 设置最大连接数。每个域名目标最多尝试 4 个不同地址、同时最多并发 2 个拨号；若首个地址无响应，250 ms 后启动下一个地址的拨号。
- 当操作系统文件描述符（FD）不足时，监听器会在 25 ms 到 500 ms 之间退避重试，同时保持现有客户端不断开并正常响应退出信号。请留意启动时针对进程软限制（soft limit）的告警；每个活跃的 UDP 关联也会额外占用一个本地 socket。
- 在 `socks` 和 `http-proxy` 模式下，`--tcp-buffers compact` 可将每条用户态 TCP 连接的收发缓冲区从 128/64 KiB 缩减为 32/16 KiB，每连接节省 144 KiB [缓冲区容量](SETUP_NOTES.md#userspace-tcp-memory)。大流量下载或高延迟链路建议保留默认的 `standard`，避免小窗口限制吞吐。
- SOCKS5 UDP 关联的生命周期与对应的 TCP 控制连接绑定，且仅接受单一客户端地址与端口。`--udp-timeout 60s` 会在上游 socket 空闲超时后将其关闭，收到下一条数据报时自动重建；设为 0 可禁用超时。仅支持未分片且长度不超过内层 MTU 的 SOCKS 数据报。
- 每个 UDP 关联最多同时执行 4 次 DNS 解析；发往同一域名和端口的数据报会合并共享进行中的解析并保持提交顺序。等待 DNS（含排队等待解析槽位）的数据报上限为 64 个。队列溢出与发送失败都会记录在[用户态计数器](SETUP_NOTES.md#userspace-counters)中。
- L4 模式按需建立共享的 HTTP/3 或 HTTP/2 会话。每条 TCP 连接独占一条流，独立控制流量。收到 `GOAWAY` 后，已有流继续优雅排空，新拨号会开启新会话。最多允许 4 条正在排空的旧会话与 1 条新会话共存；若全部 5 条均处于排空状态，新拨号会立即失败（返回 HTTP 503、SOCKS general failure 或 Rust 的 `WouldBlock`），待有槽位释放后自动恢复。会话中断会终止其上所有活跃 TCP 流，客户端绝不会重放应用层数据，也绝不会降级直连宿主机 TCP。

## 原生 TUN

所有构建都支持 `nativetun`。程序配置 MTU 和已启用的 IPv4 /32、IPv6 /128 地址，默认路由和 DNS 由你管理。使用 `-I`、`--no-iproute2` 或 `--no-auto-config` 可跳过接口自动配置。只有 Linux 支持 `--persist`。

- [Linux](SETUP_NOTES.md#native-tun-on-linux) 需要 `/dev/net/tun` 和网络管理权限。
- [macOS](SETUP_NOTES.md#native-tun-on-macos) 使用 `sudo ./usque-rs -c config.json nativetun`。省略 `-n` 或传 `-n utun` 时由内核分配名称。用日志中的实际接口名替换 `utun7`，可用 `sudo route add -host 1.1.1.1 -interface utun7` 只测试一个目标。
- [Windows](SETUP_NOTES.md#native-tun-on-windows) 需要管理员权限。将与程序架构匹配的 [wintun.dll](https://www.wintun.net/) 放在可执行文件旁，或用 `--wintun-dll PATH` 指定。运行 `.\usque-rs.exe -c config.json nativetun`，默认网卡名为 `usque`。可用 `netsh interface ipv4 add route 1.1.1.1/32 usque store=active` 添加临时路由。

测试前先确认没有同目标的主机路由，并确保外层连接仍走原有出口。测试后按上述平台链接中的步骤清理。

## 检查与管理设备

`-c PATH` 默认指向 `config.json`，放在子命令前后均可。设备凭据、导出文件与恢复文件均属私密信息，请勿提交到版本控制。在 Unix 上，新写入的文件统一使用 `0600` 权限并在目标目录内原子替换。

| 子命令 | 作用 |
| --- | --- |
| `doctor --offline` | 离线校验本地私钥、SPKI Pin 格式、隧道地址、所选端点及传输参数，不发起网络请求。 |
| `doctor` | 校验 TLS 公钥并建立 CONNECT-IP 会话，输出传输协议、密钥交换组、握手耗时与可用内层 IP 载荷上限。 |
| `doctor --probe` | 在此基础上，通过隧道内 `1.1.1.1` 解析 A / AAAA，校验 HTTPS 证书并验证双栈 WARP 出口。 |
| `export -o go.json` | 导出 Go v5 兼容的 SEC1 格式设备配置，拒绝覆盖已存在文件。 |
| `register` | 确认接受条款后注册新设备；覆盖已有配置文件前会提示确认。 |
| `enroll` | 使用当前设备私钥刷新现有设备注册信息。 |
| `enroll --regen-key` | 生成新私钥并重新注册（可能导致同一设备的其他副本断连）。 |
| `enroll --resume` | 使用已保存的待恢复凭据重试中断的注册/更新，不重复注册新设备或轮换密钥。 |

诊断命令支持 `--json`，会在 stdout 输出单条 JSON 结果并在失败时以非零状态码退出，日志输出到 stderr。离线检查仅验证本地文件；在线握手会验证服务器 Pin；只有启用 `--probe` 才会真正测试数据通路。

注册前须同意 [Cloudflare 服务条款](https://www.cloudflare.com/application/terms/)，仅在已阅读同意后使用 `--accept-tos`。如需传入 Access JWT 断言，建议优先使用 `--jwt-file FILE`。`register` 与 `enroll --regen-key` 默认使用 `--key-type secp256r1`，也支持 `secp384r1`（P-384）。输入私钥兼容未加密的 base64 编码 SEC1 或 PKCS#8 DER 格式。刷新时会保留未知的 Go 字段和已配置的 HTTP/2 端点。

在修改远端密钥前，客户端会在配置文件旁保存 `CONFIG.pending`。若 PATCH 请求或本地写盘失败，请同时保留两个文件，并用相同的 `-c CONFIG` 运行 `enroll --resume`（如有需要可重复传入 `-n NAME`）。若注册在服务端返回 ID 和 token 之前就已中断，仅凭 `.pending` 文件无法恢复该账号，请在私密环境下检查后再决定是否移走。

### 管理 WARP 账号

以下命令需要默认启用的 `registration` 功能，使用 `-c PATH` 指定的设备 ID 和访问令牌。文本和 JSON 输出都可能包含完整的许可证密钥，请勿公开分享。

| 命令 | 作用 |
| --- | --- |
| `usque-rs account info [--json]` | 查看当前账号。根据账号类型显示 WARP+ 配额或所属组织等信息。加上 `--json` 输出单个对象。 |
| `usque-rs account devices [--json]` | 列出已绑定的设备和激活状态。加上 `--json` 输出一个数组。 |
| `usque-rs account set --license-file FILE` | 从私密文件读取 WARP+ 许可证密钥，绑定当前设备并保存到本地配置。 |
| `usque-rs account set <LICENSE-KEY>` | 直接传入密钥，兼容 Go 版。密钥可能出现在命令历史和进程列表中。 |
| `usque-rs account reset` | 解绑当前设备，并从本地配置中移除许可证密钥。 |

两种密钥来源只能选一种。建议使用文件，文件中只写一行非空密钥，密钥最长 255 字节。密钥不能包含空白字符或控制字符。`set` 和 `reset` 都会在远端操作成功后原子替换本地配置。若提示远端已更新但本地保存失败，请先用 `account info` 核对远端状态，再检查本地文件，避免直接重试。

## 传输控制参数

默认通过 QUIC 使用 HTTP/3。给 `nativetun`、`socks`、`http-proxy`、`l4-socks`、`l4-http-proxy` 或 `doctor` 加上 `--http2`，即可通过 TLS/TCP 使用 HTTP/2。所有构建都内置这两种传输协议，包括 `--no-default-features`。各构建可用的命令见上表。

```sh
usque-rs doctor --http2 --json
usque-rs doctor --probe --http2 --json  # 需要 netstack
usque-rs l4-socks --http2
```

HTTP/2 读取 Go v5 的 `endpoint_h2_v4`，缺省时使用 `162.159.198.2`。使用 `-6` 时必须配置 `endpoint_h2_v6`。默认端口为 443。`--max-udp-payload`、`--no-pmtud` 和 `--congestion-control` 仅对 HTTP/3 生效。HTTP/2 下，`doctor` 报告 `transport=http2` 和 `udp_pmtu=null`，`max_ip_datagram` 取内层链路 MTU（1280 字节）。

- TLS 握手期间使用注册下发的 SPKI Pin 校验服务端身份，**没有关闭 Pin 校验的开关**。默认提供 `X25519MLKEM768` 混合后量子密钥交换并允许回退经典算法；加上 `--require-pq` 则外层 TLS 仅允许混合后量子组。设备 ECDSA 密钥与隧道内应用自行协商的 TLS 彼此独立。
- 外层连接默认走 IPv4，`-6` 切换为 IPv6 端点，`-P` 修改外层端口（HTTP/3 用 UDP，HTTP/2 用 TCP），`-s` 修改 SNI。在 IP 隧道模式下，`-F` 禁用内层 IPv4，`-S` 禁用内层 IPv6，至少需保留一个内层地址族。
- 默认 QUIC 拥塞控制算法为 CUBIC。如需在特定链路上对比 BBR2，可在代理、`nativetun` 或 `doctor` 上加 `--congestion-control bbr2`。驱动在遵守 `quiche` 给出的未来发送时刻（pacing）的同时持续收包；Linux 上优先使用单调 `timerfd`，其他平台回退到 Tokio 定时器（极短间隔下可能略增延迟）。
- 默认内层 MTU 为 1280。用户态 TCP 使用固定 MSS，仅开启 IPv4 时允许 576–1280，启用 IPv6 时须为 1280。Native TUN 支持更大的 MTU，并在超长时按规范回发 ICMP Packet Too Big；启用 IPv6 时路径必须支持至少 1280 字节内层载荷。
- `--max-udp-payload` 默认将 PMTU 发现上限设为 1452。在 Linux 上，若内核上报了初始路由 MTU，探测上限还会自动限制在「路由 MTU 减去 IP/UDP 头」以内。`-i` 与 `--initial-packet-size` 作为该**上限**的兼容别名保留（注意 Go v5 中表示初始包大小）；设为 0 恢复默认值。`--no-pmtud` 则固定使用外层上限。具体可用内层载荷可通过 `doctor` 查看。
- `-k 30s` 控制 keepalive 周期（设为 0 禁用），默认空闲超时 90 秒；时长参数支持纯秒数或带单位写法（如 `500ms`）。IP 隧道会在建连期间暂存首个触发数据包、以有界指数退避重连，并自动淘汰过期流量。`--always-reconnect` 启动即建连并在空闲时持续重连；`--stats-period 0` 关闭周期统计日志。
- 可选的 `--on-connect` 和 `--on-disconnect` 可执行文件会在受限环境变量中接收[连接上下文](SETUP_NOTES.md#hooks)。TUN 与用户态 IP 模式按会话触发 Hook，L4 模式按选中的连接流触发。

端口转发尚未实现。行为验证与性能基准方法请参见 [docs/validation.md](docs/validation.md)。

## 项目状态

本分支延续自 [Diniboy1123 的 usque-rs](https://github.com/Diniboy1123/usque-rs)（[usque](https://github.com/Diniboy1123/usque) 的 Rust 移植版），与 Cloudflare 没有任何关联或背书。服务端行为可能随时变化，请负责任地使用并遵守其服务条款。本软件基于 [MIT 许可证](LICENSE.md)提供，不附带任何担保。如发现安全问题请私下报告，切勿在公开报告中泄露凭据、trace 日志或订阅信息。
