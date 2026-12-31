# 集成验收

[English](Verification.md) · [文档首页](Home.md) · [性能实测](Performance.md) · [协议与转发](Transports.zh-CN.md)

每轮验证记录源码修订号、编译特性、目标平台和对端版本。以下结果覆盖工作区测试、独立对端、交叉编译和设备验收。

## Windows 按 PID 分流与网卡验收

x64 工作区默认特性通过 2,516 项，全特性通过 2,663 项，仅启用 `std` 通过 2,174 项。三次运行均零失败，分别忽略 172、194、72 项。另有三项管理员实机验收通过。安装过滤器前、允许策略生效时及恢复出口后，IPv4、IPv6 两种 Wintun 数据报都识别出了对应的子进程 PID。本机 SOCKS5 和 TUN 桥接复用相同的数字规则。[PID 配置](Platform-Access.zh-CN.md#本机代理按-pid-分流)

验收记录包含普通令牌下的四项失败和提权后的输出。最后一项查询 PID 回调时返回 `NotFound`。两种架构都已核验 PE 架构、目录生成和 PDB 标识。验签脚本拒绝两份未签名目录和两次架构错配输入。[Windows 验收与性能记录](../benches/records/windows-pid-routing.zip)

## Windows TCP 与 Wintun 回归验证

Windows x64 运行了三种特性组合，各组单独统计。TCP、窗口回收、Wintun、拨号及 WFP 专项通过 84 项，跳过 2 项高权限用例。[本轮测试结果与性能原始记录](../benches/records/windows-relay-tuning.zip)

| 构建特性 | 通过 | 失败 | 忽略 |
| --- | ---: | ---: | ---: |
| 默认 | 2,511 | 0 | 172 |
| 全部特性 | 2,658 | 0 | 194 |
| 关闭默认特性，仅启用 `std` | 2,169 | 0 | 72 |

两项 Windows 回环回归测试覆盖接收窗口的生命周期。持续下载时，测试单独核对上传窗口能否恢复原值，以及下载计时器是否仍然有效。另一项测试占满全部许可，核对单流与多流缓冲区设置，确认预算用尽后下一个套接字保留原值。扩大接收队列的进程级申请预算为 24 MiB。[接收窗口测试](../src/common/stream/tcp/pool/window.rs)

在 Windows 运行 `cargo test --locked --all-features --lib -- common::stream::tcp::pool::window:: wintun::session::` 可复现队列与预留测试。运行 `python -B scripts/benchmark_records.py` 校验四内核对照记录。[TCP 测量](Performance.md)
Rust 1.97.0 和 1.100.1 的默认、全特性工作区通过数与忽略数一致。Rust 1.95.0 的最低版本检查覆盖全特性、`std`、`ip-tunnel` 和无默认特性的核心构建。C11、C++17 宿主测试分别链接并加载 Windows DLL。sing-box 互通通过 33 项，DNS 专项通过 9 项。其余独立对端、网络切换和 WireGuard 压测按各自过滤条件执行。测试集存在重合，表中列出三次独立命令的结果。

### 平台接入构建

本次平台接入构建在 Windows 11 x64 上使用锁定依赖运行，统计包含集成测试和文档测试。同一用例可能出现在多种特性组合中。忽略项需具备相应测试环境后单独运行。

| 构建特性 | 通过 | 失败 | 忽略 |
| --- | ---: | ---: | ---: |
| 默认 | 2,507 | 0 | 172 |
| 全特性 | 2,654 | 0 | 194 |
| 关闭默认特性，仅启用 `std` | 2,165 | 0 | 72 |

Rust 1.97.0 与 1.100.1 的默认和全特性结果相同，`std` 组使用 1.100.1。首次运行 1.97 时，本机 Windows 标准库目录为空，编译返回 `E0463`。按本机 Rust 发布清单校验标准库并解包到单独的 sysroot 后，两组完整复测均通过。[工作区记录](../benches/records/windows-platform-access.zip)

中间构建在新连接复制后立即半关闭的测试中触发了 Winsock 错误 10057。最终 Windows 单地址拨号等待 `ConnectEx` 完成并更新 `SO_UPDATE_CONNECT_CONTEXT`。该回归用例连续通过 32 次，覆盖 2,048 个连接。环形缓冲、队列、WFP、套接字和 TCP 专项通过 117 项，3 项需高权限。严格 Clippy、模块边界、核心构建、API 文档、C11 与 C++17 合约均通过。独立 sing-box 互通用例通过 33 项，Go 解析器互通通过 9 项。[Windows 拨号](../src/common/socket/connect_ex.rs) · [宿主合约](../tests/ffi_contract.c)

`cargo check --locked --workspace --all-features --tests` 已在 Windows ARM64、Linux x64、macOS ARM64、iOS ARM64、Android ARM64 和 x86-64、OHOS ARM64 目标通过。交叉编译覆盖 Rust 条件分支。各系统的运行时验证条件见下文。[本轮构建、结果与错误](../benches/records/windows-platform-access.zip) · [宿主接入](Platform-Access.zh-CN.md)

### 独立对端与压力测试

以下互通用例用 `--ignored` 单独运行。串行组和 DNS 组有 1 项网络变更测试重合。归档保留专项用例名及各测试对端的 SHA-256 摘要。上方工作区统计按特性组合分别列出。

| 测试对象 | 本轮 Windows 结果 |
| --- | --- |
| Concord 0.1.1+3、mihomo 1.19.36 | 两者均通过 Shadowsocks 客户端互通。mihomo 组还覆盖 UDP over TCP。 |
| sing-box 1.14.11 | 通过 33 项互通。另用 Windows 动态库验证 HTTP、SOCKS5 和 Shadowsocks 的 18 组 IPv6 代理端点。 |
| Go DNS 与网络切换 | 解析器专项通过 9 项，其中 8 项使用 Go 夹具，1 项检查网络代际变化。串行组通过 7 项网络切换和 1 项原生 Sudoku 互通。 |
| 独立协议对端 | HTTP/2 检查、Naive HTTP/3、CSTP、GPST、AmneziaWG、SSH UDP 与 Mieru 合计通过 8 项。Mieru 核对多种记录模式。 |
| 配置分流 | 通过 7 种文件格式、44 个域名、24 条进程匹配，以及进程名回退、UDP 发送端和 3 次多跳数据传输检查。 |
| Python 与记录复算 | Python 通过 207 项。复算脚本检查 7 组各 4 轮的日志，早期配对记录继续使用对应版本的校验规则。 |

两项需显式启用的 WireGuard 发布版压测均通过。复现时把固定版本的 sing-box 路径赋给 `CORDUIT_SING_BOX`。[计时代码](../src/engine/outbound/ip_stack/wireguard_tests.rs) · [实测结果](Performance.md) · [负载归档](../benches/records/windows-platform-access.zip)

```powershell
cargo test --locked --release --all-features --lib wireguard_tests::wireguard_ -- --ignored --test-threads=1 --nocapture --skip interop
python -B scripts/check_ipv6_proxies.py --library $library --sing-box $env:CORDUIT_SING_BOX
python -B scripts/check_profile_paths.py --library $library --sing-box $env:CORDUIT_SING_BOX
```

### Wintun 在途报文跟踪

Windows x64 测试使用尚未注册到驱动的环。单向 1 MiB 的环有 262,144 个对齐的报文头位置。游标内联存放 8 个 32 位偏移量，第 9 个并发预留才会分配 32 KiB 的完成位图。测试保留首个报文，依次完成随后 512 个报文，再触发位图分配并逆序完成。首个报文完成时，驱动可见的尾指针才前移，位图容量回到零。另一项测试校验了损坏报文头修复后的重试行为。[会话测试](../src/wintun/session.rs)

### DNS 压力与队列预算

本轮测试填满代理 DoH 处理槽和 TCP DNS 排队位置。引擎拒绝 1 个超额请求，68 个上游请求触发截止时间，全部待处理应答在 1,513 ms 内排空，上游预算为 1,500 ms。本地 A 查询在空闲、饱和时的 P99 分别为 127 和 76 µs，AAAA 分别为 79 和 78 µs。每种状态各测一次。[压力用例](../tests/tun_dns_pressure.rs)

每个隧道的收发方向各有 1 MiB 载荷预算。接收侧在 128 个排队位置中为 DNS 留出 4 个，并预留 4 个最大 IP 包的空间。专项测试检查发送失败后槽位及字节额度的返还，以及接收端关闭时对所属会话的唤醒。[队列测试](../src/netstack/tun.rs) · [包流](../src/netstack/tun/packet_flow.rs)

### 早前的工作区记录

上一轮 Windows x64 工作区包含并发测速解析与原生 Tsubasa 扩展。Rust 1.100.1 的全特性首轮出现一次 DNS 热重载超时，单独复测和完整复跑均通过。[测试汇总与对端输出](../benches/records/2026-12-30.zip)

| 工具链 | 默认特性通过 / 忽略 | 全特性通过 / 忽略 | 完整运行失败数 |
| --- | ---: | ---: | ---: |
| Rust 1.97.0 | 2,457 / 171 | 2,603 / 193 | 0 |
| Rust 1.100.1 | 2,457 / 171 | 2,603 / 193 | 0 |

### 复现平台构建

在仓库根目录中运行下列命令。Windows 半关闭用例每轮各建立 32 个普通连接和 32 个可取消连接。

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --no-fail-fast
cargo test --locked --workspace --all-features --no-fail-fast
cargo test --locked --workspace --no-default-features --features std --no-fail-fast
cargo check --locked --workspace --no-default-features --all-targets
cargo test --locked --no-default-features --test module_layers
cargo test --locked --all-features --test tun_dns_pressure -- --nocapture
python -B scripts/benchmark_records.py
python -B scripts/prepare_wiki.py --check
```

回归测试让普通拨号与可取消拨号连接同一回环监听端。目标端调用 `accept` 前，客户端在复制的套接字上发送 `query`，随后关闭写方向并读取目标端回复。套件还会连接保留的非监听端口，核对转发开始前返回给调用者的拒绝错误。

```powershell
$case = 'common::socket::tests::freshly_duplicated_dial_delivers_fin_before_accept_and_keeps_the_read_half'
1..32 | ForEach-Object {
    $output = cargo test --locked --lib -- --exact $case --color=never
    if ($LASTEXITCODE -or !($output -match '^test result: ok\. 1 passed;')) {
        throw "Windows half-close failed in iteration $_"
    }
}
```

| 检查 | 结果 |
| --- | --- |
| 静态检查 | 全目标、全特性 Clippy 在拒绝警告的配置下通过，Rust 格式检查通过。 |
| 固定对端 | Windows 对接 Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11 的专项用例通过。基准对照采用相同可执行文件摘要。 |
| Rust 1.95 最低版本 | Windows x64 的全特性、`std`、`ip-tunnel` 与核心构建均通过 `cargo check`。上方 7 个跨平台目标采用本轮稳定工具链。 |
| Android | 本轮检查 ARM64 与 x86-64 两个目标，在 API 35 模拟器运行 x86-64 构建。 |
| 鸿蒙 | `aarch64-unknown-linux-ohos` 检查通过。使用公开的 N-API 头文件检查了桥接层的 C 语法。 |
| 托管矩阵 | 本次变更的 Ubuntu Tsubasa TUN 作业及 macOS、iOS 运行验证待执行。[工作流](../.github/workflows/ci.yml) |

## 公网 HTTPS 测速

本轮 Windows 动态库在两种 DNS 配置下均完成传输。每条路径各下载 8 MiB、上传 2 MiB，开启证书校验。每个组合测量一次，两次代理测试均使用固定版本的 sing-box HTTP 出站。使用系统解析器时，公网服务为两次请求分配了不同的接入点。[本次 RPC 结果](../benches/records/windows-platform-access.zip)

| 解析路径 | 出站 | 接入点 | 下载（Mbit/s） | 上传（Mbit/s） | `/meta`（ms） |
| --- | --- | --- | ---: | ---: | ---: |
| 系统解析 | 直连 | LAX | 39.63 | 13.27 | 203.13 |
| 系统解析 | sing-box | HKG | 70.76 | 29.28 | 84.96 |
| 并发 DoH | 直连 | LHR | 28.49 | 8.45 | 511.87 |
| 并发 DoH | sing-box | LHR | 29.19 | 8.43 | 258.85 |

### 早前的公网传输

![公网直连与代理路径的一组 Cloudflare 上传和下载速率](assets/public-speed.zh-CN.webp)

Corduit RPC 使用临时 IPv4 配置并发查询 AliDNS 与 Cloudflare DoH，并指定 sing-box 1.14.11 为代理出站。两个路径均经 Cloudflare 伦敦节点（LHR）完成 8 MiB 下载和 2 MiB 上传。延迟栏记录建立 TLS 后单次 `/meta` 请求的耗时。

| 路径 | 下载（Mbit/s） | 上传（Mbit/s） | `/meta`（ms） | HTTP CONNECT |
| --- | ---: | ---: | ---: | --- |
| 直连 | 22.32 | 8.66 | 250.42 | 0 次 |
| sing-box 代理 | 28.45 | 1.87 | 257.25 | 向选出的公网 IP 发出 1 次 |

代理出站连接 IP 字面量，TLS 按 `speed.cloudflare.com` 校验证书。同一主机使用系统 DNS 时，直连建连在 10,032 ms 后失败，代理 TLS 握手在 10,052 ms 后失败。表中速率对应本组传输。[DNS 配置](Configuration.md#并发加密-dns) · [RPC 记录](../benches/records/2026-12-30.zip)

在 Windows 将 `SING_BOX` 设为已校验的对端程序路径。构建动态库后，为每个上游传入一次 `--doh`。

```powershell
cargo rustc --locked --lib --crate-type cdylib
python -B scripts/check_speed.py --library target/debug/corduit.dll --sing-box $env:SING_BOX `
    --alidns-ipv4 --doh https://223.5.5.5/dns-query --doh https://1.1.1.1/dns-query
python -B scripts/check_speed.py --library target/debug/corduit.dll --sing-box $env:SING_BOX
```

## Tsubasa 与 Nowhere 互通

Windows 测试使用 Tsubasa v313.05 转发端，外层为 IPv4 UDP，内层为 IPv4 和 IPv6。TCP 目标端使用独立的 gVisor 协议栈，并校验每条连接的隧道源地址。[协议配置](Transports.zh-CN.md#tsubasa-与-nowhere) · [对端记录](../benches/records/2026-12-30.zip)

| 配置 | 实测结果 |
| --- | --- |
| 基础 IP 模式 | 内层 IPv4 和 IPv6 UDP 均正常交付。 |
| ML-KEM-768、双路径 | 两个方向各丢弃四个握手数据报后恢复。切断路径 0 后，原关联继续传输双栈流量。 |
| 随机前缀及 TLS 前缀 | 两种 UDP 封装及路径切换均通过。 |
| TLS 前缀与前向纠错 | 两端各丢弃一个应用源帧，原始 UDP 载荷完整到达。 |
| ML-KEM-768、16 条路径 | 同一会话 ID 下观察到全部 16 条路径对应的阶段值，路径 0 失效后继续交付。 |
| 基础 IP 与组合模式的全双工 TCP | 两种内层地址族共 16 条连接。每条向目标端传送 640 KiB，并接收 608 KiB。 |

较早的 Linux 基础 IP 模式验证了内层与外层地址族的四种组合，共 16 条全双工 TCP 连接和 12 次 UDP 交换，包含 1,220 字节分片载荷。更新后的 Linux 脚本增加混合密钥多路径和 TLS 前缀前向纠错，并经 SOCKS5 验证 yamabiko 流模式、Nowhere TLS 与 QUIC。测试主机需使用 Ubuntu 24.04 x64，具备 `/dev/net/tun`、`sudo`、Python、OpenSSL 和 `iproute2`。脚本会校验固定版本的对端程序摘要。[Linux 基础模式记录](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/linux-hot16-tunnel.txt) · [对端脚本](../scripts/check_tunnel_peers.py)

```sh
cargo rustc --locked --lib --crate-type cdylib
assets="$PWD/target/tunnel-peers"
python3 -B scripts/check_tunnel_peers.py --prepare --assets "$assets"
sudo -n unshare --net -- sh -ec '
    ip link set lo up
    ip addr add 192.0.2.91/32 dev lo
    ip -6 addr add 2001:db8::91/128 dev lo nodad
    exec python3 -B scripts/check_tunnel_peers.py --assets "$1" --library "$2"
' sh "$assets" "$PWD/target/debug/libcorduit.so"
```

### Linux 原生对端验收

Ubuntu 24.04 作业在网络命名空间中创建临时密钥和点对点 TUN，执行两项 OpenSSH 和四项 OpenVPN 2.6 对端测试。测试环境需安装 OpenSSH Server、OpenVPN、OpenSSL、`iproute2`、`jq`，并提供 `/dev/net/tun`。[验收脚本](../scripts/check_native_peers.sh) · [CI 作业](../.github/workflows/ci.yml)

```bash
set -euo pipefail
sudo install -d -m 0755 /run/sshd
binary=$(cargo test --locked --all-features --lib --no-run --message-format=json |
    jq -ser 'map(select(.reason == "compiler-artifact" and .target.name == "corduit" and .executable != null)) | select(length == 1) | .[0].executable')
sudo env CORDUIT_TEST_SSH_PAM=yes unshare --net -- \
    sh scripts/check_native_peers.sh "$binary" "$(id -un)"
```

### 原生数独客户端

Go v0.5.2-2 上游对端验证 32 个组合，覆盖经典与压缩上行、原始 TCP、旧版 HTTP、WebSocket 和 HTTP 会话。负载包括 65,534 字节 TCP 回显、60,000 字节域名数据报和多次 IPv6 UDP 回包。[Go 对端](../tests/fixtures/sudoku/main.go) · [协议配置](Transports.zh-CN.md#数独)

执行 `go -C tests/fixtures/sudoku build -mod=readonly -o ../../../target/sudoku-peer .` 构建对端，将其路径设为 `CORDUIT_SUDOKU_PEER`，再执行 `cargo test --locked --all-features --lib native_sudoku_tcp_and_datagrams -- --ignored`。

### 数独客户端桥接

在隔离的 Linux 网络命名空间中，将 `CORDUIT_SUDOKU` 设为官方 v0.5.2-2 的可执行文件路径。运行 `cargo test --locked --all-features --test transport_interop -- --ignored --exact sudoku_official_socks5_bridge`，验证半关闭、双栈 UDP、关联复用及客户端隔离。[测试源码](../tests/transport_interop.rs) · [对端版本](https://github.com/SUDOKU-ASCII/sudoku/releases/tag/v0.5.2-2)

## 配置与 HTTP 动作

### 模块导入与 HTTP 动作

| 样本或套件 | 结果 |
| --- | --- |
| ClashModule 离线导入 | 827 份归档文档中有 797 份通过严格导入。通过的文档中有 455 份引用外部脚本或文件。 |
| 本地 HTTP 响应回放 | 454 个脚本标识中验证了 32 个，涉及 24 份文档。已验证的 36 个文档与标识组合中，34 个改写正文，2 个返回经授权的跳转。 |
| 面板夹具 | 使用本地输入和对端验证六个 WASM 面板。 |

结果覆盖配置导入、清单重建和宿主提供的 WASM 动作。离线回归可运行 `cargo test --locked --all-features --test profile_edits`。语料准备与响应回放脚本会在执行前校验固定输入。[配置工作流](Profile-Workflows.zh-CN.md) · [语料准备](../scripts/prepare_clash_corpus.py) · [回放报告](../scripts/check_response_replays.py)

## 平台及客户端集成

### 局域网发现与文件传输

Ubuntu 上两个非特权 LocalSend CLI 1.19.1 对端在由 veth 连接的网络命名空间中通过别名发现彼此。三轮在普通和严格 TUN 路由下共传输 12 个 1,048,579 字节的文件，收到的文件均逐字节一致。另验收 A 与 AAAA、IPv6 组播、ULA TCP 和路由恢复。在提供 `/dev/net/tun` 的测试主机上，将本地动态库和已校验的 LocalSend 程序传给脚本即可复现。[测试脚本](../scripts/check_localsend.py) · [Linux 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-localsend.txt)

#### Android LocalSend

两台 Android API 35 x86_64 模拟器在虚拟 Wi-Fi 上运行 LocalSend 1.19.1。各模式均通过双向 IPv4 文件传输，每个文件 1,048,579 字节，接收文件的 SHA-256 及逐字节内容均与原件一致。[清理与回读记录](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/android-localsend-cleanup.txt)

| 模式 | 完成的文件传输 |
| --- | ---: |
| 关闭 VPN | 2 / 2 |
| 普通 VPN | 2 / 2 |
| 严格 DNS | 2 / 2 |

### 系统流量策略

Windows 11 x64 在普通令牌下复现错误 5。两项 Wintun 测试均停在 `SetupDiCreateDeviceInfoW`，WFP 动态会话停在 `FwpmTransactionBegin0`，PID 重定向停在 `FwpmCalloutAdd0`。提权复测时 BFE 正常运行。[平台接入](Platform-Access.zh-CN.md) · [验收脚本](../platform/windows/wfp/acceptance.ps1)

| 本次构建 | 实测结果 | 仍需验证 |
| --- | --- | --- |
| Windows x64、ARM64 | x64 真机通过 Wintun ICMP 收发、双栈出口与配置恢复、动态 WFP 过滤器隔离。SOCKS5 实测选中的进程可收发数据，同一程序的另一进程被拒绝。两种架构的驱动包均通过 InfVerif 和 Inf2Cat。 | 两个送签 CAB 和目录文件均未签名。PID 重定向停在 `CorduitPid` 回调注册检查。两种架构的 PID 出口限制和透明重定向均待微软回签后加载验收。 |
| Android 15 x86-64，API 35 | 56 项运行时检查通过。VPN 应用建立双栈隧道，经显式停止再启动。两次会话各完成三次 TCP 和三次 UDP 回显，每次核对 1,200 字节随机载荷。 | 在适配 Android 的鸿蒙 3 和 4 上分别验证设备流量。 |
| 高权限 Android 15 | 原生 TUN 完成 DNS 转发和设备释放。以独立 UID 和独立 veth 源站连续通过 8 次隔离的 TPROXY 测试，覆盖双栈 TCP 双向传输、UDP 原始地址、空报文、资源冲突与清理。 | 内核允许 `BPF_PROG_LOAD`，在 `BPF_LINK_CREATE` 返回 `EPERM`。TPROXY 测试覆盖 Netfilter 路径。 |
| macOS 与 iOS | Rust 目标检查、Swift 源码语法解析和 Windows 上的可移植收包测试通过。 | 使用 Apple SDK 编译、签名，在授权设备验证 TCP 半关闭、UDP 回复来源、切网、应用选流与 PF 锚点回收。 |
| 鸿蒙 NEXT | OHOS ARM64 Rust 检查和 N-API 桥严格 C 语法检查通过。 | 按目标 SDK 构建并签名 ArkTS 模块，在设备核对进程保护、双栈出站和销毁回调。 |

#### 设备验收

记录操作系统构建号、扩展授权或服务身份、引擎摘要以及宿主版本。每条接管路径使用双栈源站，并另设一个 UID 或 PID 验证绕行。核对源站看到的对端地址、引擎入站标签和双向载荷。传输过程中撤销授权并重新连接，检查旧会话的销毁回调能否影响新连接。对照启动前和停机后的路由、DNS 和过滤器。

早期 Android 测试将转发器与模拟源站放在同一命名空间，UDP 收包曾出现超时。临时回复套接字与模拟源站同时绑定原始目的端点时，可能收到发给源站的报文。当前测试将源站移到 veth 对端，客户端使用独立的低权限 UID，所有接管规则都由实际策略脚本安装。[UID 用例](../tests/linux_tun/android_tproxy.rs) · [数据报断言](../tests/linux_tun/tproxy.rs)

Android 高权限用例在专用 API 35 userdebug 模拟器的新网络命名空间内运行。使用 NDK 链接器执行 `cargo test --locked --target x86_64-linux-android --test linux_tun --no-run`，将输出的可执行文件复制到 `/data/local/tmp/corduit-net` 并设为 `700`。用例嵌入仓库中的策略脚本。所选 UID 的流量需经过两个地址族的监听端，源站需看到代理新建的出站源端口。启动前和停止后逐项核对两族 mangle 表、策略规则和专用路由表。[测试源码](../tests/linux_tun/android_tproxy.rs)

```sh
adb -s "$SERIAL" shell su 0 unshare -n -- /data/local/tmp/corduit-net --ignored --exact ebpf::rooted_tun_forwards_host_routed_dns_and_stops
adb -s "$SERIAL" shell su 0 unshare -n -- /data/local/tmp/corduit-net --ignored --exact tproxy::android::dual_stack_relay_and_policy_teardown
adb -s "$SERIAL" shell su 0 unshare -n -- /data/local/tmp/corduit-net --ignored --exact ebpf::runtime_uid_policy_forwards_dns_and_cleans_up_on_stop
```

下表汇总早前的平台验证和仓库中的特权测试。

| 平台 | 验证范围及待测项 |
| --- | --- |
| Linux | 特权夹具在隔离命名空间验证双栈 TUN 与 TPROXY、cgroup v2 UID 标记、路由回滚和清理。[Linux 测试](../tests/linux_tun.rs) |
| Windows Server 2025 | 在具备管理员权限的来宾验证 WFP 会话隔离、Wintun 转发、路由及接口参数恢复。[Wintun 测试](../src/netstack/windows_route/adapter/integration.rs) |
| Android | API 35 模拟器通过 root TUN 的 DNS 及停机验证。UID 标记试验在 `BPF_LINK_CREATE` 返回 `EPERM`，仍需支持该操作的设备。[UID 策略测试](../tests/linux_tun/ebpf.rs) |
| Apple | 较早的交叉编译覆盖 macOS 与 iOS。Windows 上的可移植 Swift 测试通过分批收包、背压和应用范围校验。签名设备上的实际流量及 MDM 按应用配置仍需验证。[Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md) |

在普通 Windows 终端运行以下命令，可验证原生共享映射、跨界读写、并发发布、队列满载和停机唤醒。内存测试在注册驱动前调用 `VirtualQuery`，测量单个会话双环映射的已提交字节数。统计范围不含报文队列、分配器开销和进程其他内存。

```powershell
cargo test --locked --all-features --lib -- wintun:: netstack::tun::wintun_io:: netstack::packet_queue:: --show-output
```

用普通用户令牌运行第一条命令。同一程序的两个进程通过 SOCKS5 访问同一目标。选中的进程完成数据往返，另一个收到 SOCKS5 状态码 2。桥接用例在首次发包前核对 TCP 和 UDP 的真实端点。

```powershell
cargo test --locked --all-features --lib -- process_pid windows_loopback_pid local_pid_rules tun_bridge_routes_live_owners
./platform/windows/wfp/acceptance.ps1 -Action Test -Elevate
./platform/windows/wfp/acceptance.ps1 -Action Test -Elevate -IncludePid
```

在可重置的 Windows 测试机上执行提权用例。前两项可能将签名 Wintun 驱动包导入系统，分别验证本地 ICMP、双栈转发和适配器配置恢复。第三项验证 WFP 过滤器的会话归属。指定 `-IncludePid` 且 `CorduitPid` 服务运行时，出口用例还会验证 PID 出口限制。第四项需要已签名并运行的 PID 驱动，以及到双栈测试目标的路由，用于核对两个 TCP 监听端读到的原始目的地址和子进程 PID。

```powershell
cargo test --locked --all-features --lib -- --ignored --exact wintun::verification::live_adapter_round_trip
cargo test --locked --all-features --lib -- --ignored --exact netstack::windows_route::adapter::integration::wintun_egress_and_restoration
cargo test --locked --all-features --lib -- --ignored --exact netstack::wfp::tests::dynamic_session_installs_and_removes_only_its_own_filters
cargo test --locked --all-features --lib -- --ignored --exact netstack::wfp::tests::pid_redirect_recovers_the_original_dual_stack_destination
```

### ArcadiaPlus 联调

较早的 Windows 联调中，默认与全特性动态库均通过 65 项 Rust 测试、57 项 Flutter 集成测试及一项独立的打包 WASM 测试。Flutter 全量测试通过 768 项、跳过 14 项。Android 模拟器覆盖发现、VPN 切网及严格 DNS。鸿蒙 ARM64 安装包与桥接库已在 Windows 检查，设备授权、系统信任源及 VPN 流量仍需签名设备验证。[Windows 联调记录](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/windows-hot24-arcadia.txt) · [鸿蒙打包记录](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/ohos-hot15-arm64.txt)

## 本地 CI 与模糊测试

```sh
python -B scripts/prepare_wiki.py --check
python -B scripts/benchmark_records.py
cargo test --locked --workspace --all-features
```

`python -B scripts/ci_local.py --list` 列出可本地运行的 CI 检查。`python -B scripts/check_sing_box.py` 校验固定版本的对端并执行协议互通。[CI 脚本](../scripts/ci_local.py) · [sing-box 脚本](../scripts/check_sing_box.py)

### 覆盖率引导的模糊测试

```sh
python -B scripts/fuzz_profiles.py --runs 512
python -B scripts/fuzz_profiles.py --target wasm_transform --runs 4096
python -B scripts/fuzz_profiles.py --target wire_packets --runs 32768
```

每周作业记录随机种子，分别运行 50,000 次配置、100,000 次 WASM 和 1,000,000 次报文测试。语料与失败输入默认写入 `target`。`--seed` 可复现变异序列，`--work` 可指定临时目录。[模糊测试脚本](../scripts/fuzz_profiles.py)

## 历史验收记录

固定修订下的报告保留 Windows 半关闭回归、Linux 工作区与 ABI 检查、协议对端复现步骤、Android 模拟器和移动端打包记录。[历史集成报告](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Verification.zh-CN.md) · [历史原始记录](https://github.com/blueokanna/Corduit/tree/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery)
