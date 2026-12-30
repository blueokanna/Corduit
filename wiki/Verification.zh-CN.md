# 集成验收

[English](Verification.md) · [文档首页](Home.md) · [性能实测](Performance.md) · [协议与转发](Transports.zh-CN.md)

每轮验证记录源码修订号、编译特性、目标平台和对端版本。以下结果覆盖工作区测试、独立对端、交叉编译和设备验收。

## 工作区结果

Windows x64 工作区包含并发测速解析与原生 Tsubasa 扩展。Rust 1.100.1 的全特性首轮出现一次 DNS 热重载超时，单独复测和完整复跑均通过。[测试汇总与对端输出](../benches/records/2026-12-30.zip)

| 工具链 | 默认特性通过 / 忽略 | 全特性通过 / 忽略 | 完整运行失败数 |
| --- | ---: | ---: | ---: |
| Rust 1.97.0 | 2,457 / 171 | 2,603 / 193 | 0 |
| Rust 1.100.1 | 2,457 / 171 | 2,603 / 193 | 0 |

| 检查 | 结果 |
| --- | --- |
| 静态检查 | 全目标、全特性 Clippy 在拒绝警告的配置下通过，Rust 格式检查通过。 |
| 独立对端 | Windows 通过 sing-box 1.14.11 的 33 项互通和 9 项 Go DNS 对端检查。 |
| Rust 1.95 最低版本 | 验证 Windows 全特性、`std`、`ip-tunnel` 与 `no_std`，以及 Cortex-M0、Linux x64 和 Android ARM64 编译。 |
| Android NDK r28c | Rust 1.97.0 通过 ARM64、ARMv7、x86_64、i686 四种 ABI 的编译检查。 |
| 鸿蒙 | Rust 1.100.1 通过 ARM64 交叉编译检查。 |
| 托管矩阵 | 本次变更的 Ubuntu Tsubasa TUN 作业及 macOS、iOS 运行验证待执行。[工作流](../.github/workflows/ci.yml) |

## 公网 HTTPS 测速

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

| 平台 | 验证范围及待测项 |
| --- | --- |
| Linux | 特权夹具在隔离命名空间验证双栈 TUN 与 TPROXY、cgroup v2 UID 标记、路由回滚和清理。[Linux 测试](../tests/linux_tun.rs) |
| Windows Server 2025 | 在具备管理员权限的来宾验证 WFP 会话隔离、Wintun 转发、路由及接口参数恢复。[Wintun 测试](../src/netstack/windows_route/adapter/integration.rs) |
| Android | API 35 模拟器通过 root TUN 的 DNS 及停机验证。UID 标记试验在 `BPF_LINK_CREATE` 返回 `EPERM`，仍需支持该操作的设备。[UID 策略测试](../tests/linux_tun/ebpf.rs) |
| Apple | 较早的交叉编译覆盖 macOS 与 iOS。Windows 上的可移植 Swift 测试通过分批收包、背压和应用范围校验。签名设备上的实际流量及 MDM 按应用配置仍需验证。[Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md) |

Windows 原生后端分两层验证。`cargo test --locked --all-features --lib wintun::` 检查环形缓冲区布局、跨界读写、发布顺序和停机唤醒，运行时不会创建网卡。以下两项需要在可重置的 Windows 测试机中使用管理员 PowerShell 执行。第一项通过临时网卡收发本地 ICMP 回显报文。第二项验证双栈转发及适配器配置恢复。测试可能将签名驱动包导入系统驱动存储区。

```powershell
cargo test --locked --all-features --lib -- --ignored --exact wintun::verification::live_adapter_round_trip
cargo test --locked --all-features --lib -- --ignored --exact netstack::windows_route::adapter::integration::wintun_egress_and_restoratio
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
