# Corduit

<img align="right" src="wiki/assets/switch-cat.gif" width="22%" alt="趴在交换机上打盹的橘猫，端口灯在闪烁">

[![crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)

Corduit 是面向应用与网络服务的嵌入式 Rust 代理引擎。它支持在同一端口接收 HTTP 和 SOCKS5 请求，也可通过各平台的 TUN 接口接管 IP 流量。宿主可通过同步 Rust API 或 C ABI 配置 DNS、管理 TCP 和 UDP 路由、在线更新规则并读取流量统计。

[English](README.md) · [集成指南](wiki/Home.md) · [协议](wiki/Transports.zh-CN.md) · [性能](wiki/Performance.md) · [Wiki](https://github.com/blueokanna/Corduit/wiki)

## 运行示例

安装 **Rust 1.95+** 和目标平台的 C 工具链后，在仓库根目录运行下面任一[示例](examples/)。

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

- [`minimal`](examples/minimal.rs) 在 `127.0.0.1:17890` 同时监听 HTTP 和 SOCKS5，打印代理状态后退出。
- [`rpc_server`](examples/rpc_server.rs) 在 `17895` 端口检查 `/health`，再用带令牌的请求调用 `get_version`。

## 嵌入应用

下面的示例使用[当前源码](Cargo.toml)。查阅 [API 文档](https://docs.rs/corduit)时，请选择 `Cargo.lock` 中的版本。

```rust
use corduit::engine::{Config, Corduit};
use std::path::Path;

fn start_engine(path: &Path) -> Result<Corduit, Box<dyn std::error::Error>> {
    let engine = Corduit::from_profile(Config::import_file(path)?)?;
    engine.start()?;
    Ok(engine)
}
```

`Config::import_file` 会离线校验配置。保留引擎实例就能查看当前连接，退出时调用 `stop`。重载时把完整的 `ImportedConfig` 传给 `reload_profile`，以保留提供器声明。系统路由和进程级兼容接口应各自由一个组件管理。

| 宿主 | 接口 | 参考 |
| --- | --- | --- |
| Rust 应用 | 类型化引擎及实例独立的 DNS、拨号和统计 | [Rust API](wiki/Rust-API.md) |
| 原生应用 | 使用 JSON 或 RustBinary 的 C ABI | [调用约定与内存管理](wiki/FFI-API.md) |
| 本地控制面板 | 鉴权 HTTP 或 WebSocket RPC | [RPC API](wiki/RPC-API.md) |
| Apple 网络扩展 | 双栈 Packet Tunnel、受管应用选流和 macOS 透明代理 | [集成与签名](wiki/Apple-Packet-Tunnel.zh-CN.md) |
| Android 与鸿蒙 | VPN 服务、透明接管和鸿蒙 NEXT VPN 扩展 | [平台集成](wiki/Platform-Access.zh-CN.md) |

## 功能范围

| 领域 | 支持范围 | 参考 |
| --- | --- | --- |
| 配置 | 可导入 JSON、YAML、TOML、RustBinary、Clash、Mihomo、sing-box、节点分享链接及内嵌凭据的 OpenVPN 客户端配置。WebAssembly 转换有资源上限，WebDAV 更新使用强 ETag。 | [导入与启用](wiki/Profile-Workflows.zh-CN.md#导入与启用) |
| 路由 | 支持域名、地址、进程和规则集的有序匹配。策略组支持手动选择、延迟测试、故障转移、负载均衡、`smart` 和顺序中继。 | [线路与私有组网](wiki/Paths-and-Mesh.zh-CN.md) |
| 代理传输 | 支持 HTTP、SOCKS、Shadowsocks、Snell、VMess、VLESS、Trojan、NaiveProxy 及 QUIC 出站。UDP 能力取决于协议、对端与编译特性。 | [协议与转发](wiki/Transports.zh-CN.md) |
| IP 隧道 | 支持 WireGuard、MASQUE CONNECT-IP、OpenVPN、Tsubasa v2 等双栈用户态出站。Tsubasa IP 模式支持 ML-KEM-768、最多 16 条 UDP 路径、前向纠错和 UDP 外层封装。 | [Tsubasa 与 Nowhere](wiki/Transports.zh-CN.md#tsubasa-与-nowhere) |
| 平台接入 | Windows Wintun 与 WFP、Apple 网络扩展与 utun、Android VPN 与 TPROXY、鸿蒙 VPN 扩展。 | [接入条件](wiki/Platform-Access.zh-CN.md) · [构建特性](Cargo.toml) |

### 选择流量接管方式

| 平台 | 常规应用接入 | 高权限接入 |
| --- | --- | --- |
| Windows | 普通用户可用 `PROCESS-PID` 对接入本机代理的进程分流。 | Wintun 使用已签名的网卡驱动。按 PID 强制限制出口和透明重定向 TCP 需要微软签名的 `CorduitPid` 驱动。 |
| macOS | Packet Tunnel 或 TCP、UDP 透明代理扩展 | 宿主配置 utun，使用独立的 PF 子锚点限制所选 UID 的出口。 |
| iOS | 系统授权的 Packet Tunnel，可由管理端按应用分配 | 需由高权限系统映像提供 utun 描述符和 PF 操作权限。 |
| Android、具备 Android 兼容环境的鸿蒙 3/4 | `VpnService` 持有描述符，保护出站套接字。 | 原生 TUN 配合 cgroup UID 策略，或使用双栈 iptables TPROXY。 |
| 鸿蒙 NEXT | `VpnExtensionAbility` 在启动数据通道前保护扩展进程。 | 系统映像需授予原生 TUN 设备及路由配置权限。 |

接入文档列出了签名、授权、策略资源和退出顺序。验证记录说明了本次构建中实际通过流量测试的路径。[平台接入](wiki/Platform-Access.zh-CN.md) · [实测范围](wiki/Verification.zh-CN.md#系统流量策略)

### 桌面流量接管与 DNS

启用接管前先验证回环监听。SolidTCP 需要本机 SOCKS5 或 mixed 入站。严格双栈路由要求 IPv4 和 IPv6 默认路由均可用。`Config::endpoint_capabilities()` 可核对当前构建的协议能力。[桌面配置](wiki/Configuration.md#tun) · [UDP 路径选择](wiki/Transports.zh-CN.md#udp-路径选择)

#### Windows TUN

Corduit 使用 Rust 实现适配器管理和数据包收发。原生 x64 和 ARM64 构建启用 `std` 后，用户态后端直接编入 Corduit 引擎，无需分发或加载 `wintun.dll`。Windows 内核仍需签名的 Wintun 驱动。系统缺少兼容驱动包时，Corduit 通过 SetupAPI 导入与宿主架构匹配的内置 `.inf`、`.cat` 和 `.sys` 文件。创建适配器和配置路由需要管理员权限。[Rust 后端](src/wintun/mod.rs) · [驱动安装](src/wintun/driver.rs)

收发环按接口 MTU 分配，单向容量上限为 4 MiB。MTU 为 1400 或 1500 时，每个方向的容量为 1 MiB。在使用 4 KiB 内存页的 Windows x64 系统上，每个会话的双环映射共提交 2,232,320 字节，包含环头和报文跨界写入的预留空间。[环形缓冲区布局](src/wintun/session.rs)

| 队列方向 | 排队报文数上限 | 报文字节预算 |
| --- | ---: | --- |
| 驱动到协议栈 | 128 | 1 MiB，队列接近满载时为 DNS 查询预留空间 |
| 协议栈到驱动 | 512 | 1 MiB，计入写线程正在处理的报文 |

`is_wintun_available` RPC 用于核对进程与系统架构。启用接管后，`get_windows_tun_io_stats` 每秒更新队列峰值、入队丢包数和发送环满次数。适配器集成测试需要管理员权限，覆盖报文收发与路由恢复。[Windows 验证流程](wiki/Verification.zh-CN.md#系统流量策略)

<details>
<summary>使用 DNS over TLS 的双栈桌面配置</summary>

通过进程级启动接口安装桌面路由。此配置启用本地 DNSSEC 校验，并每分钟保存一次解析缓存。

```yaml
mixed-port: 17890
mode: rule
ipv6: true
dns:
  nameserver: ["tls://1.1.1.1:853#cloudflare-dns.com"]
  dnssec: true
  persist:
    path: ./corduit-cache/dns
    save-interval-ms: 60000
tun:
  enable: true
  stack: solidtcp
  mtu: 1500
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  dns-mode: native
  dns-hijack: ["any:53"]
  route-exclude-address: ["192.168.0.0/16", "fd00::/8"]
rules: ["MATCH,DIRECT"]
```

</details>

`dns.concurrent-encrypted-dns` 需显式启用。缓存未命中时，各记录类型采用首个有效正应答。`measure_speed` 的代理路径通过指定出站连接选出的 IP，TLS 继续校验 `speed.cloudflare.com`。[DNS 配置](wiki/Configuration.md#并发加密-dns)

## 性能与验证

MTU 为 1500 时，Windows `VirtualQuery` 在网卡注册前测得 Wintun 双环提交量从 8.13 MiB 降至 **2.13 MiB**。每个环可直接跟踪 8 个在途报文。容量为 1 MiB 的环只在第 9 个报文同时占用时分配 32 KiB 的完成位图，全部报文完成后释放。[环形缓冲实现](src/wintun/session.rs) · [内存测试](wiki/Verification.zh-CN.md#系统流量策略)

Windows 11 x64 的 PID 分流构建在回环测试中，复用 TCP 与新建 TCP 的八路下载中位数分别为 **4,598.30** 和 **4,999.50 MiB/s**。两组中 Corduit 的单位流量代理 CPU 时间和负载私有提交量均为四者最低，Concord 的八路下载最快。真实 Wintun 网卡 15 秒混合负载完成了 2,089 次短 TCP 交换和 2,145 次 DNS 查询，全部成功。[四内核对照](wiki/Performance.md#windows-本机-pid-分流构建) · [性能与验收记录](benches/records/windows-pid-routing.zip)

| 测试环境 | 结果 |
| :--- | :--- |
| [公网 HTTPS](wiki/Verification.zh-CN.md#公网-https-测速) | 并发 DoH 组的两条路径均接入 LHR。直连下载 28.49 Mbit/s，经 sing-box 下载 29.19 Mbit/s。 |
| [Windows 工作区](wiki/Verification.zh-CN.md) | 默认特性通过 2,516 项、忽略 172 项。全特性通过 2,663 项、忽略 194 项。x64 管理员实测通过 Wintun 收发、双栈出口与恢复、WFP 会话隔离。 |
| [Android 15](wiki/Verification.zh-CN.md#系统流量策略) | x86-64 模拟器通过 VPN 重启、原生 TUN DNS 和 8 次按 UID 选择的 TPROXY 测试。cgroup 链接返回 `EPERM`。 |
| [早前的 Tsubasa v313.05 互通](wiki/Transports.zh-CN.md#tsubasa-与-nowhere) | 验证了双栈 UDP、路径切换、双向前向纠错恢复和 16 条并行的全双工 TCP 连接。 |

## 许可证与问题反馈

使用 Corduit 须取得网络及设备所有者授权，并遵守适用法律。使用与分发适用 PolyForm Noncommercial 1.0.0 许可证。[许可证全文](LICENSE)
