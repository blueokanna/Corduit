# Corduit

<img align="right" src="wiki/assets/switch-cat.gif" width="22%" alt="趴在交换机上打盹的橘猫，端口灯在闪烁">

[![crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)

Corduit 是可嵌入应用的 Rust 代理内核。HTTP 与 SOCKS5 可共用一个监听端口。应用通过同步 API 管理 DNS、选择 TCP 和 UDP 出站，并在运行时重载规则。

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
| Apple 网络扩展 | 双栈 Packet Tunnel 与按应用选流 | [集成与签名](wiki/Apple-Packet-Tunnel.zh-CN.md) |

## 功能范围

| 领域 | 支持范围 | 参考 |
| --- | --- | --- |
| 配置 | 可导入 JSON、YAML、TOML、RustBinary、Clash、Mihomo、sing-box、节点分享链接及内嵌凭据的 OpenVPN 客户端配置。WebAssembly 转换有资源上限，WebDAV 更新使用强 ETag。 | [导入与启用](wiki/Profile-Workflows.zh-CN.md#导入与启用) |
| 路由 | 支持域名、地址、进程和规则集的有序匹配。策略组支持手动选择、延迟测试、故障转移、负载均衡、`smart` 和顺序中继。 | [线路与私有组网](wiki/Paths-and-Mesh.zh-CN.md) |
| 代理传输 | 支持 HTTP、SOCKS、Shadowsocks、Snell、VMess、VLESS、Trojan、NaiveProxy 及 QUIC 出站。UDP 能力取决于协议、对端与编译特性。 | [协议与转发](wiki/Transports.zh-CN.md) |
| IP 隧道 | 支持 WireGuard、MASQUE CONNECT-IP、OpenVPN、Tsubasa v2 等双栈用户态出站。Tsubasa IP 模式支持 ML-KEM-768、最多 16 条 UDP 路径、前向纠错和 UDP 外层封装。 | [Tsubasa 与 Nowhere](wiki/Transports.zh-CN.md#tsubasa-与-nowhere) |
| 平台接入 | 支持 TUN 接管、Windows Wintun 与 WFP、Android 套接字保护和 Apple Packet Tunnel。部分协议编解码器可按 `no_std + alloc` 构建。 | [平台接入](wiki/Home.md#流量接管) · [Cargo 特性](Cargo.toml) |

### 桌面流量接管与 DNS

启用接管前先验证回环监听。SolidTCP 需要本机 SOCKS5 或 mixed 入站。严格双栈路由要求 IPv4 和 IPv6 默认路由均可用。`Config::endpoint_capabilities()` 可核对当前构建的协议能力。[桌面配置](wiki/Configuration.md#tun) · [UDP 路径选择](wiki/Transports.zh-CN.md#udp-路径选择)

**Windows TUN 部署**　原生 x64 和 ARM64 构建启用 `std` 后，[Rust 版 Wintun 后端](src/wintun/mod.rs) 随内核一起编译。部署时只需分发内核。首次创建适配器时，Windows 可从内核内置的资源中安装匹配架构的签名驱动包。创建适配器和配置路由需要管理员权限。仅使用代理入站时不会安装驱动。

宿主可先调用 `is_wintun_available` 核对架构。该检查不会创建适配器。[Windows 验证流程](wiki/Verification.zh-CN.md#系统流量策略)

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

在 Windows 11 x64 上，TCP 转发每轮最多读取八次。与 `6a6464f` 相比，复用连接时单路下载吞吐量**提高了 9.75%**，八路并发下载**降低了 6.48%**。新建连接和复用连接各测了 24 对回环样本。

![TCP 回环测试。新建连接单路下载提高 8.10%，八路下降 3.19%。复用连接的 RTT P99 中位数从 130.75 降到 123.10 微秒。](wiki/assets/windows-tcp.zh-CN.webp)

[复现实验、内存与筛选结果](wiki/Performance.md) · [原始记录](benches/records/2026-12-30.zip)

| 测试环境 | 结果 |
| :--- | :--- |
| [公网 HTTPS](wiki/Verification.zh-CN.md#公网-https-测速) | 同一台主机各测一次。直连下载 22.32、上传 8.66 Mbit/s。经 sing-box 1.14.11 下载 28.45、上传 1.87 Mbit/s。 |
| [Windows 工作区](wiki/Verification.zh-CN.md) | 存档记录显示，Rust 1.97.0 和 1.100.1 均通过默认特性 2,457 项、全特性 2,603 项。 |
| [Tsubasa v313.05 互通](wiki/Transports.zh-CN.md#tsubasa-与-nowhere) | 验证了双栈 UDP、路径切换、双向前向纠错恢复和 16 条并行的全双工 TCP 连接。 |

## 许可证与问题反馈

使用 Corduit 须取得网络及设备所有者授权，并遵守适用法律。使用与分发适用 PolyForm Noncommercial 1.0.0 许可证。[许可证全文](LICENSE)

[Wintun 用户态实现](src/wintun/mod.rs) 标注为 GPL-2.0-only，内置驱动包保留 WireGuard LLC 的版权声明与 GPL-2.0 许可。分发 Windows 构建前请核对[上游源码及许可](https://git.zx2c4.com/wintun/)。

报告缺陷时请提供修订号、目标平台、编译特性与脱敏配置。[GitHub Issues](https://github.com/blueokanna/Corduit/issues)
