# Corduit

<img align="right" src="wiki/assets/switch-cat.png" width="22%" alt="一只趴在交换机上睡觉的橘猫">

[![crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)

Corduit 是一个 Rust 代理内核，直接运行在你的应用里。HTTP 和 SOCKS5 可以共用一个端口。通过同步 API，你可以配置 DNS、指定 TCP 和 UDP 流量走哪条隧道。改完规则后，直接重载配置即可。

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

下面的示例使用 [Corduit 0.5.2](Cargo.toml)。查阅 [API 文档](https://docs.rs/corduit)时，请选择 `Cargo.lock` 中的版本。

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
| 配置 | 支持 JSON、YAML、TOML、RustBinary，以及 Clash、Mihomo、sing-box 和分享链接的兼容字段。支持限额 WebAssembly 转换及基于强 ETag 的 WebDAV 更新。 | [配置工作流](wiki/Profile-Workflows.zh-CN.md) |
| 路由 | 支持域名、地址、进程和规则集的有序匹配。策略组支持手动选择、延迟测试、故障转移、负载均衡、`smart` 和顺序中继。 | [线路与私有组网](wiki/Paths-and-Mesh.zh-CN.md) |
| 代理传输 | 支持 HTTP、SOCKS、Shadowsocks、Snell、VMess、VLESS、Trojan、NaiveProxy 及 QUIC 出站。UDP 能力取决于协议、对端与编译特性。 | [协议与转发](wiki/Transports.zh-CN.md) |
| IP 隧道 | 支持 WireGuard、MASQUE CONNECT-IP、OpenVPN、Tsubasa v2 等双栈用户态出站。Tsubasa IP 模式支持 ML-KEM-768、最多 16 条 UDP 路径、前向纠错和 UDP 外层封装。 | [Tsubasa 与 Nowhere](wiki/Transports.zh-CN.md#tsubasa-与-nowhere) |
| 平台接入 | 支持 TUN 接管、Windows Wintun 与 WFP、Android 套接字保护和 Apple Packet Tunnel。部分协议编解码器可按 `no_std + alloc` 构建。 | [平台接入](wiki/Home.md#流量接管) · [Cargo 特性](Cargo.toml) |

### 桌面流量接管与 DNS

启用接管前先验证回环监听。SolidTCP 需要本机 SOCKS5 或 mixed 入站。严格双栈路由要求 IPv4 和 IPv6 默认路由均可用。`Config::endpoint_capabilities()` 可核对当前构建的协议能力。[桌面配置](wiki/Configuration.md#tun) · [UDP 路径选择](wiki/Transports.zh-CN.md#udp-路径选择)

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

## 实测结果

![Windows 回环下载吞吐变化与复用连接 RTT P99](wiki/assets/windows-tcp.zh-CN.webp)

| 测试 | 结果 |
| --- | --- |
| Windows TCP 独立连接 | 相对 `6a6464f`，单路下载 **+8.10%**，八路下载 **−3.19%** |
| Windows TCP 复用连接 | RTT P99 中位数 **130.75 → 123.10 µs**，八路下载 **−6.48%** |
| 公网 HTTPS 测速 | 直连 **22.32 Mbit/s**，经 sing-box 1.14.11 代理 **28.45 Mbit/s**，每路下载 8 MiB、上传 2 MiB |
| Windows 工作区 | Rust 1.97.0 与 1.100.1 均通过默认特性 **2,457 项**、全特性 **2,603 项** |
| Tsubasa v313.05 对端 | 通过内层双栈 UDP、路径切换、双向前向纠错与 **16 条**全双工 TCP 连接 |

Windows 回环对照每种连接模式各测 24 对。公网速率来自启用 AliDNS 与 Cloudflare DoH 并发查询的一次 IPv4 测试。[测量方法](wiki/Performance.md) · [集成验收与待验证项](wiki/Verification.zh-CN.md)

## 许可证与问题反馈

使用 Corduit 须取得网络及设备所有者授权，并遵守适用法律。使用与分发适用 PolyForm Noncommercial 1.0.0 许可证。[许可证全文](LICENSE)

报告缺陷时请提供修订号、目标平台、编译特性与脱敏配置。[GitHub Issues](https://github.com/blueokanna/Corduit/issues)
