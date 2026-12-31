# 集成指南

<img align="right" src="assets/switch-cat.gif" width="22%" alt="趴在交换机上打盹的橘猫，身旁的端口灯偶尔闪烁">

[English](Home.en.md) · [源码与构建](../README.zh-CN.md) · [已发布 API](https://docs.rs/corduit)

第一次接入 Corduit，先在本机跑通代理和 RPC 示例，再把引擎嵌入应用。应用负责管理监听端口和凭据。需要接管系统流量时，再按[目标平台的要求](#流量接管)配置 TUN。

## 本地自检

以下示例对应[当前源码](../Cargo.toml)。安装 Rust 1.95 或更高版本及目标平台的 C 工具链，在仓库根目录运行以下命令。

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

两个示例都会自行退出。端口被占用时，可用 `CORDUIT_PORT` 更改[代理示例](../examples/minimal.rs)的默认端口 `17890`，用 `CORDUIT_RPC_PORT` 更改 [RPC 示例](../examples/rpc_server.rs)的默认端口 `17895`。

## 引擎生命周期

```mermaid
flowchart LR
    Import["导入配置"] --> Build["构建引擎"] --> Start["绑定并启动"] --> Serve["转发流量"]
    Serve -->|配置更新| Reload["校验并热重载"] --> Serve
    Serve -->|结束服务| Stop["停止并释放资源"]
```

`Config::import_file` 读取不超过 16 MiB 的 JSON、YAML、TOML 或 RustBinary，并返回 `ImportedConfig`。构建和热重载时保留完整对象，以保留提供器声明。并行实例应使用不同的监听地址和缓存路径。需要兼容进程级接口时，由一个实例调用 `new_process_default`。图形应用应在工作线程执行同步调用。[Rust API](Rust-API.md) · [配置导入](Profile-Workflows.zh-CN.md#导入与启用) · [架构](Architecture.md)

| 宿主 | 接入方式 |
| --- | --- |
| Rust 应用 | 通过 `Corduit::from_profile` 或 `Corduit::new` 建立实例，依次管理 `start`、运行期间的持有和 `stop`。[类型化示例](../examples/typed_config.rs) |
| 原生应用或 Flutter | 在工作线程调用 `corduit_call` 或 `corduit_call_binary`。[FFI API](FFI-API.md) |
| 本地控制面板 | 通过鉴权 HTTP 或 WebSocket 使用回环 RPC 服务。[RPC API](RPC-API.md) |
| Apple 网络扩展 | 在扩展进程接入报文流 ABI。[Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md) |

## 流量接管

启动前检查排除路由、引导 DNS 与物理出口。系统路由的安装与回滚应由单一组件负责。[桌面配置](Configuration.md#tun) · [系统流量策略](Verification.zh-CN.md#系统流量策略)

| 平台 | 宿主要求 |
| --- | --- |
| Windows | x64 和 ARM64 使用内置 Rust Wintun 后端。创建设备和配置路由需管理员权限，按 PID 应用 ALE 策略还需已签名的内核驱动。[Windows 集成](Platform-Access.zh-CN.md#windows) |
| Linux 与 BSD | 提供 TUN 访问权限及路由管理权限。 |
| Android、兼容 Android 的鸿蒙 3/4 | 前台 VPN 服务持有描述符并保护出站套接字。高权限宿主可使用原生 TUN 或 TPROXY。[Android 集成](Platform-Access.zh-CN.md#android-与鸿蒙-34) |
| 鸿蒙 NEXT | 授权的 VPN 扩展持有连接，在交付描述符前保护进程。[扩展集成](Platform-Access.zh-CN.md#鸿蒙-next) |
| macOS 与 iOS | 宿主需为网络扩展配置签名和对应权限。iOS 和 iPadOS 按应用选流需 MDM。macOS 还可使用 TCP 和 UDP 透明代理扩展。[Apple 集成](Platform-Access.zh-CN.md#macos-和-ios) |

## 验收结果

| 测试环境 | 实测结果 |
| --- | --- |
| Windows x64 工作区 | 默认特性通过 2,507 项，全特性通过 2,654 项，仅 `std` 通过 2,165 项。三种配置分别运行。 |
| Windows IPv4 回环 | 复用 TCP 时八路下载中位数为 6,103.60 MiB/s，代理 CPU 为 631.60 ms/GiB，负载私有提交量为 3.55 MiB。 |
| Android 15 模拟器 | VPN 重启、TUN DNS 及 8 次双栈 TPROXY 停机清理通过，挂接 eBPF 时返回 `EPERM`。 |
| Cloudflare 公网 HTTPS | 并发 DoH 组均接入 LHR，直连下载 28.49 Mbit/s，经 sing-box 下载 29.19 Mbit/s。 |

[测试范围与复现](Verification.zh-CN.md) · [性能实测](Performance.md) · [原始记录](../benches/records/windows-platform-access.zip)

## 文档索引

| 主题 | 参考 |
| --- | --- |
| 安装、启动与接口 | [快速开始](Getting-Started.md) · [方法参考](Methods-Reference.md) |
| 路由、代理链与私有组网 | [线路与私有组网](Paths-and-Mesh.zh-CN.md) · [规则参考](Rules.md) |
| 配置导入、WebAssembly 与 WebDAV | [配置工作流](Profile-Workflows.zh-CN.md) |
| 监听、出站、DNS 与 TUN | [配置参考](Configuration.md) · [协议与转发](Transports.zh-CN.md) |
| 凭据、信任边界与故障定位 | [安全](Security.md) · [故障排查](Troubleshooting.md) |
