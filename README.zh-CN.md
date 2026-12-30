# Corduit

[English](README.md) · [文档首页](wiki/Home.md) · [配置参考](wiki/Configuration.md) · [WASM 与 WebDAV](wiki/Profile-Workflows.zh-CN.md) · [GitHub Wiki](https://github.com/blueokanna/Corduit/wiki)

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B-blue)](Cargo.toml)

Corduit 是可嵌入应用进程的同步 Rust 网络引擎。宿主可以离线校验订阅，管理代理监听、DNS 和报文隧道，在同一实例内完成路由、热重载及连接统计。协议编解码组件也可按 `no_std + alloc` 构建。

本页对应 **0.5.2 源码**。crates.io 徽章和 [docs.rs](https://docs.rs/corduit) 指向已发布版本。集成新接口前请核对宿主的锁文件。

## 合法使用

请在取得网络和设备所有者授权后使用 Corduit，并遵守适用的电信、网络接入、出口管制和制裁法规。部分司法辖区，对提供或使用代理、VPN 和隧道规避国家网络管控有法律限制。维护者可关闭涉及违法用途的议题和合并请求。

Corduit 采用 PolyForm Noncommercial 1.0.0 许可证。[许可证全文](LICENSE)

## 本地自检

安装 Rust 1.95 或更高版本及目标平台的 C 工具链。在源码目录中分别运行以下命令。

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

[最小实例](examples/minimal.rs) 在 `127.0.0.1:17890` 启动 HTTP 与 SOCKS5 混合监听，读取状态后停止。[RPC 自检](examples/rpc_server.rs) 使用端口 `17895`，依次检查健康端点、带令牌的 RPC 请求和进程内调用。端口被占用时，可分别设置 `CORDUIT_PORT` 和 `CORDUIT_RPC_PORT`。两个程序都会在自检完成后退出。

## 嵌入应用

```rust
use corduit::engine::{Config, Corduit};

fn load(path: &std::path::Path) -> Result<Corduit, Box<dyn std::error::Error>> {
    let profile = Config::import_file(path)?;
    let engine = Corduit::from_profile(profile)?;
    engine.start()?;
    Ok(engine)
}
```

宿主在服务运行期间持有实例，更新时调用 `reload_profile`，退出时调用 `stop`。不含外部提供器的类型化配置可以直接交给 `Corduit::new`。`new_process_default` 会安装旧版进程级接口使用的兼容状态，应由一个实例管理。系统 VPN 和路由表也需由宿主明确管理生命周期。

| 宿主 | 接口 | 参考 |
| --- | --- | --- |
| Rust 服务或桌面应用 | 类型化引擎、实例解析器、拨号上下文和连接统计 | [Rust API](wiki/Rust-API.md) |
| 原生应用或跨语言绑定 | C ABI，使用 JSON 或 RustBinary | [调用约定和内存管理](wiki/FFI-API.md) |
| 本地控制面板 | 带认证的 HTTP 或 WebSocket RPC | [RPC API](wiki/RPC-API.md) |
| Apple 网络扩展 | 双栈 Packet Tunnel 支持按目的地址或 macOS 应用签名选流。iOS、iPadOS 按应用接管需要 MDM。 | [集成与签名](wiki/Apple-Packet-Tunnel.zh-CN.md) |

## 配置与路由

`Config::import_file` 读取 JSON、YAML、TOML 和 RustBinary（`.rbin`）。每份配置上限为 16 MiB。需要保留节点或规则提供器时，应传递完整的 `ImportedConfig`。

导入器接受原生配置及支持的 Clash 和 Mihomo 字段，检查字段类型、策略组引用、规则目标和协议参数。离线校验与运行时共用协议解析器，校验期间不创建出站或连接池。本地 VPN 配置可能需要读取证书和密钥文件。[订阅导入](wiki/Profile-Workflows.zh-CN.md#导入与启用)会在读取文件前拒绝此类引用。

[URI 订阅](src/engine/config/import/links.rs)每行写一条分享链接，也可将整个列表用 Base64 或 Base64URL 编码一次。支持 `ss://`、`trojan://`、`socks5://`、`vmess://` 和 `vless://` 等格式，最多 10,000 条。导入器不会继续下载解码后列表中的 URL。

```yaml
mixed-port: 17890
bind-address: 127.0.0.1
allow-lan: false
mode: rule
rules:
  - DOMAIN-SUFFIX,example.org,DIRECT
  - MATCH,REJECT
```

[规则](wiki/Rules.md) 按声明顺序执行。条件包括域名和正则、地址段、端口、入站身份、进程信息、GeoIP、Geosite、外部规则集及 WebAssembly。`AND`、`OR` 和 `NOT` 可组合条件。进程规则依赖宿主提供的元数据。地址条件使用 `no-resolve` 可避免主动解析。建议用明确的末条规则指定未命中时的行为。

策略组支持手动选择、延迟测试、故障转移、负载均衡和 `smart` 自适应选择。Smart 分别记录 TCP 拨号和 TLS 首响应耗时。遇到暂时性拨号错误时，`fallback`、`url-test` 和 `smart` 在 5 秒内最多发起 5 次尝试，嵌套组共享预算。已转发的业务数据不会重放。

订阅刷新会复用配置不变的节点及其探测结果。同名节点更换服务器或凭据后，内核会清除该节点的健康记录，重建依赖它的策略组。手动选择的名称仍在组内时，选择继续生效。

节点和策略组可携带 Material Symbols 元数据，包括字形系列、填充、字重、粗细和光学尺寸。Rust 宿主通过 `OutboundConfig::icon_metadata()` 读取设置，并在自己的界面中渲染。[图标配置](wiki/Configuration.md#图标元数据)

`relay` 按顺序连接 2 至 8 个不同的静态 TCP 节点，本机只拨号首跳。Snell、ShadowsocksR、Mieru 和未启用 TLS 的 GOST Relay 可用于任意一跳。启用 TLS 的 GOST Relay、OpenVPN、AnyConnect、GlobalProtect、SSTP 和 Tsubasa 仅限首跳。上述 IP 隧道的第二跳填写单播 IP 地址。使用 IPv6 时，须配置并成功协商相应地址族。[各跳协议说明](wiki/Transports.zh-CN.md#故障切换与多跳代理)

末跳为 SOCKS5 或无插件 Shadowsocks 且设置 `udp-over-tcp: true` 时，UDP 可沿整条链转发。末跳要求旧版封装时选用 v1。各条链独立维护 UDP 关联，前置节点只需支持 TCP。[多跳 UDP 配置](wiki/Transports.zh-CN.md#故障切换与多跳代理)

转发 UDP 时，自动组先检查节点能否处理目标地址和回包来源。Snell 入口即使请求域名，回包也需要源 IP。UoT v2 在这种情况下逐包携带地址。对端要求见 [UDP 路径选择](wiki/Transports.zh-CN.md#udp-路径选择)。

### 自定义分流、私有组网和线路诊断

- `ProfileEdits::from_file` 可导入 JSON、YAML、TOML、CSV、NDJSON、JSON5 和 HJSON 规则。可为网站、进程或 `airlane` 等离线预设指定出站。`policy-tree` 支持共享分支，`explain_route` 可预览选路过程。
- `chains` 指定前置入口、可选中间节点和固定出口。备用入口沿用相同的后续节点，遇到认证拒绝时停止尝试。
- 本地 `tailscale` 出站的 `mesh` 模式使用 WireGuard，不需要注册账号。通过可信渠道交换设备公钥和初始端点。默认走 UDP 直连，Cloudflare STUN、DERP 区域和强制 TURN 都需显式配置。能否直连取决于实际网络。
- UDP 故障切换可配置两个独立的 DERP 区域，并在两端启用 `mesh.derp.redundant-udp: true`。设备保持所有已配置区域在线。未分片的 UDP 数据报经至多两条健康链路发送，副本共用同一 WireGuard 计数器，接收端至多接收一次。中继流量最高可增至两倍。[停机测试与限制](wiki/Paths-and-Mesh.zh-CN.md#双向-tcp-重传与区域切换)
- sing-box 导入器支持部分监听、出站和 `route` 规则，加载前检查 TLS、UDP 封装和传输选项。同一方向的端口与端口范围取并集，源端口和目标端口条件须同时满足。
- `type: tsubasa` 通过 Tsubasa v2 会话承载 IPv4 和 IPv6。`post-quantum: true` 要求使用 X25519 与 ML-KEM-768 混合密钥交换，`paths` 可为同一会话建立最多 16 条 UDP 流。Tsubasa 流模式通过 yamabiko 接入。[传输配置](wiki/Transports.zh-CN.md#tsubasa-与-nowhere)
- Windows 宿主可显式调用 `enable_system_proxy` 选择正在运行的回环 HTTP 或混合监听器。Rust API 和鉴权 RPC 通过 `measure_speed` 提供直连和指定代理测速。每次测速会访问 Cloudflare，出口和测速节点信息由宿主应用展示。

[配置与信任边界](wiki/Paths-and-Mesh.zh-CN.md) · [验收范围与限制](wiki/Verification.zh-CN.md) · [实测记录](wiki/Performance.md)

### 桌面流量接管与 DNS

进程级接口在监听启动后安装 TUN 路由。以下双栈配置通过物理接口直连，使用 DNS over TLS，每分钟保存解析缓存。严格路由要求 IPv4、IPv6 默认路由均可用。单栈主机可设置 `strict-route: false`。缓存包含访问记录，应限制目录权限。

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

`native` 返回真实地址，`hijack` 遵循 `dns.enhanced-mode`。`auto` 默认拦截 UDP 53，启用 Fake-IP 后同时拦截 TCP 53。需要真实记录的查询使用配置的解析器，转发前清除客户端 ECS。`disabled` 将 DNS 交给普通路由。显式设置的拦截选择器会替换默认值。详见 [TUN 配置](wiki/Configuration.md#tun)。

桌面端可单独启用 TUN，保持系统代理关闭。SolidTCP 需要一个监听回环地址的 SOCKS5 或 mixed 入站。[TUN 与代理 DoH 配置](wiki/Configuration.md#仅使用-tun)

LocalSend 默认向 `224.0.0.167:53317` 发送 UDP 组播发现设备，文件传输则通过 TCP 单播连接对端。组播应保留在局域网接口。若 VPN 接管了对端地址，请在兜底规则之前将该地址分流至 `DIRECT`。[Linux TUN](wiki/Verification.zh-CN.md#局域网发现与文件传输) 与 [Android 双模拟器](wiki/Verification.zh-CN.md#android-localsend)均通过双向文件传输。Android 覆盖普通 VPN 和严格 DNS 两种配置。

普通查询使用 `nameserver-policy`，代理节点使用 `proxy-server-nameserver-policy`。两者都支持域名模式、`rule-set:<域名规则提供器>` 和 `geosite:<类别>`，用逗号分隔的选择器共用同一组上游。直连拨号可配置 `direct-nameserver`。[DNS 分流配置](wiki/Configuration.md#节点和直连分流)

TCP DNS、DoT 和 DoH 可跟随出站规则或显式指定策略组。DoQ 和 DoH3 还需启用 `quic` 特性并使用支持 UDP 的出站。Surge 模块通过 `encrypted-dns-follow-outbound-mode = true` 启用自动选路。代理节点域名可通过独立的 `proxy-server-nameserver` 解析。代理失败时不回退直连。[端点写法与缓存限制](wiki/Profile-Workflows.zh-CN.md#导入与启用)

设置 `dns.concurrent-encrypted-dns: true`，并在 `dns.nameserver` 中列出加密上游。缓存未命中时，内核并发查询，按记录类型采用首个有效正应答。查询预算内没有正应答时，才采用空应答或域名不存在结果。启用此选项后，直连和代理测速均使用配置的解析策略。代理测速经指定出站连接选出的 IP，TLS 仍按 `speed.cloudflare.com` 校验证书。[上游选择与引导解析](wiki/Configuration.md#并发加密-dns)

设置 `dns.dnssec: true` 可在本地验证 DNS 签名链。自定义信任锚通过 `dnssec-trust-anchors` 指定 DS 记录。本地验证与显式代理组、跟随出站模式及加密上游并发查询互斥。[DNSSEC 配置](wiki/Configuration.md#dnssec-与-masque)

TUN 使用 Fake-IP 时，`fake-ip-filter` 支持域名模式、`rule-set:<域名规则提供器>` 和 `geosite:<类别>`。每次查询使用当前规则数据。默认命中时走真实解析，`whitelist` 模式只对命中项分配合成地址。[Fake-IP 过滤配置](wiki/Configuration.md#fake-ip-过滤)

物理网络切换后，宿主可在内核进程调用 `notify_network_change`。内核淘汰旧网络的 DNS 应答，保留有效 Fake-IP 租约。[嗅探设置](wiki/Configuration.md#sniffer)可按端口读取 HTTP Host、TLS SNI 及 QUIC v1/v2 Initial 中的域名，也可按源地址或目的网段排除流量。默认关闭目标覆盖。

进程内方法 `generate_age_key` 支持 X25519、MLKEM768-X25519 和 OpenSSH Ed25519，返回未加密私钥。`age_recipient` 校验私钥并返回公开收件人。`no_std + alloc` 调用方生成密钥时需提供安全随机源。[Age 密钥接口](wiki/Methods-Reference.md#age-密钥)

### 配置工具

- [本地配置副本](wiki/Profile-Workflows.zh-CN.md#模块规则与本地副本)可合并订阅、规则和 DNS 预设，并执行有预算限制的 WASM 转换。宿主可浏览 Surge 与 ClashModule 目录，离线预览 Quantumult X 资源合集，查看跳过的行，将支持的 HTTP 动作绑定到授权站点。远程 JavaScript 需要宿主提供对应的 WASM 实现。
- [模块验证](wiki/Verification.zh-CN.md#模块导入与-http-动作)覆盖 827 份 ClashModule 归档正文。797 份通过严格导入，其中 455 份需要宿主提供脚本或文件。[Rust WASM 本地回放](wiki/Profile-Workflows.zh-CN.md#响应过滤器)验证了 454 个 HTTP 脚本标识中的 32 个，涉及 24 份文档。已验证的 36 个文档与标识组合中，34 个改写响应正文，2 个返回经授权的微信跳转。[回放报告](scripts/check_response_replays.py)列出已验证标识和部分覆盖文档的缺口。Surge、Loon 声明及[六个 WASM 面板](wiki/Profile-Workflows.zh-CN.md#任务与面板)另有独立测试。
- [WebAssembly](wiki/Profile-Workflows.zh-CN.md#webassembly-接口) 支持配置转换、路由条件及[授权 TLS 检查中的 HTTP 策略](wiki/Profile-Workflows.zh-CN.md#http-策略)。默认执行使用独立状态和有限预算，不开放宿主导入。Rust 应用可通过 `apply_trusted` 为已审查的配置转换模块注册宿主函数，也可通过 `TrustedProfileScript` 编译一次后重复调用。
- [策略模块](scripts/profile-policy/) 根据节点列表生成地区分组、服务分流、DNS 和 MRS 提供器声明。策略在编译时嵌入，启用前应核查远端来源。
- [WebDAV](wiki/Profile-Workflows.zh-CN.md#webdav-版本控制) 读写单个 HTTPS 资源。创建使用 `If-None-Match: *`，更新要求同一资源的强 ETag。下载完成后由宿主决定是否启用。

## 协议与传输

[协议指南](wiki/Transports.zh-CN.md)说明数据报封装、入站认证、故障切换和免 root 的 tailnet 端口转发。[集成验收](wiki/Verification.zh-CN.md)分别列出本地回归与独立对端测试。

| 路径 | 支持范围 |
| --- | --- |
| 入站 | HTTP、SOCKS5、混合监听、Shadowsocks 2017 和 2022、Snell v3 至 v6，以及强制 TLS 和协议认证的 Trojan、VLESS 和 GOST Relay v1。SOCKS5 和混合监听支持 UDP ASSOCIATE 与 UoT v1/v2。每条 VLESS 连接可并发承载最多 64 个 XUDP 会话。经授权的 TLS 检查支持 HTTP/1.1，也可显式启用 HTTP/2。Linux 和 Android 支持 TCP REDIRECT 和 TPROXY。为 TPROXY 设置 `udp: true` 可在同一端口接收透明 UDP。 |
| HTTP 与 SOCKS 出站 | HTTP CONNECT 可选 TLS，SOCKS4/4a 支持 TCP，SOCKS5 支持 CONNECT 和 UDP ASSOCIATE。HTTP CONNECT、SOCKS4a 和 SOCKS5 可与兼容对端使用 UoT v1/v2。 |
| Shadowsocks | AEAD 2017 和 [Shadowsocks 2022](wiki/Transports.zh-CN.md#shadowsocks-2022) 的入站和出站均支持 TCP、原生 UDP 与 UoT v1/v2。每个监听器使用一组凭据。2022 版 AES 出站支持 SIP023 身份头。出站启用 TCP 插件后，数据报需走 UoT。 |
| ShadowsocksR、Snell | SSR 部分方法支持原生 UDP。Snell v3 至 v6 客户端和服务端均可通过 TCP 承载 UDP。监听器逐包选路，回包须提供源 IP。 |
| VMess、VLESS、Trojan | 出站共用 TCP、WebSocket、HTTPUpgrade、HTTP/2、gRPC 与 XHTTP 传输。VMess 出站和 VLESS 双向支持普通 UDP 分帧、仅限 IP 目标的 PacketAddr 及 XUDP。Vision 要求在原始 TCP 上使用 TLS 1.3 或 REALITY，UDP 只走 XUDP。Trojan 复用 TLS 流传递带地址的 UDP 帧。 |
| [数独](wiki/Transports.zh-CN.md#数独) | 原生 KIP 支持原始 TCP、legacy HTTP 前导头、WS/WSS、HTTP/1.1 双向 POST 及上下行分离的 HTTP/1.1 和 HTTP/2 会话。上下行可独立选用经典线索或压缩分组，上行默认使用经典线索。带地址的 UDP 数据报走独立隧道。`sudoku-core` 和 `naive-core` 提供适用于 `no_std + alloc` 的固定缓冲编解码器。 |
| Naive 与 MASQUE | Naive 使用 HTTP/2 或 HTTP/3 CONNECT，可选 UoT v1/v2。MASQUE 的 CONNECT-UDP 支持 HTTP/1.1、HTTP/2 和 HTTP/3。CONNECT-IP 需要 `ip-tunnel`，支持 HTTP/1.1 和 HTTP/2。HTTP/3 需要 `quic`。 |
| 其他出站 | AnyTLS 支持 UoT v1/v2。另支持 GOST Relay v1、TCP 上的 Mieru v3，以及固定主机公钥的 SSH。SSH 的 TCP 使用 `direct-tcpip`，UDP 使用 OpenSSH 点对点隧道并需要 `ip-tunnel` 特性。ShadowQUIC 需要 `quic` 特性。 |
| 系统流量策略 | Linux 和已取得 root 权限的 Android 可通过 cgroup v2 eBPF 按 UID 标记新建 TCP、UDP 套接字，双栈策略路由可由 Corduit 或宿主管理。Windows 使用 IP Helper 管理 Wintun 路由，可选用动态 WFP 过滤器将指定程序的连接限制在 Wintun 与回环接口上。详见[平台验收](wiki/Verification.zh-CN.md#系统流量策略)。 |
| [AnyConnect CSTP](wiki/Transports.zh-CN.md#anyconnect-cstp) | 宿主完成登录并提供 `webvpn` 会话值。CSTP v1 通过校验证书的 TLS 承载 IPv4 和 IPv6 TCP、UDP 及网关 DNS。内核不处理交互式登录和 DTLS。 |
| [GlobalProtect GPST](wiki/Transports.zh-CN.md#globalprotect-gpst) | 宿主提供网关用户名和 `authcookie`。GPST 在网关路由范围内通过校验证书的 TLS 承载 TCP、UDP 及 DNS。内核不处理门户登录、HIP 上报和 ESP。 |
| IP 隧道与组网 | WireGuard 支持含双栈地址和隧道内 DNS 的 [WARP 配置](wiki/Transports.zh-CN.md#wireguard-与-warp)。另支持 IKEv2/IPsec、Tailscale/Headscale 和 EasyTier。[SSTP](wiki/Transports.zh-CN.md#sstp) 通过校验证书的 TLS 和 PPP 转发 TCP 和 UDP，支持 IPCP 和可选的 IPv6CP。[OpenVPN](wiki/Transports.zh-CN.md#openvpn-控制通道) 使用 `ip-tunnel`，支持用户态 IPv4 或双栈 TUN、AES-GCM、`tls-auth` 和 `tls-crypt` v1。部分模式依赖系统权限或原生网络接口。 |
| 可选传输 | ShadowTLS v1–v3 承载 TCP，配置内层 Shadowsocks 后可通过 UoT v1/v2 转发 UDP。TUIC v4 使用令牌，v5 使用 UUID 与密码，两者均支持原生数据报和 QUIC 流封装的 UDP。Hysteria v1 和 Hysteria2 均支持 TCP 与 UDP。Hysteria2 的 UDP 需服务端明确许可并协商 QUIC DATAGRAM。 |

[免 root 的 tailnet 服务](wiki/Transports.zh-CN.md#免-root-的-tailnet-服务)通过 Rust 用户态协议栈将指定 TCP、UDP 端口映射到本机回环服务。每个节点使用独立身份，无需创建系统 TUN 设备。接管整机流量仍需满足相应平台的权限要求。

SOCKS5 UDP 按客户端关联和目标维护已认证的控制连接，支持多次回包，丢弃 SOCKS5 分片，并将中继地址限制为控制连接对端。仅提供 TCP 的上游可设置 `udp: false`。通过平台接口启动 TUN 后，SolidTCP 在 TCP、UDP 和 DNS 分流前重组入站 IPv4 和 IPv6 报文。

接管流量前，可用 `Config::endpoint_capabilities()` 按索引检查入站和出站的编译特性与 UDP 回包方式。通过[鉴权后的 WebSocket](wiki/RPC-API.md#流量与日志订阅)可以订阅实时流量和日志。

### 构建选项

[默认特性](Cargo.toml) 包含 `std`、TLS、`reality`（同时启用 `tls13`）、WireGuard、IKEv2、SSTP、Tailscale、EasyTier 和 `tls-mitm`。TLS 检查需要单独配置监听才会运行。`tuic`、`hysteria` 和 `hysteria2` 分别按需启用，并引入 `quic`。`shadowtls` 需要单独启用。跨平台迁移配置时，请先核对目标产物的编译选项。

```sh
cargo build --locked --release
cargo check --locked --no-default-features
cargo check --locked --no-default-features --features std
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
```

## 部署与验证

CI 使用固定版本的 Concord、GOST、mihomo 和 sing-box 进行回环互通测试。QUIC 矩阵覆盖 Hysteria、Hysteria2 和 TUIC v5 上的 IPv4、IPv6 TCP 和 UDP。Windows 还运行 TUIC v4/v5、Hysteria2 和 ShadowQUIC 独立服务端。配置、WebAssembly 和报文使用覆盖率引导模糊测试，每周增加测试轮次。[集成验收](wiki/Verification.zh-CN.md)

Ubuntu 24.04 作业在隔离的 Linux 网络命名空间内启动 OpenSSH 和 OpenVPN 2.6，验证 TCP 转发及双栈隧道流量。[Linux 对端验收复现步骤](wiki/Verification.zh-CN.md#linux-原生对端验收)

只需本机访问时，监听地址应限制在回环接口。控制令牌、CA 私钥、订阅地址和提供器缓存均需限制访问。[TLS 检查](wiki/Profile-Workflows.zh-CN.md#授权范围内的-tls-检查)要求客户端授权、独立签发 CA 和上游证书校验。CONNECT 和显式关联的 TUN 流量可使用 HTTP/1.1 或按完整消息处理的 HTTP/2。检查范围不含 HTTP/3、协议升级和双向流式 RPC。

Windows 明文 TCP 转发线程共用最多 512 KiB 大块缓冲。修复半关闭后，与 `6a6464f` 的[两组回环测试](wiki/Performance.md#修复-windows-tcp-半关闭后的复测)各测 16 对，复用连接和独立连接的全双工合计吞吐分别提高 11.73% 和 14.29%。复用下载合计提高 1.45%，16 对中赢 8 对。该组 RTT P99 中位数从 89.65 升至 99.70 µs。独立组单路和八路下载分别下降 4.36% 和 8.48%。[空闲内存及同类程序对照](wiki/Verification.zh-CN.md#socks5-回环测量) · [TUN 与 DNS 负载测试](wiki/Performance.md)

可复现的缺陷请提交至 [GitHub Issues](https://github.com/blueokanna/Corduit/issues)，附上源码版本、编译特性、目标平台、地址族和脱敏配置。请移除令牌、密码、订阅地址和私钥。分发条款见 [LICENSE](LICENSE)。
