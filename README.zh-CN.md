# Corduit

Corduit 是可嵌入应用的 Rust 代理引擎。HTTP、SOCKS5 与 TUN 入站共用一套路由规则。宿主通过同步 API 配置 DNS 策略、查询连接统计和热重载配置。协议编解码可独立构建为 `no_std + alloc`。

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![docs.rs](https://img.shields.io/docsrs/corduit)](https://docs.rs/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blue)](Cargo.toml)

[English](README.md) · [配置参考](wiki/Configuration.md) · [宿主接入](wiki/Rust-API.md#arcadiaplus) · [环回基准测试](#环回基准测试) · [Wiki](https://github.com/blueokanna/Corduit/wiki)

---

## 法律声明（构建与运行前必读）

Corduit 是网络工程工具，涵盖代理协议、规则路由、DNS 与用户态 TCP/IP 协议栈，仅面向**合法用途**发布。

- **适用法律。** 本仓库、许可证与文档均受适用法律约束，使用者对其使用行为负责。
- **不得用于违法用途。** 在某些司法辖区（包括中国大陆），提供或使用代理、VPN、隧道类服务规避国家网络管控属于违法。Corduit 不授予此类权利，维护者既不授权也不支持。
- **TUIC、Hysteria v1 与 Hysteria2 默认关闭。** 三者分别由 `tuic`、`hysteria` 和 `hysteria2` Cargo 特性启用。
- **违法用途不提供支持。** 涉及违法用途的 issue、PR、讨论一律关闭。
- **无担保、无责任。** 软件按「现状」提供，见 [LICENSE](LICENSE)：其中的附加许可人条款把合法使用作为所有许可的前提条件。
- 如需确定特定用途的法律要求，请在构建或运行前咨询适用司法辖区内的执业律师。

---

## 目录

- [设计动机](#设计动机)
- [能力概览](#能力概览)
- [协议支持](#协议支持)
- [架构](#架构)
- [执行模型](#执行模型)
- [构建](#构建)
- [驱动引擎](#驱动引擎)
- [配置](#配置)
- [规则引擎](#规则引擎)
- [TUN 数据通路](#tun-数据通路)
- [环回基准测试](#环回基准测试)
- [安全模型](#安全模型)
- [测试与持续集成](#测试与持续集成)
- [平台支持](#平台支持)
- [目录结构](#目录结构)
- [已知边界](#已知边界)
- [许可证](#许可证)

## 设计动机

宿主可在接管流量前离线检查订阅与路由引用，再将同一份配置交给引擎。NextJson 0.1.6 原生解析 JSON、TOML 和单文档 YAML，三种格式共用同一套类型定义。Corduit 在解码过程中保留每个 YAML 键，按转义还原后的键名判重，并限制别名展开。RustBinary 0.1.10 编解码完整配置和 C ABI 消息。锁定的依赖图不含 Serde 系列库。

## 能力概览

| 领域 | 已实现 |
|---|---|
| **入站** | `http`、`socks5`、`mixed`（协议自动识别）、`mitm`（使用本地 CA 的 TLS 中间人解密）；Linux/Android TCP `redir`、`tproxy`；以及基于用户态协议栈的 TUN |
| **出站** | `direct`、`reject`、`socks5`、`socks4`/`socks4a`、`http`（明文或 TLS）、`shadowsocks`（2017 AEAD + SIP003 插件）、`shadowsocksr`、`snell` v4/v5、`vmess`、`vless`、`trojan`、`wireguard`、`ikev2`、`sstp`、`tailscale`、`easytier`、`naive`、`masque`、`connect-ip`，以及需显式开启的 `shadowtls` v3、`tuic` v5、`hysteria` v1、`hysteria2` |
| **策略组** | `selector`、`url-test`（带切换容差）、`fallback`、`load-balance`（轮询、一致性哈希、会话保持或 `smart` 自适应选择）、`relay`（有序 TCP 链） |
| **规则类型** | `domain`、`domain-suffix`、`domain-keyword`、`domain-regex`、`geosite`、`geoip`、`ip-cidr`、`src-ip-cidr`、`src-port`、`dst-port`、`in-port`/`in-type`/`in-name`/`in-user`、`process-name`、`process-path`、`network`、`rule-set`、`proxy-mode`、`wasm`、`and`/`or`/`not`、`match` |
| **规则集** | sing-box 源格式 JSON 与 SRS v1–5。Mihomo 文本和 YAML/JSON 载荷，以及域名和 CIDR 类型的 MRS v1 |
| **Geo 数据** | `geosite.dat`（分类）、`geoip.dat` 与 `Country.mmdb`（地址归属） |
| **DNS** | [RecurseX 0.2.7](https://crates.io/crates/recurse-x/0.2.7) 支持双栈引导解析、分域策略、DNSSEC 验证、MASQUE CONNECT-UDP、持久化缓存和 UDP/TCP 监听 |
| **运行时** | 热重载、逐连接流量统计、JSON-RPC 控制面、C ABI、Android JNI |

## 协议支持

### 入站

| 类型 | 说明 |
|---|---|
| `http` | CONNECT 与绝对 URI 转发，可选认证 |
| `socks5` | CONNECT、UDP ASSOCIATE、用户名/密码认证 |
| `mixed` | 同一监听器根据首字节识别 HTTP 或 SOCKS5，且不消费该字节 |
| TUN | 仓库内用户态 TCP/IP（`netstack`），带 fake-IP 池与 DNS 应答器 |
| `redir` | Linux/Android TCP REDIRECT 入站。通过 `SO_ORIGINAL_DST` 读取原始目标地址，并复用 SOCKS5 的路由和出站中继 |
| `tproxy` | Linux/Android TCP TPROXY 入站。在绑定前设置 `IP_TRANSPARENT`，通过 `getsockname` 读取内核保留的目标地址。宿主必须自行安装策略路由与 Netfilter 规则 |
| `inbounds` 中的 `tun` | 配置校验拒绝该类型。TUN 通过平台 API 启动 |
| `mitm`（`tls-mitm`） | 本地 TLS 中间人代理：接受 HTTP `CONNECT`，使用配置或自动生成的本地 CA（`ca-cert`/`ca-key` 或 `ca-cert-file`/`ca-key-file`，可选 `upstream-ca-cert`）签发证书终止客户端 TLS，再经正常路由和所选出站以校验证书的 TLS 转发 HTTP/1.1。请求体和响应体均采用有界缓冲的流式转发（逐段校验并转发 Content-Length 与 chunked 分帧，单条消息流式上限 4 GiB）。解密后的请求信息记录在 `corduit::mitm` 日志目标 |

### 出站

| 类型 | 说明 |
|---|---|
| `direct`、`reject` | 直连；fail-closed 拒绝 |
| `socks5`、`socks4`/`socks4a` | SOCKS 代理客户端 |
| `http` | HTTP 代理，可选 TLS |
| `shadowsocks` | 2017 AEAD 密码套件；SIP003 插件 `obfs`、`v2ray-plugin`、`shadow-tls` 全部以仓库内流实现 |
| `shadowsocksr` | TCP，支持 `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1` |
| `snell` | v4 与 v5，`obfs: http` / `obfs: tls` |
| `vmess` | TCP 和 WebSocket 可选 TLS，XHTTP 和 gRPC 必须开启 TLS。支持 TCP 与 UDP，按目标复用 UDP 流并限制缓存容量。 |
| `vless` | 原生 TLS、WebSocket、XHTTP 和 gRPC 均可承载 TCP 与长度分帧的 UDP。持久 UDP 关联按客户端和目标地址隔离。 |
| `trojan` | 通过原生 TLS、WebSocket、XHTTP 或 gRPC 转发 TCP 和 UDP，必须开启 TLS。 |
| `wireguard` | TCP 与 UDP 共享用户态隧道。每个出站使用一个 IPv4 或 IPv6 内层地址，最多 256 个会话。需启用 `wireguard` |
| `naive` | 每条 HTTP/2 CONNECT 隧道承载一条 TCP 流，强制校验 TLS 证书，支持可选 Basic 认证、填充类型 1 和 0 及旧版 `Padding` 协商 |
| `masque` / `connect-udp` | 校验 TLS 证书，默认通过 HTTP/2 或 HTTP/1.1 建立 CONNECT-UDP。启用 `quic` 后可用 `alpn: [h3]` 选择 HTTP/3 数据报或 RFC 9297 Capsule。 |
| `connect-ip` | 在校验 TLS 证书的 HTTP/2 或 HTTP/1.1 连接上用 RFC 9484 Capsule 转发 TCP 和 UDP。需启用 `ip-tunnel`。 |
| `shadowtls` v3、`tuic` v5、`hysteria` v1、`hysteria2` | 由 feature 门控（`shadowtls`、`tuic`、`hysteria`、`hysteria2`） |
| `ikev2` | 原生 IKEv2/IPsec 客户端，使用 UDP 500/4500（自动探测 NAT-T 及显式 `nat-t`、Non-ESP 标记与保活、INVALID_KE 与 Cookie 重试），ESP 支持 AES-GCM-16、ChaCha20-Poly1305 与 AES-CBC+HMAC-SHA2（X25519/MODP-2048）。未启用 NAT-T 时 IKE 保持在 UDP 500，ESP 使用原始 IP 协议 50 套接字（平台或权限不可用时失败关闭）。认证支持预共享密钥、EAP-MSCHAPv2 或 X.509 客户端证书（RFC 7427 SHA-2 签名：RSA、ECDSA P-256/P-384、Ed25519，保留传统 ECDSA 9/10；SPKI SHA-1 CERTREQ）。建连后处理 INFORMATIONAL/DPD 请求与探测、对端发起的 IKE SA 换钥（新 DH 交换、角色切换、旧 SA DELETE 与消息计数器重置）、对端发起的 CHILD_SA 换钥及 DELETE。内层 TCP/UDP 经共享用户态 IP 栈处理。需启用 `ikev2` |
| `sstp` | 原生 MS-SSTP v1 客户端：校验 TLS（`ca-cert`/`sni`）、HTTP `SSTP_DUPLEX_POST` 升级、Call Connect ACK/Connected 加密绑定（SHA-1/SHA-256）、PPP（LCP + PAP、MS-CHAPv2（含 RFC 3079 HLAK）或 EAP-MSCHAPv2 + IPCP），内层 TCP/UDP 共享用户态 IP 栈。需启用 `sstp` |
| `tailscale` | 官方 Tailscale 控制面与 Headscale：ts2021 Noise IK（`Noise_IK_25519_ChaChaPoly_BLAKE2s`）HTTP 升级、HTTP/2 注册与流式 `/machine/map`（支持 zstd 帧），WireGuard 数据面支持直连 UDP 与 DERP 中继回退（校验证书/`ca-cert` 及 `sha256-raw:` 固定）。主动保持 home DERP 连接以便对端发起中继流量，DERP 握手等待 ServerInfo 准入，并依次尝试 IPv4/IPv6 端点。也可作为静态 WireGuard 对端（`peer-public-key`/`private-key` + `server`/`port` 或 `endpoint`）。选项：`auth-key`、`control-url`、`hostname`、`state-file`、`node-key`/`machine-key`、`control-key`、`mtu`、`advertise-exit-node`。需启用 `tailscale` |
| `easytier` | 原生 EasyTier 节点协议（TCP）：`HandShake` protobuf 握手与网络密钥摘要、默认 AES-128-GCM 载荷加密（另实现 AES-256-GCM/ChaCha20/XOR 原语）、OSPF 路由同步（`OspfRouteRpc` / `SyncRouteInfo`，支持分片 RPC 与节点/连接拓扑），Data 报文承载内层 IP 流量至目标或经种子/静态节点转发。`secure-mode`/`secureMode` 启用 Noise XX 握手（`Noise_XX_25519_ChaChaPoly_SHA256`、密钥证明、root-key 会话）与按方向/纪元派生的 AEAD 流量密钥（`epoch || seq` 随机数尾部及重放保护），需要配置 `network-secret`。选项：`network-name`、`network-secret`、`local-address`、`peer-id`、`hostname`、`mtu`、`secure-mode`、`server`/`port`（或 `peer`/`static-peer`）。需启用 `easytier` |

默认 feature 集已启用 `std`、`tls`、`wireguard`、`ikev2`、`sstp`、`tailscale`、`easytier` 与 `tls-mitm`。IKEv2 握手/ESP/认证/换钥/DPD、SSTP 控制/加密绑定/PPP、Tailscale ts2021/HTTP2/WireGuard/DERP、EasyTier 普通与安全模式握手/路由同步/数据面，以及 TLS MITM 流式中继均包含仓内协议与回环集成测试。

另有多项需手动启用的真实对端/服务互通测试（`#[ignore]`，使用 `-- --ignored` 运行）：`ikev2_psk_interop_with_strongswan`、`ikev2_cert_interop_with_strongswan`（RSA/ECDSA 证书）与 `ikev2_eap_interop_with_strongswan` 对 strongSwan 6.1.0；`ikev2_session_control_interop_with_strongswan` 用短定时器验证 DPD 与对端发起的 CHILD_SA 换钥；`ikev2_ike_rekey_interop_with_strongswan` 验证连续对端发起的 IKE SA 换钥、旧 SA 删除、角色互换及内层流量不中断且保持同一隧道代（PSK 套件在 `NAT_T=false` 下亦通过原始 IP 协议 50 ESP 实测）；`sstp_interop_with_external_server` 对 accel-ppp 1.15.0；`control_plane_interop_with_headscale` 与 `derp_relay_interop_with_headscale` 对 Headscale 0.29.8（后者注册两个节点并通过真实内嵌 DERP 验证完整出站 UDP 数据面）；以及 `easytier_interop_with_reference_node` 与 `easytier_secure_mode_interop_with_reference_node` 对官方 EasyTier 2.6.4 的普通与安全模式。各测试的环境变量见配置 wiki。

[NaiveProxy 互通测试](src/engine/outbound/naive.rs)使用独立的 sing-box 1.14.10 服务端，验证了不受信任的证书被拒绝、错误凭据返回 HTTP 407，以及最大 131,073 字节的双向逐字节传输。填充类型 1 在收发两个方向各处理前 8 条记录。

`relay` 按顺序串联 2 至 8 个不同的静态节点。每跳支持 SOCKS5、SOCKS4a、HTTP CONNECT 和不带插件的 Shadowsocks 2017 AEAD。首跳还支持 HTTPS 代理、NaiveProxy、WireGuard 和 CONNECT-IP。两种 IP 隧道的第二跳须填写单播 IP。WireGuard 要求地址与隧道内地址同族，CONNECT-IP 要求地址位于代理通告的 TCP 可达范围内。客户端只拨号首跳，建连和测速均在同一时限内完成逐跳握手。配置校验会拒绝不兼容的跳点、动态成员和嵌套组。任一跳失败即终止请求。[三跳互通实测](wiki/Configuration.md#shadowsocks-多跳互通)

[WireGuard 测试](src/engine/outbound/ip_stack/wireguard_tests.rs)覆盖 IPv4、IPv6 内层 TCP 重传、半关闭、并发 UDP 关联和换钥时的迟到报文。Windows x64 使用独立的 sing-box 1.14.10 对端验证了预共享密钥、单次 UDP 请求的两次回复，以及经隧道发起的 HTTP 204 成功和 503 失败判定。参考程序仅用于测试。[Cookie 质询测试](src/protocol/wireguard/cookie.rs)在本地验证了认证、重试限制和过期处理。

MASQUE CONNECT-UDP 显式指定 ALPN 时只接受 `h3`、`h2`、`http/1.1` 中的一项。HTTP/3 和 HTTP/2 在初始 SETTINGS 中确认代理支持扩展 CONNECT 后才发送凭据。双方启用 HTTP/3 数据报时使用 QUIC DATAGRAM。按当前 1,200 字节的报文预算，首条请求可用的 UDP 载荷最多为 1,150 字节，对端限制更小时取较小值。超限会返回错误并保留会话。对端未启用 HTTP/3 数据报时，通过请求流发送 Capsule。

[CONNECT-IP](src/engine/outbound/masque/ip.rs) 在 `/.well-known/masque/ip/*/*/` 申请地址并等待路由通告。IPv4 和 IPv6 分别建立 MTU 为 1,280 字节的隧道，每条最多承载 256 条流。UDP 关联固定目标 IP 和源端口。内核逐包按最终的 TCP 或 UDP 协议校验当前路由，包括带有[受支持的 IPv6 扩展头](src/engine/outbound/masque/ip/packet.rs)的报文。路由仅在进程内生效。代理撤销当前地址时关闭对应隧道。此出站暂不支持 HTTP/3。

[HTTP/2 互通测试](src/engine/outbound/masque/ip/tests.rs)在 Windows x64 回环环境中使用 Xray 26.11.9。内层 IPv4 和 IPv6 的 TCP 两个方向均校验了 131,073 字节，满 MTU 数据报发送后均能继续复用 UDP 映射。客户端拒绝未受信证书，服务端对错误凭据返回 401。

[masque-go 0.7.0 互通测试](src/engine/outbound/quic_interop.rs)验证了证书拒绝、空载荷和多次回复。1,150 字节载荷成功送达，1,151 和 2,400 字节载荷被拒绝。随后同一 UDP 映射跨越 QUIC 换钥，连续完成 220 次往返。在 Windows x64 上回显 256 字节载荷，接收超时和事件唤醒两组的四轮 P50 中位数分别为 19.16 ms 和 1.35 ms。测试期间宿主机有并行构建任务。[测量方法与 1,600 个样本](wiki/Performance.md#masque-http3-数据报回环)

WireGuard 驱动在网络数据到达、应用读写或 IP 栈定时器到期时唤醒。Windows x64 已建加密隧道的 256 字节 UDP 回环测试中，四轮 P50 往返延迟的中位数从 15,559.10 µs 降至 90.35 µs。[方法、分位数与逐轮数据](wiki/Performance.md#wireguard-udp-加密回环)

使用独立 sing-box 对端时，每轮在一条 IPv4 回环 TCP 连接上依次上传和下载各 16 MiB，五轮有效载荷速率中位数为**上传 69.68 MiB/s、下载 98.49 MiB/s**。链式测试还验证了隧道内 CONNECT，以及单条流超时或取消后的隧道复用。[TCP 实测与进程 CPU 时间](wiki/Performance.md#wireguard-tcp-加密回环)

[Xray 互通测试](src/engine/outbound/vless/interop.rs) 在 Windows 环回环境中验证了 21 组配置。VLESS、VMess、Trojan 分别通过原生 TLS、WebSocket、XHTTP 的 `stream-one`、`stream-up`、`packet-up` 和 gRPC 的 `Tun`、`TunMulti`，向 IPv4 与 IPv6 目标收发 TCP 和 UDP 数据。VLESS `Tun` 另行验证了 40 条并存关联和 120 个回包。Xray `v26.11.9` 监听 IPv4 环回地址，测试未覆盖 REALITY。

XHTTP 和 gRPC 要求 ALPN 协商为 `h2`，WebSocket 使用 HTTP/1.1。导入器拒绝 XTLS Vision、XUDP、XMUX、独立下载配置、基于 HTTP/3 的 XHTTP 和 Shadowsocks 2022 密码套件。

[QUIC 互通测试](src/engine/outbound/quic_interop.rs)在 Windows x64 环回环境中使用 Hysteria 1.3.5、Hysteria 2.14.1 和 tuic-server 1.0.0。三组均拒绝错误密码和未受信任的证书，连续两次通过 HTTP 204 探测，并将 503 判为失败。Hysteria 1 仅支持 TCP。Hysteria 2 和 TUIC v5 的两种 UDP 模式均完整收回 17 字节与 2,400 字节载荷。TUIC 单向流模式随后又完成了 105 次收发。TUIC 测试服务端的外部 UDP 报文上限设为 4,096 字节。

TUIC v5 使用 NewReno，拒绝 BBR、CUBIC 和 0-RTT。Hysteria 2 的 `up` 对同一连接中新发的 STREAM 和 DATAGRAM 载荷合计限速，重传不重复扣除额度。`down` 向服务端通告接收速率。两者单位均为 Mbps。

## 架构

```
        client ──▶ inbound ──▶ router ──▶ policy group ──▶ outbound ──▶ server
                     │           │
                     │           └── rule table · rule providers · geo databases
                     └── netstack (TUN) · DNS resolver · connection tracker
```

- **`engine/config`** —— 配置模型、校验和编解码层。
- **`engine/routing`** —— 规则编译与匹配。域名与后缀索引缩小候选范围，并保持规则的求值顺序。
- **`engine/ruleset`** —— `.srs` 与 `.mrs` 解码器、压缩域名集合和规则模型。
- **`engine/geo`** —— Geo 数据库：严格 protobuf 解码、分类与国家码首次使用即编译、地址区间合并。
- **`engine/outbound`** —— 出站协议和策略组。
- **`engine/inbound`** —— 监听器。
- **`dns`** —— 配置模型与 RecurseX 解析器之间的适配层。
- **`netstack`** —— 用户态栈：TCP 状态机、UDP 会话、TUN 集成、平台路由。
- **`protocol`**、**`crypto`** —— 线路编解码与密码学原语，两者均兼容 `no_std`。
- **`common`** —— 同步原语、套接字、缓冲流、定时器、取消机制及订阅更新使用的 HTTP 客户端。

`protocol` 和 `crypto` 可独立于 `engine` 编译。配置校验器复用 SolidTCP 的 DNS 选择器解析逻辑，确保校验与报文分发采用相同的目标匹配规则。

## 执行模型

引擎采用同步 I/O，显式管理任务与线程的生命周期。

- [Courierust](https://crates.io/crates/courierust) 的工作窃取线程池负责调度短任务。
- 在 Unix 和 Windows 上，直接命中 DIRECT 出站的 SOCKS5 与 HTTP CONNECT 隧道在握手后移交给共享线程。每个线程通过 `poll` 或 `WSAPoll` 管理最多 32 条隧道。收到单向 FIN 后，隧道仍占用监听器名额，直至连接关闭。
- 阻塞式传输由连接线程处理下行，独立工作线程处理上行。网络操作依据传输层能力使用截止时间与取消机制。

## 构建

最低支持 Rust 1.95，使用 2024 版次。启用 `std` 时，RecurseX 的 DNSSEC 依赖 `ring`，需要目标平台的 C 工具链。`.srs` 使用 `zlib-rs` 解压，`.mrs` 使用内置的 Rust 解码器。Cargo 按 `Cargo.lock` 解析注册表依赖。CI 检查锁文件中的 Serde 包及仓库中随库分发的第三方源码。

```bash
cargo build --locked --release
cargo build --locked --release --no-default-features --features std
```

### Feature 开关

| Feature | 默认 | 作用 |
|---|---|---|
| `std` | 开 | 线程化引擎层（隐含 `tls`） |
| `ikev2` | 开 | 原生 IKEv2/IPsec 出站（隐含 `std`、`ip-tunnel` 与 `ikev2-core`） |
| `sstp` | 开 | 原生 MS-SSTP 出站（隐含 `std`、`ip-tunnel` 与 `sstp-core`） |
| `tailscale` | 开 | Tailscale/Headscale 控制面、DERP 与 WireGuard 数据面（隐含 `std`、`ip-tunnel` 与 `wireguard`） |
| `easytier` | 开 | EasyTier 节点协议，含普通与安全模式（隐含 `std`、`ip-tunnel` 与 `easytier-core`） |
| `tls-mitm` | 开 | 使用本地 CA 的 TLS 中间人 `mitm` 入站（隐含 `std` 与 `tls`） |
| `solidtcp-core` | 关 | `no_std + alloc` SolidTCP 报文编解码、TCP 发送队列与稀疏重组 |
| `ikev2-core` | 关 | `no_std + alloc` IKEv2 报文、DH、ESP 与 SA 编解码 |
| `sstp-core` | 关 | `no_std + alloc` SSTP 帧、控制消息与 PPP 编解码 |
| `wireguard-core` | 关 | `no_std + alloc` WireGuard Noise 握手与认证传输核心 |
| `tailscale-core` | 关 | `no_std + alloc` Tailscale 密钥与 NaCl box 原语 |
| `easytier-core` | 关 | `no_std + alloc` EasyTier 帧、protobuf 消息与报文加密 |
| `tls` | 开 | 依赖 TLS 的出站所用的客户端 / 服务端层 |
| `ip-tunnel` | 由 `wireguard` 启用 | 进程内 IP 栈与 MASQUE CONNECT-IP |
| `wireguard` | 开 | WireGuard 协议与出站，启用 `ip-tunnel` |
| `quic` | 关 | 仓库内 QUIC v1 传输（RFC 9000/9001/9002）与 MASQUE CONNECT-UDP 的 HTTP/3 支持 |
| `tuic`、`hysteria`、`hysteria2` | 关 | 对应出站（隐含 `quic`） |
| `tls13-core` | 关 | TLS 1.3 `ClientHello` 生成与线路编解码 |
| `reality-core` | 关 | REALITY 线路处理（隐含 `tls13-core`） |
| `tls13` | 关 | 同步 TLS 1.3 客户端（隐含 `std` 和 `tls13-core`） |
| `reality`、`shadowtls` | 关 | REALITY 与 ShadowTLS v3 客户端（隐含 `tls13`） |

设置 `default-features = false` 即可使用 `no_std + alloc` 基础构建，其中包含 SOCKS 地址编解码、STUN 编解码与密码学原语。启用 `solidtcp-core`、`ikev2-core`、`sstp-core`、`tls13-core` 或 `reality-core` 可使用相应的可移植协议核心。`solidtcp-core` 复用桌面 SolidTCP 使用的严格 IPv4/IPv6/TCP/UDP 报文校验、累计 ACK 发送队列和有界乱序重组逻辑，固件只需提供设备适配和单调时钟。
IKEv2 与 SSTP 在创建私钥、nonce 或挑战值时，如果板级适配没有提供安全熵源会明确返回熵源错误，不会使用确定性回退值。
WireGuard、Tailscale 与 EasyTier 也提供调用方熵源适配或显式 nonce 接口，板级代码可以在同一边界注入随机性。

## 驱动引擎

```bash
cargo run --locked --example json_api
```

`api::start_proxy_from_file` 读取 JSON、YAML、TOML 和 RustBinary（`.rbin`）配置文件。内存中的 JSON 或 YAML 文本使用 `api::start_proxy_from_yaml`，TOML 文本使用 `api::start_proxy_from_toml`。三种入口都有对应的 `reload_config_from_*` 方法。使用类型化接口时，将 `engine::Config` 传入 `engine::Corduit::new`，通过 `start` 和 `stop` 管理生命周期。[示例](examples) · [Rust API](wiki/Rust-API.md)

## 配置

`Config::import_file`、`import_json`、`import_yaml`、`import_toml` 和 `import_binary` 可离线校验原生与 Clash 风格配置。`ImportedConfig::to_yaml()` 和 `to_binary()` 导出原生配置，保留两类订阅声明和明文凭据。配置与节点订阅的输入上限均为 16 MiB。重复键、未支持的设置、策略组循环引用、未知规则和缺失的目标会使整份导入失败。导入器不会丢弃无效节点或将失效引用改写为 `DIRECT`。

启动与重载会在启用新规则表前检查嵌套条件引用的 Geo 资源。规则表非空且无需外部 Geo 数据时，路由器跳过默认数据库加载。`GEOIP,LAN` 和 `GEOIP,PRIVATE` 使用本地地址判定。空规则表仍为 CN 自动直连准备数据库。宿主显式安装和 DNS 应答过滤可独立加载数据库。

同一路径的读者在核对完整内容后共享不可变的原始字节。最后一个读者退出后即可释放数据。Windows x64 上两个读者同时持有 7,903,639 字节的 `Country.mmdb` 时，进程峰值工作集中位数从 **20.08 MiB 降至 12.58 MiB**。两组加载耗时范围重叠。[方法与八轮记录](wiki/Performance.md#mmdb-共享读取)

启动与重载使用待加载配置的 DNS 解析订阅地址，后续刷新使用当前解析器。刷新失败时保留上一版有效节点和规则。新注册表生效时，引用订阅的 `use` 策略组同步更新成员。

Courierust 1.1.3 提供 HTTP/1.1、HTTP/2、常规 TLS 和 gRPC 编解码。指定解析器的下载通过预连接套接字使用 HTTP/1.1，保留原始 Host 和 TLS 认证名称，拒绝 HTTPS 降级跳转。Xray 流分帧、REALITY 和协议专用 ClientHello 扩展由 Corduit 处理。

YAML 配置仅接受单文档，最多嵌套 48 层，解析事件上限为 524,288 次。`<<` 接受单个映射别名，按键浅合并，显式字段始终优先。保留锚点与展开别名共用额外的 524,288 个节点和 16 MiB 文本预算。递归别名和自定义标签会使校验失败。

自定义域名表可直接使用 `RULE-SET`，也可通过 [`geosite-providers`](wiki/Rules.md#geosite-providers) 显式映射分类。未映射的 `GEOSITE` 仍需数据库，同名规则集不会自动接管匹配。

以下原生配置在环回地址上启动 HTTP/SOCKS5 混合监听，并将全部连接路由至直连出站。

```json
{
  "general": { "mode": "rule", "log_level": "info" },
  "inbounds": [
    { "type": "mixed", "tag": "local", "listen": "127.0.0.1", "port": 7890 }
  ],
  "outbounds": [{ "type": "direct", "tag": "DIRECT" }],
  "rules": [{ "type": "match", "payload": "", "outbound": "DIRECT" }]
}
```

[配置参考](wiki/Configuration.md) · [路由规则、规则集与 Geo 数据库](wiki/Rules.md)

在 `load-balance` 组中设置 `strategy: smart`，Clash 配置也可使用 `type: smart`。通过 `url` 或 `urls` 指定最多 8 个 HTTP(S) 探测地址。选路优先采用同一服务、其次同一地址族的探测结果，综合考虑延迟、抖动、活跃 TCP 连接数和近期失败记录。样本有效期取三个探测周期和 30 秒中的较长者。目标失败后退避 5 至 60 秒，UDP 入队成功不会清除失败记录。远端解析可能使最终地址族对本地不可见。

RecurseX 0.2.7 处理配置指定的 DNS 查询及桌面 TUN 启动前捕获的物理 DNS。每次网络快照独立维护缓存。普通 UDP DNS 应答截断时向同一端点重试 TCP。引导解析为每个地址建立独立的转发条目，保留 TLS 认证名称。若指定 IP 作为认证身份，只有相同的地址可用。命中分域策略的查询失败时，不会改用默认上游。仅配置分域上游时，未命中的查询在本地失败，不会发往根服务器。

引擎、独立 DNS 监听器与 TUN 采用相同的 RecurseX 静态映射规则，精确域名优先于通配符。`use-hosts: false` 关闭静态映射。`fake-ip-filter` 中的裸域名仍匹配域名本身及其子域。

状态和流量摘要与连接列表使用同一批活动记录。`get_connection_stats()` 的第四项为活动数，第一项为累计数。HTTP CONNECT 和 SOCKS5 不再为展示地址额外查询 DNS。直连 TCP 记录实际对端地址，远端代理解析域名时目的 IP 可以为空。

`dns.enable` 只控制独立 UDP/TCP 监听器。引擎拨号和 TUN 拦截可独立使用 DNS 策略。RecurseX 负责编解码报文，Corduit 维护可反查的 Fake-IP 租约。TUN 返回真实地址时沿用剩余 TTL，最长 60 秒，过期地址的 TTL 为零。`native` 模式下，TXT、MX 等其他 IN 记录交由引擎解析器处理，遵循配置的 TTL 上限。`query-budget-ms` 和 `stale-window-secs` 分别限制查询耗时与过期复用窗口。`get_dns_stats` 读取解析统计，不触发查询。

- **DNSSEC** 在本地验证签名链，默认采用 RecurseX 信任锚，也可用 `dns.dnssec-trust-anchors` 指定 DS 记录。使用域名上游时必须提供可引导解析的 IP 地址。TUN 合成的地址应答始终清除 AD 位。
- **MASQUE** 上游写作 `masque://192.0.2.10:443/192.0.2.53:53#relay.example`，依次指定代理、目标 DNS 和代理证书名称。部署时需替换示例地址。RecurseX 先验证 TLS 并完成 HTTP/1.1 CONNECT-UDP 协商，再发送 DNS 数据报。默认组采用 MASQUE 时，禁止回退至直连 DNS。
- **持久化** 默认关闭。`dns.persist.path` 指向私有目录。引擎、独立监听器和单独建立的回退解析器按角色与 DNS 策略分文件保存。快照包含未加密的 DNS 数据。`persist_dns_cache` 立即保存已初始化的引擎缓存并返回条目数。通过进程 API 或 `Corduit::stop()` 正常停机时，引擎会等待最后一次快照写入结束。恢复时保留原到期时间，清除已验证标记。

启用 TCP 并发拨号后，最多四个工作线程交错尝试 IPv4 和 IPv6 地址，首批失败后在原超时预算内继续尝试后续地址。

## 规则引擎

文本规则逐条编译到域名和地址索引。域名索引按层构建，及时释放已处理的键区间。Windows x64 独立内核进程的峰值工作集中位数，30 万条域名后缀从 **129.43 降至 43.42 MiB**，100 万条从 **291.18 降至 119.59 MiB**。两组加载与匹配耗时范围重叠。[方法与逐轮数据](wiki/Performance.md#文本规则集加载)

规则按配置顺序求值，首次匹配决定出站。域名及后缀索引缩小候选范围，同时保持求值顺序。`no-resolve` 禁止相应的 IP 规则触发 DNS 解析。Clash 配置可混用字符串和结构化规则，例如 `{match: 'NETWORK,udp', action: route, outbound: datagrams}`。`route` 必须指定已声明的出站，`direct` 和 `reject` 禁止填写 `outbound`。条件允许嵌套逻辑和规则集引用。

`WASM,<模块十六进制>,<出站>` 由内核的 [Rust 解释器](src/engine/routing/wasm.rs)执行。WebAssembly v1 模块仅导出 `matches`，接收 14 个 `i32`，返回非零值表示匹配。模块读取已有协议、端口和地址，支持前向分支、`br_table` 索引跳转与提前返回，禁止导入、调用、循环、内存访问和 DNS 查询。每个模块最多 4 KiB、1,024 条指令，每份配置最多 64 个模块、16,384 条指令。每个 `br_table` 目标额外占用一个指令名额。[参数顺序和指令范围](wiki/Rules.md#webassembly-路由条件)

规则集默认按内容识别格式。显式 `format` 可用 `srs` 或 `binary` 指定 sing-box SRS，`mrs` 指定 Mihomo MRS，`text` 或 `txt` 指定文本。显式 SRS 默认采用 `behavior: classical`。声明 `domain` 或 `ipcidr` 时，每条规则只能包含对应的单一条件。校验失败保留当前索引。MRS 帧携带 Zstandard 校验和时，加载器会验证校验和。

Mihomo 域名载荷中，`example.com` 只匹配该域名，`+.example.com` 同时匹配根域和子域。支持的 classical 规则及 sing-box 条件见[规则集说明](wiki/Rules.md#41-rule-provider规则集)。

环回、私网、链路本地地址及本地域名使用直连出站。规则模式下，命中拒绝规则的连接仍会被拦截。TCP 隧道以 IP 字面量为目标时，可提取 TLS SNI 或 HTTP Host 参与规则匹配，并保留原始拨号地址。探测上限为 150 毫秒和 16 KiB，客户端载荷仍保留在套接字接收队列中。TUN 遇到已无映射的可分配 Fake-IP 时，在相同预算内尝试提取非本地域名，按该域名和原始 TCP 端口路由。恢复失败时重置 TCP 连接。发往无映射 Fake-IP 的 UDP 包会被丢弃。

## TUN 数据通路

启用 TUN 前，先启动可从环回地址访问的 SOCKS5 或混合入站。替换隧道前，引擎会检查 SOCKS5 协商与认证。修改入站端点、认证凭据、IPv6 策略或客户端 DNS 映射前，需先停用 TUN。通过 REST 更新当前引擎配置时执行相同的检查。

设置 `tun.enable: true` 后，进程 API 在本地入站就绪后启动桌面接管。下列配置将匹配流量交给物理接口直连，并要求 IPv4 和 IPv6 均有默认出口。单栈网络应将 `strict-route` 设为 `false`。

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

当前协议栈仅支持 `solidtcp`。`auto` 默认处理 UDP 53 上的 IN 类 A 和 AAAA 查询，其他查询按普通 UDP 转发。`native` 返回真实地址，`hijack` 遵循 `dns.enhanced-mode`，两者默认接管 TCP 和 UDP 53。显式选择器替换默认匹配范围。`disabled` 将 DNS 报文交给常规路由。设备命名与记录类型详见 [TUN 配置](wiki/Configuration.md#tun)。

| 平台 | 流量接管与出站 |
|---|---|
| Linux | 使用 `fastun`、`/dev/net/tun` 和 `iproute2`，需要创建接口和修改路由的权限。出站套接字通过 `SO_BINDTODEVICE` 绑定物理接口。 |
| macOS | 原生 `utun` 配合 `IP_BOUND_IF` 和 `IPV6_BOUND_IF`，也可接入宿主管理的 Network Extension。 |
| Windows | 使用 Wintun，按地址族绑定物理出口。全局模式要求至少一个代理地址具备可用出口。 |
| iOS | [Packet Tunnel 扩展](wiki/Apple-Packet-Tunnel.md) 通过 `NEPacketTunnelFlow` 交换原始 IP 包。应用与扩展均需匹配的授权和签名。 |
| Android | `VpnService` 提供描述符，经 JNI 保护出站套接字。 |
| HarmonyOS | `VpnExtensionAbility` 提供描述符，逐个保护出站套接字或申请进程级豁免。 |

Linux 和 macOS 在接管前验证 TCP、UDP 套接字创建钩子和各地址族的物理接口绑定能力。`rule` 和 `direct` 模式下的直连流量绑定原出口，缺少对应出口时返回 `NetworkUnreachable`。自动路由为每个可用地址族安装两条 `/1` 路由，更具体的局域网路由仍优先。停用时逆序撤销路由，保留删除失败的记录以便重试。

[Linux 网络命名空间测试](tests/linux_tun.rs) 已在无外部网卡的 QEMU 虚拟机中通过。测试环境为 Alpine，内核版本为 Linux 6.18.68，覆盖全局接管、`rule` 和 `direct` 模式下的双栈直连源地址、网段排除、DNS、冲突回滚和停用恢复。同一环境还通过了快照权限检查及嵌入式引擎重启后离线读取 DNS 缓存的测试。

macOS 和 Windows 的系统路由接管，以及签名后的 iOS 扩展收发报文，仍需分别在目标系统上验收。

如果系统只提供 `127.0.0.53` 等本地 DNS 存根，接管前需配置可独立访问的 IP 上游，或用 `default-nameserver` 引导解析上游域名。桌面接管与 Apple 扩展的调用顺序见 [ArcadiaPlus 宿主接入](wiki/Rust-API.md#arcadiaplus)。

宿主 VPN 服务负责授权、路由、DNS 和 MTU。宿主接口的 MTU 应与引擎一致，默认值为 1400 字节。[C 头文件](include/corduit_vpn.h) 定义了会话标识、缓冲区所有权、回调生命周期与返回值。Apple 接口接收不带地址族前缀的原始 IP 包。HarmonyOS 仅在 `protectProcessNet` 成功后才能向引擎报告进程已获豁免，否则须在启动前注册同步套接字保护回调。

Linux 与内核协商 TCP 和 UDP 卸载，OpenBSD 在支持时使用 TCP 卸载。`fastun` 补全接收校验和、拆分聚合帧并批量写入设备。设备读取端共享 16 KiB 缓冲块，发送队列接管生成的数据包，同时受 1 MiB 和 512 包两项上限约束。宿主借用的报文、驱动读写与加密仍可能产生复制。

### 转发内存与超时

Unix 和 Windows 上的普通 TCP 按需借用 32 KiB 缓冲区。等待套接字就绪期间，只有仍有数据待写的方向会保留缓冲区。持续传输时，整个进程最多共享 8 个 64 KiB 缓冲区，借满后继续使用 32 KiB 缓冲区。阻塞式传输每个方向使用 16 KiB。UDP 读取线程在套接字可读后借用接收缓冲区。小包缓存最多保留 128 个 2 KiB 缓冲区。

SolidTCP 将 SOCKS5 握手与数据转发分开调度。最多 16 个线程处理握手，另有 128 个排队名额，超出容量的连接收到重置。握手时限为 10 秒，包含排队时间。握手线程空闲 3 秒后退出。每个转发线程最多处理 32 条已建立的连接，共用一个 16 KiB 读取缓冲区。初始线程数按可用并行度逐步增加至最多 8 个，组满后再扩容。

原生上传环形缓冲区按需增长，默认接收预算为 128 KiB，包含乱序数据。每条连接的响应队列默认上限为 80 KiB。零窗口恢复后，协议栈主动发送 ACK。连接空闲至少 5 秒后，清理任务回收已排空的缓冲区。使用通道接口的嵌入方还受 128 个未完成数据块的限制。

UDP 最多有 4 个握手线程、64 条待建立的关联。每条关联最多排队 8 包，合计占用不超过 1 MiB。已建立与待建立的关联总数受 `max_sessions` 和 1,024 两项上限约束。一个线程监测回包与 SOCKS5 控制连接。传输端与具体会话绑定，旧连接的关闭事件不会删除复用同一地址和端口的新会话。

Unix 与 Windows 上，每个 VLESS UDP 接收线程最多管理 32 条关联。线程按套接字就绪事件读取数据，继续处理解码器中已有的帧，每 500 毫秒检查一次空闲状态。单个数据报在 30 秒内未接收完整，或关联空闲达 90 秒时，释放该关联。

支持完整 KeepAlive 参数的套接字在空闲 45 秒后开始探测，间隔 15 秒，最多 3 次。双向均无有效载荷传输的连接在 90 秒后关闭。TCP 写入连续 60 秒无进展时独立超时。

### 环回基准测试

在桌面系统执行 `cargo bench --locked --bench relay`。[测试程序](benches/relay.rs) 在独立进程中启动 Corduit，使用环回 SOCKS5 入口和 DIRECT 出站，分别在建立 1 条、128 条隧道以及全部关闭 4 秒后采集代理进程内存。内存以字节计，Windows 另报进程私有提交量。吞吐测试覆盖单路上传、单路下载、全双工和八路并发下载，单位为 MiB/s，每个阶段均校验接收内容。

对照已有的本机 SOCKS5 代理时，将 `CORDUIT_BENCH_PROXY` 设为环回监听地址与端口，`CORDUIT_BENCH_PID` 设为代理进程 ID。[Windows 测试脚本](scripts/compare-relay.ps1) 在同一台 Windows x64 共享主机上轮换四个内核的执行顺序。四轮共启动 16 个独立代理进程，每次校验 1.25 GiB，合计 20 GiB。下表为 Corduit `0.4.6`、Concord `v0.1.0+3`、mihomo `v1.19.35` 和 sing-box `v1.14.10` 的四轮中位数。全部流量均使用 IPv4 环回和 SOCKS5 DIRECT。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 128 条空闲隧道的私有提交量 (MiB) | 2.684 | 6.080 | 63.635 | 60.732 |
| 从 1 条至 128 条隧道的私有提交增量 (MiB) | 0.799 | 1.197 | 3.801 | 4.049 |
| 空闲工作集 (MiB) | 10.330 | 18.557 | 28.408 | 36.547 |
| 代理进程 CPU 时间 (ms/GiB) | 1062.80 | 1293.60 | 1456.00 | 994.00 |
| 上传 (MiB/s) | 770.10 | 781.45 | 564.35 | 91.35 |
| 下载 (MiB/s) | 816.15 | 674.25 | 481.85 | 88.90 |
| 全双工 (MiB/s) | 686.50 | 678.65 | 796.15 | 180.90 |
| 八路并发下载 (MiB/s) | 5070.65 | 3688.15 | 2024.45 | 1808.45 |
| 已建隧道 RTT P50 (µs) | 74.35 | 72.90 | 90.40 | 108.70 |
| 已建隧道 RTT P95 (µs) | 118.15 | 125.85 | 300.95 | 428.55 |
| 已建隧道 RTT P99 (µs) | 174.55 | 179.00 | 683.15 | 692.90 |

按四轮中位数计算，Corduit 的空闲私有提交量最低，单路和八路下载吞吐最高。Concord 上传最快，RTT P50 最低。mihomo 全双工吞吐最高，sing-box 每 GiB 消耗的 CPU 时间最少。Corduit 八路下载在 1,594.80 至 6,820.00 MiB/s 之间波动。此前两次未完成四轮的测量单独保留。结果未覆盖系统 TUN、上游 DNS、加密出站、Smart 选路、广域网或移动设备。

[逐轮原始记录](benches/relay/windows-x64-2026-12-19-shutdown.txt) · [测量方法、取值范围与中断记录](wiki/Performance.md#引擎停机快照修复构建)

### 协议栈合成测试

两项测试均在 Windows x64 上单独测量 Corduit，包含报文生成与校验，使用内存队列，未启用系统 TUN 设备或更改宿主路由。[最初六轮交替测量](benches/relay/windows-x64-2026-12-19-stack.txt)与[后续各批构建](wiki/Performance.md#tun-dns-合成测量)分别统计。

- `cargo bench --locked --bench relay -- --solidtcp` 通过本地 SOCKS5 对端逐条验证 128 条 TCP 连接，再用其中一条双向各传输 16 MiB。128 条空闲连接的私有提交量中位数为 2.377 MiB。传输耗时中位数为 1,070.5 ms，范围为 172–65,589 ms。第 3 轮耗时 65,589 ms，已计入统计。[单独复测六轮](benches/relay/windows-x64-2026-12-19-solidtcp-repeat.txt) 耗时 235–293 ms，首次测量的长延迟原因尚未定位。
- `cargo bench --locked --bench relay -- --tun-dns` 对 16,384 个域名提交 65,536 次 UDP A 查询，每批 32 个报文。[六轮测量](benches/relay/windows-x64-2026-12-19-dns-shutdown.txt)均通过 DNS 应答、Fake-IP 唯一分配和稳定复用校验，队列零丢包。吞吐中位数为每秒 1,032,738.5 次，范围为每秒 953,592–1,139,953 次。该负载采用默认过滤配置，仅使用本地 Fake-IP 地址池，未涉及上游解析、DNSSEC、MASQUE 或快照读写。

## 安全模型

- 配置引用当前构建禁用的协议时，校验失败。全局模式要求配置代理出站。
- C ABI 限制请求大小。RustBinary 进一步限制集合大小和嵌套深度，并拒绝尾随字节。规则集解压上限为 64 MiB。
- JSON-RPC 绑定环回地址并要求鉴权。外部 HTTP 控制器监听非环回地址时必须配置密钥。
- TLS 默认校验证书。密码学测试覆盖 `crypto` 中实现的原语，并包含已知答案向量。

细节见 [`wiki/Security.md`](wiki/Security.md)。

## 测试与持续集成

```bash
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
python3 scripts/check_dependency_policy.py
cargo audit --file Cargo.lock --deny warnings
```

测试包括编解码的已知答案与属性测试、规则顺序与优先级测试、二进制格式的独立字节样本，以及环回环境下的端到端测试。

CI 在 Linux、macOS 和 Windows 上运行测试，同时检查最低支持的 Rust 版本、Android、iOS 和 HarmonyOS 目标，以及裸机 `no_std` 构建。交叉目标检查覆盖编译和 lint，但不能替代真实设备上的 VPN 宿主、路由和权限测试。独立的安全工作流使用 RustSec 扫描完整锁文件，将公告命中和版本撤回视为检查失败。

## 平台支持

| 平台 | 状态 |
|---|---|
| Linux | 已在隔离的 QEMU 网络命名空间中验证特权双栈接管和停用恢复 |
| macOS、Windows | 已实现桌面引擎与原生接管，`utun` 和 Wintun 仍需在对应系统上进行特权验收 |
| Android | 引擎和 JNI 桥接支持；`VpnService` 生命周期及套接字保护由宿主负责 |
| iOS | 引擎和 Network Extension 集成支持；签名权限和真机运行由宿主负责 |
| HarmonyOS（`target_env = ohos`） | 引擎和 VPN 描述符支持；VPN 扩展及真机运行由宿主负责 |
| `no_std + alloc` 目标 | 协议核心可编译；线程化引擎不可用 |

## 目录结构

```
src/
  engine/    config、routing、ruleset、geo、inbound、outbound、dns、providers
  netstack/  用户态 TCP/IP、TUN 集成、平台路由
  dns/       profile → RecurseX 适配、监听式解析器
  protocol/  线路编解码：TLS 1.3、QUIC、WebSocket、WireGuard、地址类型
  crypto/    AEAD、哈希、KDF、流密码、随机数
  common/    同步原语、socket、流、定时器、HTTP 客户端
  api.rs     类型化同步门面
  rpc/       JSON-RPC 控制面
  ffi.rs     C ABI
```

## 已知边界

透明 `redir` 与 `tproxy` 当前仅覆盖 TCP。UDP 拦截需要独立的辅助数据目标地址和会话关联路径，宿主还必须负责对应的 Netfilter 与策略路由事务。仓库当前不包含 eBPF 程序、AF_XDP UMEM 通路、`io_uring` 中继、内核 TLS 拼接、MPTCP/FEC 聚合器或 Android LKM。只有在内核对象、权限模型、ABI 兼容性检查和设备测试纳入构建后，才能宣称这些能力已启用。

| 领域 | 现状 | 后果 |
|---|---|---|
| 域名恢复 | TCP TLS ClientHello SNI、HTTP Host 和 DNS 映射 | 探测范围不含 QUIC Initial 和加密 ClientHello 内的域名 |
| 原生桌面 TUN 接管 | Linux 和 macOS 按地址族安装两条 `/1` 路由并绑定物理接口 | 需要 `iproute2` 或系统路由工具、相应权限及可用的物理默认路由 |
| IP 报文 | 支持 IPv4 和 IPv6 的 TCP、UDP 及 IPv6 原子分片 | 未实现 IP 分片重组和通用 ICMP 转发 |
| 子规则段（`sub-rules`） | 未实现 | 可通过具名规则提供方复用匹配条件 |
| `.srs` 中的客户端条件（`wifi_ssid`、`package_name` 等） | 识别并拒绝 | 整份规则集被拒绝并点名该条件；不含这些条件的规则集正常加载 |
| 策略组嵌套 | 最多 32 层 | 校验拒绝循环引用及超出深度限制的配置 |
| `DOMAIN-KEYWORD` 匹配 | 与关键词数量线性相关 | 关键词集合保持精简，或用 `domain-regex` 表达 |

## 支持

缺陷报告和功能请求请提交至 [GitHub Issues](https://github.com/blueokanna/Corduit/issues)。报告网络故障时，请附构建版本、平台、受影响的地址族及可复现问题的最小脱敏配置。分享日志前请移除订阅地址、凭据与私钥。

<a href="https://star-history.com/#blueokanna/Corduit&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date&theme=dark">
    <img alt="收藏历史" src="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date" width="640">
  </picture>
</a>

## 许可证

见 [LICENSE](LICENSE)。Corduit 仅面向合法用途发布：它是面向代理协议、路由、DNS 与用户态 TCP/IP 的网络工程工具。
