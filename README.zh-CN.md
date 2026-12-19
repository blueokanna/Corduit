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

宿主可在接管流量前离线检查配置和路由引用，再将同一份配置交给引擎运行。NextJson 0.1.6 负责 JSON、TOML、类型解码和 YAML 输出。Saphyr 提供 YAML 解析事件，用于检查重复键、限制别名展开。RustBinary 0.1.10 编解码完整配置和 C ABI 消息。锁定的依赖图不含 Serde 系列库。

## 能力概览

| 领域 | 已实现 |
|---|---|
| **入站** | `http`、`socks5`、`mixed`（协议自动识别）及基于用户态协议栈的 TUN |
| **出站** | `direct`、`reject`、`socks5`、`socks4`/`socks4a`、`http`（明文或 TLS）、`shadowsocks`（2017 AEAD + SIP003 插件）、`shadowsocksr`、`snell` v4/v5、`vmess`、`vless`、`trojan`、`wireguard`、`naive`，以及需显式开启的 `shadowtls` v3、`tuic` v5、`hysteria` v1、`hysteria2` |
| **策略组** | `selector`、`url-test`（带切换容差）、`fallback`、`load-balance`（轮询、一致性哈希、会话保持或 `smart` 自适应选择） |
| **规则类型** | `domain`、`domain-suffix`、`domain-keyword`、`domain-regex`、`geosite`、`geoip`、`ip-cidr`、`src-ip-cidr`、`src-port`、`dst-port`、`in-port`/`in-type`/`in-name`/`in-user`、`process-name`、`process-path`、`network`、`rule-set`、`proxy-mode`、`and`/`or`/`not`、`match` |
| **规则集** | sing-box 源格式 JSON 与 SRS v1–5。Mihomo 文本和 YAML/JSON 载荷，以及域名和 CIDR 类型的 MRS v1 |
| **Geo 数据** | `geosite.dat`（分类）、`geoip.dat` 与 `Country.mmdb`（地址归属） |
| **DNS** | [RecurseX 0.2.7](https://crates.io/crates/recurse-x/0.2.7) 支持双栈引导解析、域名后缀策略、回退缓存、应答过滤与可选的 DNS 监听器 |
| **运行时** | 热重载、逐连接流量统计、JSON-RPC 控制面、C ABI、Android JNI |

## 协议支持

### 入站

| 类型 | 说明 |
|---|---|
| `http` | CONNECT 与绝对 URI 转发，可选认证 |
| `socks5` | CONNECT、UDP ASSOCIATE、用户名/密码认证 |
| `mixed` | 同一监听器根据首字节识别 HTTP 或 SOCKS5，且不消费该字节 |
| TUN | 仓库内用户态 TCP/IP（`netstack`），带 fake-IP 池与 DNS 应答器 |
| `redir`、`tproxy`、`inbounds` 中的 `tun` | 配置校验拒绝这些监听类型。TUN 通过平台 API 启动 |

### 出站

| 类型 | 说明 |
|---|---|
| `direct`、`reject` | 直连；fail-closed 拒绝 |
| `socks5`、`socks4`/`socks4a`、`http` | 明文或 TLS 包裹的 HTTP 代理 |
| `shadowsocks` | 2017 AEAD 密码套件；SIP003 插件 `obfs`、`v2ray-plugin`、`shadow-tls` 全部以仓库内流实现 |
| `shadowsocksr` | TCP，支持 `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1` |
| `snell` | v4 与 v5，`obfs: http` / `obfs: tls` |
| `vmess` | TCP 和 WebSocket 可选 TLS，XHTTP 和 gRPC 必须开启 TLS。支持 TCP 与 UDP，按目标复用 UDP 流并限制缓存容量。 |
| `vless` | 原生 TLS、WebSocket、XHTTP 和 gRPC 均可承载 TCP 与长度分帧的 UDP。持久 UDP 关联按客户端和目标地址隔离。 |
| `trojan` | 通过原生 TLS、WebSocket、XHTTP 或 gRPC 转发 TCP 和 UDP，必须开启 TLS。 |
| `wireguard` | 用户态 WireGuard 客户端（feature `wireguard`） |
| `naive` | NaiveProxy 客户端 |
| `shadowtls` v3、`tuic` v5、`hysteria` v1、`hysteria2` | 由 feature 门控（`shadowtls`、`tuic`、`hysteria`、`hysteria2`） |

[Xray 互通测试](src/engine/outbound/vless/interop.rs) 在 Windows 环回环境中验证了 21 组配置。VLESS、VMess、Trojan 分别通过原生 TLS、WebSocket、XHTTP 的 `stream-one`、`stream-up`、`packet-up` 和 gRPC 的 `Tun`、`TunMulti`，向 IPv4 与 IPv6 目标收发 TCP 和 UDP 数据。VLESS `Tun` 另行验证了 40 条并存关联和 120 个回包。Xray `v26.11.9` 监听 IPv4 环回地址，测试未覆盖 REALITY。

XHTTP 和 gRPC 要求 ALPN 协商为 `h2`，WebSocket 使用 HTTP/1.1。导入器拒绝 XTLS Vision、XUDP、XMUX、独立下载配置、基于 HTTP/3 的 XHTTP 和 Shadowsocks 2022 密码套件。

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

`protocol` 和 `crypto` 可独立于 `engine` 编译。

## 执行模型

引擎采用同步 I/O，显式管理任务与线程的生命周期。

- [Courierust](https://crates.io/crates/courierust) 的工作窃取线程池负责调度短任务。
- 在 Unix 和 Windows 上，直接命中 DIRECT 出站的 SOCKS5 与 HTTP CONNECT 隧道在握手后移交给共享线程。每个线程通过 `poll` 或 `WSAPoll` 管理最多 32 条隧道。收到单向 FIN 后，隧道仍占用监听器名额，直至连接关闭。
- 阻塞式传输由连接线程处理下行，独立工作线程处理上行。网络操作依据传输层能力使用截止时间与取消机制。

## 构建

最低支持 Rust 1.95，使用 2024 版次。`.srs` 解压使用 `zlib-rs`，`.mrs` 解压由 `engine::ruleset::zstd` 的 Rust 实现负责。Cargo 按 `Cargo.lock` 解析注册表依赖。CI 检查锁文件中的 Serde 包，并检查仓库中是否存在随库分发的第三方源码。

```bash
cargo build --locked --release
cargo build --locked --release --no-default-features --features std
```

### Feature 开关

| Feature | 默认 | 作用 |
|---|---|---|
| `std` | 开 | 线程化引擎层（隐含 `tls`） |
| `tls` | 开 | 依赖 TLS 的出站所用的客户端 / 服务端层 |
| `wireguard` | 开 | WireGuard 协议与出站 |
| `quic` | 关 | 仓库内 QUIC v1 传输（RFC 9000/9001/9002） |
| `tuic`、`hysteria`、`hysteria2` | 关 | 对应出站（隐含 `quic`） |
| `tls13-core` | 关 | TLS 1.3 `ClientHello` 生成与线路编解码 |
| `reality-core` | 关 | REALITY 线路处理（隐含 `tls13-core`） |
| `tls13` | 关 | 同步 TLS 1.3 客户端（隐含 `std` 和 `tls13-core`） |
| `reality`、`shadowtls` | 关 | REALITY 与 ShadowTLS v3 客户端（隐含 `tls13`） |

设置 `default-features = false` 即可使用 `no_std + alloc` 基础构建，其中包含 SOCKS 地址编解码、STUN 编解码与密码学原语。启用 `tls13-core` 或 `reality-core` 可使用相应的协议核心。

## 驱动引擎

```bash
cargo run --locked --example json_api
```

`api::start_proxy_from_file` 读取 JSON、YAML、TOML 和 RustBinary（`.rbin`）配置文件。内存中的 JSON 或 YAML 文本使用 `api::start_proxy_from_yaml`，TOML 文本使用 `api::start_proxy_from_toml`。三种入口都有对应的 `reload_config_from_*` 方法。使用类型化接口时，将 `engine::Config` 传入 `engine::Corduit::new`，通过 `start` 和 `stop` 管理生命周期。[示例](examples) · [Rust API](wiki/Rust-API.md)

## 配置

`Config::import_file`、`import_json`、`import_yaml`、`import_toml` 和 `import_binary` 可离线校验原生与 Clash 风格配置。`ImportedConfig::to_yaml()` 和 `to_binary()` 导出原生配置，保留两类订阅声明和明文凭据。配置与节点订阅的输入上限均为 16 MiB。重复键、未支持的设置、策略组循环引用、未知规则和缺失的目标会使整份导入失败。导入器不会丢弃无效节点或将失效引用改写为 `DIRECT`。启动与重载还会检查逻辑规则引用的 Geo 资源。

启动与重载使用待加载配置的 DNS 解析订阅地址，后续刷新使用当前解析器。刷新失败时保留上一版有效节点和规则。新注册表生效时，引用订阅的 `use` 策略组同步更新成员。

Courierust 1.1.3 提供 HTTP/1.1、HTTP/2、常规 TLS 和 gRPC 编解码。指定解析器的下载通过预连接套接字使用 HTTP/1.1，保留原始 Host 和 TLS 认证名称，拒绝 HTTPS 降级跳转。Xray 流分帧、REALITY 和协议专用 ClientHello 扩展由 Corduit 处理。

YAML 锚点与别名可复用节点设置。`<<` 接受单个映射别名，按键浅合并，显式字段始终优先。展开另设 524,288 个节点和 16 MiB 文本的预算。自定义域名表可直接引用 `RULE-SET`，也可通过 Corduit 扩展 `geosite-providers` 显式映射分类。未映射的 `GEOSITE` 仍需数据库，同名规则集不会自动接管匹配。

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

RecurseX 0.2.7 处理配置指定的 DNS 查询及桌面 TUN 启动前捕获的物理 DNS。每次网络快照独立维护缓存。UDP 应答截断时向同一端点重试 TCP。引导解析为每个地址建立独立的转发条目，保留 TLS 认证名称。若指定 IP 作为认证身份，只有相同的地址可用。命中分域策略的查询失败时，不会改用默认上游。仅配置分域上游时，未命中的查询在本地失败，不会发往根服务器。

引擎、独立 DNS 监听器与 TUN 采用相同的 RecurseX 静态映射规则，精确域名优先于通配符。`use-hosts: false` 关闭静态映射。`fake-ip-filter` 中的裸域名仍匹配域名本身及其子域。

RecurseX 负责编解码 TUN DNS 报文，Corduit 维护可反查的 Fake-IP 租约。真实上游应答沿用剩余 TTL，最长 60 秒，过期应答的 TTL 为零。可通过 `query-budget-ms`、`max-ttl-cap`、`negative-ttl-cap` 和 `stale-window-secs` 调整查询与缓存策略。`get_dns_stats` 读取当前引擎的解析统计，不触发查询。

启用 TCP 并发拨号后，最多四个工作线程交错尝试 IPv4 和 IPv6 地址，首批失败后在原超时预算内继续尝试后续地址。

## 规则引擎

规则按配置顺序求值，首次匹配决定出站。域名及后缀索引缩小候选范围，同时保持求值顺序。`no-resolve` 禁止相应的 IP 规则触发 DNS 解析。规则集和 Geo 数据库按文件内容识别格式。MRS 帧携带 Zstandard 校验和时，加载器会验证校验和。

Mihomo 域名载荷中，`example.com` 只匹配该域名，`+.example.com` 同时匹配根域和子域。支持的 classical 规则及 sing-box 条件见[规则集说明](wiki/Rules.md#41-rule-provider规则集)。

环回、私网、链路本地地址及本地域名使用直连出站。规则模式下，命中拒绝规则的连接仍会被拦截。TCP 隧道以 IP 字面量为目标时，可提取 TLS SNI 或 HTTP Host 参与规则匹配，并保留原始拨号地址。探测上限为 150 毫秒和 16 KiB，客户端载荷仍保留在套接字接收队列中。TUN 遇到已无映射的可分配 Fake-IP 时，在相同预算内尝试提取非本地域名，按该域名和原始 TCP 端口路由。恢复失败时重置 TCP 连接。发往无映射 Fake-IP 的 UDP 包会被丢弃。

## TUN 数据通路

启用 TUN 前，先启动可从环回地址访问的 SOCKS5 或混合入站。替换隧道前，引擎会检查 SOCKS5 协商与认证。修改入站端点、认证凭据、IPv6 策略或客户端 DNS 映射前，需先停用 TUN。通过 REST 更新当前引擎配置时执行相同的检查。

| 平台 | 流量接管与出站 |
|---|---|
| Linux | 使用 `fastun`、`/dev/net/tun` 和 `iproute2`，需要创建接口和修改路由的权限。出站套接字通过 `SO_BINDTODEVICE` 绑定物理接口。 |
| macOS | 原生 `utun` 配合 `IP_BOUND_IF` 和 `IPV6_BOUND_IF`，也可接入宿主管理的 Network Extension。 |
| Windows | 使用 Wintun、物理接口绑定和代理地址排除路由。全局模式目前要求 IPv4 网关及 IPv4 代理地址。 |
| iOS | Network Extension 通过 `NEPacketTunnelFlow` 交换原始 IP 包，或显式提供隧道描述符。 |
| Android | `VpnService` 提供描述符，经 JNI 保护出站套接字。 |
| HarmonyOS | `VpnExtensionAbility` 提供描述符，逐个保护出站套接字或申请进程级豁免。 |

Linux 和 macOS 在接管前验证 TCP、UDP 套接字创建钩子和各地址族的物理接口绑定能力。`rule` 和 `direct` 模式下的直连流量绑定原出口，缺少对应出口时返回 `NetworkUnreachable`。每个地址族安装两条 `/1` 路由，更具体的局域网路由仍优先。停用时逆序撤销路由，保留删除失败的记录以便重试。[Linux 网络命名空间测试](tests/linux_tun.rs) 检查全局接管、双栈直连的物理源地址、DNS 和回滚，需要 Linux 主机、TUN 设备及相应权限。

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

对照已有的本机 SOCKS5 代理时，将 `CORDUIT_BENCH_PROXY` 设为环回监听地址与端口，`CORDUIT_BENCH_PID` 设为代理进程 ID。[Windows 测试脚本](scripts/compare-relay.ps1) 在同一台 Windows x64 主机上轮换四个内核的执行顺序。四轮共启动 16 个独立代理进程，每次校验 1.25 GiB 载荷。下表为 Corduit `0.4.6`、Concord `v0.1.0+3`、mihomo `v1.19.35` 和 sing-box `v1.14.10` 的测量中位数。该轮对照使用依赖裁剪和 TUN DNS 报文改造前的 Corduit 构建。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 128 条空闲隧道的私有提交量 (MiB) | 2.668 | 6.047 | 63.826 | 61.230 |
| 从 1 条至 128 条隧道的私有提交增量 (MiB) | 0.789 | 1.238 | 4.098 | 3.955 |
| 空闲工作集 (MiB) | 10.197 | 18.510 | 28.299 | 36.580 |
| 代理进程 CPU 时间 (ms/GiB) | 731.20 | 1024.80 | 1018.80 | 756.40 |
| 上传 (MiB/s) | 855.65 | 1077.50 | 1125.05 | 108.75 |
| 下载 (MiB/s) | 640.95 | 877.75 | 895.65 | 105.30 |
| 全双工 (MiB/s) | 965.55 | 956.55 | 1178.35 | 177.80 |
| 八路并发下载 (MiB/s) | 5448.05 | 4408.30 | 3925.95 | 2323.75 |
| 已建隧道 RTT P95 (µs) | 110.75 | 100.75 | 111.80 | 97.10 |

按四轮中位数计算，Corduit 的空闲私有提交量和每 GiB 的 CPU 时间最低，八路下载吞吐最高。mihomo 的单路上传、下载和全双工吞吐最高，sing-box 的 RTT P95 最低。Corduit 单路下载在 457.00 至 1,469.30 MiB/s 之间波动。结果仅适用于共享主机的 IPv4 环回路径，未覆盖 TUN、DNS、加密出站、Smart 选路、广域网或移动设备。[逐轮原始记录](benches/relay/windows-x64-2026-12-19-bounded.txt) · [测量方法与取值范围](wiki/Performance.md)

### 协议栈合成测试

[六轮交替测量](benches/relay/windows-x64-2026-12-19-stack.txt) 使用同一 Windows 构建，仅测试 Corduit。两项测试均包含报文生成和校验，未启用系统 TUN 设备或更改宿主路由。

- `cargo bench --locked --bench relay -- --solidtcp` 通过本地 SOCKS5 对端逐条验证 128 条 TCP 连接，再用其中一条双向各传输 16 MiB。128 条空闲连接的私有提交量中位数为 2.377 MiB。传输耗时中位数为 1,070.5 ms，范围为 172–65,589 ms。第 3 轮耗时 65,589 ms，已计入统计。[单独复测六轮](benches/relay/windows-x64-2026-12-19-solidtcp-repeat.txt) 耗时 235–293 ms，首次测量的长延迟原因尚未定位。
- `cargo bench --locked --bench relay -- --tun-dns` 对 16,384 个域名共提交 65,536 次查询，每批 32 个报文。六轮均通过 DNS 回包、Fake-IP 唯一分配和稳定复用校验，队列零丢包。吞吐中位数为每秒 822,227 次，范围为每秒 71,602–1,169,440 次。[接入 RecurseX 报文编解码后另测六轮](benches/relay/windows-x64-2026-12-19-recursex-dns.txt)，中位数为每秒 990,390 次，包含耗时 1,421 ms 的第 2 轮。[统一域名匹配规则后复测六轮](benches/relay/windows-x64-2026-12-19-dns-policies.txt)，中位数为每秒 1,172,007 次，单轮耗时 55–59 ms。三批测量都使用默认过滤配置，只处理本地 Fake-IP，不访问上游 DNS。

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
| Linux、macOS、Windows | 引擎支持并纳入桌面 CI；特权捕获需要原生主机测试 |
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
如果您有发现 **Corduit** 内核存在任何问题，请将 bug 和功能请求提交至
[GitHub Issues](https://github.com/blueokanna/Corduit/issues)。

<a href="https://star-history.com/#blueokanna/Corduit&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date&theme=dark">
    <img alt="收藏历史" src="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date" width="640">
  </picture>
</a>

## 许可证

见 [LICENSE](LICENSE)。Corduit 仅面向合法用途发布：它是面向代理协议、路由、DNS 与用户态 TCP/IP 的网络工程工具。
