# Corduit

Corduit 是同步运行的 Rust 网络代理引擎，协议核心支持 `no_std + alloc`。标准库构建提供策略路由、DNS 集成、用户态 TCP/IP 协议栈与平台 TUN 适配。配置和 JSON 控制接口使用 NextJson，C ABI 的二进制接口使用 RustBinary。

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![docs.rs](https://img.shields.io/docsrs/corduit)](https://docs.rs/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blue)](Cargo.toml)

- English documentation → [README.md](README.md)
- 完整文档 → [Wiki](https://github.com/blueokanna/Corduit/wiki)（FFI / RPC / 方法参考）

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
- [安全模型](#安全模型)
- [测试与持续集成](#测试与持续集成)
- [平台支持](#平台支持)
- [目录结构](#目录结构)
- [已知边界](#已知边界)
- [许可证](#许可证)

## 设计动机

监听器、路由策略与出站传输共享同一配置模型。宿主程序可以通过同步 API 将引擎纳入现有线程模型。跨平台协议编解码和密码学原语可以脱离引擎独立使用。

## 能力概览

| 领域 | 已实现 |
|---|---|
| **入站** | `http`、`socks5`、`mixed`（协议自动识别）及基于用户态协议栈的 TUN |
| **出站** | `direct`、`reject`、`socks5`、`socks4`/`socks4a`、`http`（明文或 TLS）、`shadowsocks`（2017 AEAD + SIP003 插件）、`shadowsocksr`、`snell` v4/v5、`vmess`、`vless`、`trojan`、`wireguard`、`naive`，以及需显式开启的 `shadowtls` v3、`tuic` v5、`hysteria` v1、`hysteria2` |
| **策略组** | `selector`、`url-test`（带防抖容差）、`fallback`、`load-balance`（轮询 / 一致性哈希 / 会话保持）、`relay` |
| **规则类型** | `domain`、`domain-suffix`、`domain-keyword`、`domain-regex`、`geosite`、`geoip`、`ip-cidr`、`src-ip-cidr`、`src-port`、`dst-port`、`in-port`/`in-type`/`in-name`/`in-user`、`process-name`、`process-path`、`network`、`rule-set`、`proxy-mode`、`and`/`or`/`not`、`match` |
| **规则集** | 文本 / YAML / JSON 载荷；`.srs`（版本 1–5，zlib）；`.mrs`（容器版本 1，zstd） |
| **Geo 数据** | `geosite.dat`（分类）、`geoip.dat` 与 `Country.mmdb`（地址归属） |
| **DNS** | 上游解析策略、引导解析、应答过滤及可选的 DNS 监听器。[RecurseX](https://crates.io/crates/recurse-x) |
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
| `shadowsocksr` | 完整 protocol / obfs 组合 |
| `snell` | v4 与 v5，`obfs: http` / `obfs: tls` |
| `vmess`、`vless`、`trojan` | 完整客户端实现，含协议定义的复用 |
| `wireguard` | 用户态 WireGuard 客户端（feature `wireguard`） |
| `naive` | NaiveProxy 客户端 |
| `shadowtls` v3、`tuic` v5、`hysteria` v1、`hysteria2` | 由 feature 门控（`shadowtls`、`tuic`、`hysteria`、`hysteria2`） |

Shadowsocks 出站会为 2022 密码套件返回明确的配置错误。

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

- 短任务由支持工作窃取的线程池调度。[Courierust](https://crates.io/crates/courierust)
- 长连接中继在专用线程上运行，并检查取消令牌。
- 网络操作依据传输层能力使用截止时间与取消机制。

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

从文件加载 JSON 配置时使用 `api::start_proxy_from_file`。内存中的 JSON 配置使用 `api::start_proxy_from_yaml`，该函数沿用历史命名。采用类型化接口时，构造 `engine::Config` 并传入 `engine::Corduit::new`，再通过 `start` 和 `stop` 管理生命周期。[示例](examples) · [Rust API](wiki/Rust-API.md)

## 配置

引擎配置使用 JSON 对象。以下配置在环回地址上启动 HTTP/SOCKS5 混合监听，并将全部连接明确路由至直连出站。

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

[`wiki/Configuration.md`](wiki/Configuration.md) 记录每个键；[`wiki/Rules.md`](wiki/Rules.md) 详细说明规则引擎、规则集格式与 Geo 数据库。

## 规则引擎

规则按配置顺序求值，首次匹配决定出站。域名及后缀索引缩小候选范围，同时保持求值顺序。启用 `no-resolve` 后，相应的 IP 规则不会触发 DNS 解析。二进制规则集和 Geo 数据库按文件内容识别格式。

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

CI 在 Linux、macOS 和 Windows 上运行测试，同时检查最低支持的 Rust 版本、Android 和 iOS 目标，以及裸机 `no_std` 构建。独立的安全工作流使用 RustSec 扫描完整锁文件，将公告命中和版本撤回视为检查失败。

## 平台支持

| 平台 | 状态 |
|---|---|
| Linux、macOS、Windows | 支持；桌面 CI |
| Android | 支持（`jni` 桥接，TUN 走 `VpnService`） |
| iOS | 支持（TUN；`sysinfo` 指标改由平台 API 提供） |
| HarmonyOS（`target_env = ohos`） | 引擎层支持 |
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
| 流量嗅探（提取 TLS ClientHello SNI 或 HTTP Host） | 未实现 | TUN 可通过 DNS 映射恢复域名。对于仅含目标 IP 的连接，使用 `ip-cidr` 或 `geoip` 规则 |
| 子规则段（`sub-rules`） | 未实现 | 用「具名 rule-provider + `rule-set` 规则」表达等价语义 |
| `.srs` 中的客户端条件（`wifi_ssid`、`package_name` 等） | 识别并拒绝 | 整份规则集被拒绝并点名该条件；不含这些条件的规则集正常加载 |
| 策略组嵌套 | 最多 32 层 | 校验拒绝循环引用及超出深度限制的配置 |
| `DOMAIN-KEYWORD` 匹配 | 与关键词数量线性相关 | 关键词集合保持精简，或用 `domain-regex` 表达 |

## 许可证

见 [LICENSE](LICENSE)。Corduit 仅面向合法用途发布：它是面向代理协议、路由、DNS 与用户态 TCP/IP 的网络工程工具。
