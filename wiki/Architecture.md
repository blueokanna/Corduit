# 架构（Architecture）

Corduit 将配置导入、代理引擎、协议实现和平台接管放在同一个 crate 中。宿主可通过 Rust API、C ABI 或控制接口管理同一套运行状态。

## 模块结构

```mermaid
flowchart TB
    ROOT["corduit (单一 crate)<br/>crate 根 = src/lib.rs"]

    ROOT --> LIB["lib.rs<br/>模块装配 / 全局单例 / 平台入口"]
    ROOT --> API["api.rs<br/>类型化同步 API"]
    ROOT --> FFI["ffi.rs<br/>手写 C ABI"]
    ROOT --> RPC["rpc/<br/>分发表 + HTTP/WebSocket 服务"]
    ROOT --> TYPES["types.rs<br/>共享 DTO"]
    ROOT --> COMMON["common/<br/>同步调度器 + socket 原语 + 双向中继<br/>+ 定时器 + 取消 + URL 解析<br/>+ 阻塞监听器 + courierust HTTP 客户端 + 根证书"]
    ROOT --> ENGINE["engine/<br/>代理引擎核心"]
    ROOT --> CRYPTO["crypto/<br/>加密原语 + 文本编解码"]
    ROOT --> PROTOCOL["protocol/<br/>线缆协议（QUIC v1 客户端、TLS 1.2/1.3、TLS 1.3+REALITY、WebSocket、HTTP/TLS obfs、WireGuard）"]
    ROOT --> DNS["dns/<br/>profile → RecurseX 适配"]
    ROOT --> NETSTACK["netstack/<br/>用户态 TCP/IP + TUN"]

    ENGINE --> EC["config/<br/>校验过的配置模型"]
    ENGINE --> EI["inbound/<br/>HTTP / SOCKS5 / mixed 监听"]
    ENGINE --> EO["outbound/<br/>Direct / SS（含 SIP003 插件）/ SSR / Snell / NaiveProxy<br/>VMess / VLESS / Trojan / ShadowTLS / WireGuard<br/>HTTP(S) / SOCKS4·5 / MASQUE / 代理组 / TCP 链<br/>TUIC · Hysteria v1 · Hysteria2（可选 feature）"]
    ENGINE --> ER["routing.rs<br/>有序规则、结构化动作与规则集引用"]
    ER --> WASM["routing/wasm.rs<br/>WebAssembly 整数条件解释器"]
    ENGINE --> EG["geoip.rs + mmdb.rs<br/>CountryMatcher：MMDB / geoip.dat / geosite.dat 的统一入口"]
    ENGINE --> EGR["geo/<br/>Geo 数据库（protobuf 严格解码 + 压缩域集 + 地址区间集）"]
    ENGINE --> ERS["ruleset/<br/>二进制规则集（SRS 1–5）+ headless 规则模型 + succinct 域集"]
    ENGINE --> EP["proxy.rs<br/>ProxyManager 协调器"]
    ENGINE --> EU["provider_updater.rs<br/>后台：订阅/规则刷新 + 健康检查"]
    ENGINE --> EPP["proxy_provider.rs<br/>ProxyProviderManager（订阅节点）"]
    ENGINE --> ET["traffic_stats.rs<br/>流量统计"]
```

## 配置与解析器

[配置导入](../src/engine/config/import.rs) 将 JSON、YAML、TOML 和 RustBinary 统一为 NextJson 值，再校验出站、策略组、规则及订阅引用。YAML 保护层给映射键附加序号，并将锚点和引用记录在独立索引中。NextJson 原生 YAML 解码器构造值树后，导入器还原键名、检查重复项，再按预算展开已定义的别名。订阅预加载使用待安装配置的解析策略，不读写运行中的 DNS 快照。

[引擎解析器](../src/dns/engine_resolver.rs) 在离线阶段编译 RecurseX 分域策略。拨号时先检查 IP 字面量，再按 DNS 标签匹配静态 hosts 和 `localhost` 子树。只有需要访问上游时才初始化解析器。不可达的分域组保留原有编号，避免请求落入其他组。

[上游选择](../src/dns/address.rs) 由地址解析和 TUN 原生查询共用。一次双栈查询只选择一次分域策略，A 和 AAAA 共用同一组解析器。地址过滤和按国家或地区重试分别处理两族的应答。引擎与客户端监听器各自维护 RecurseX 缓存，SolidTCP 单独管理可反查的 Fake-IP 租约。

启用持久化后，解析计划根据转发组、分域规则、静态映射、TTL 和信任锚生成缓存命名空间。重载先发布新解析器，在旧维护线程完成最后一次保存后再允许新实例恢复快照。磁盘操作期间不占用全局查找锁。独立监听器在 UDP 与 TCP 均绑定成功后启动维护线程，停止时等待服务循环退出，再关闭解析器并回收线程。

[桌面路由](../src/netstack/route/desktop.rs) 先选择可用物理出口，再绑定出站套接字，最后安装排除路由与接管路由。每条变更在成功后记入日志。启动失败和正常关闭共用逆序撤销逻辑。Apple 扩展通过 [Packet Tunnel Provider](Apple-Packet-Tunnel.md) 管理系统网络设置，内核以会话 ID 隔离不同代次的报文队列。

## 路由与出站生命周期

[结构化动作](Rules.md#结构化路由动作)和字符串规则共用有序路由表。导入时检查条件、目标与引用，生成新表失败时保留正在使用的表。[WebAssembly 解释器](../src/engine/routing/wasm.rs)在配置阶段检查栈深、局部变量、分支和总指令预算。每次求值只读取本次连接已有的元数据，使用固定长度的局部变量和操作数栈。

[Geo 数据库](../src/engine/geoip.rs)由路由器按需初始化。非空规则表若只含 `MATCH`、域名、CIDR 或本地 `GEOIP,LAN`、`GEOIP,PRIVATE` 等条件，路由器会跳过默认数据库的文件读取和索引构建。空规则表仍为 CN 自动直连准备数据库。启动和重载会递归检查逻辑规则中的外部 `GEOIP`、`GEOSITE` 引用，缺少资源时拒绝激活新表。宿主显式安装和 DNS 应答过滤有各自的加载路径。

路由和 DNS 可通过[共享读取器](../src/engine/geo/file.rs)复用同一份 `Country.mmdb`、`geoip.dat` 或 `geosite.dat` 原始字节。读取器按路径串行核对文件内容，其他路径可以同时读取。文件内容变化后，已启用的读者继续使用原快照。索引直接持有输入缓冲区，分类编译结果仍由各索引单独维护。

[静态代理链](../src/engine/outbound/chain.rs)在一次注册表读取中取得全链节点的共享引用。释放读锁后仅拨号首跳，后续握手沿同一条流依次建立。每次读写共享一个截止时间，建立隧道后移除握手超时。HTTP CONNECT 响应后已经到达的字节交给下一跳或最终接收方。

[NaiveProxy](../src/engine/outbound/naive.rs) 与 [MASQUE](../src/engine/outbound/masque.rs) 共用 HTTP/2 帧处理、流控和关闭逻辑。NaiveProxy 使用普通 CONNECT 承载 TCP。MASQUE 的扩展 CONNECT 需先确认对端 SETTINGS，数据由 Capsule 边界分隔。MASQUE 也可由 TLS 协商 HTTP/1.1，再执行 Upgrade。

[MASQUE HTTP/3](../src/engine/outbound/masque/http3.rs) 和 Hysteria 2 共用[控制流初始化与静态 QPACK 编解码](../src/engine/outbound/h3.rs)。MASQUE 在同一个读取线程中处理控制流、请求流与 QUIC DATAGRAM，等待输入前释放隧道锁。解码后的字段区按每个字段名称、值及 32 字节开销累计，限制为 64 KiB。认证字段设置禁止索引标志。

[QUIC 驱动](../src/protocol/quic/transport.rs)和 WireGuard 复用[本地唤醒机制](../src/common/driver_wake.rs)。QUIC 在持有连接锁时处理发送队列并登记下一次等待，释放锁后发送报文。握手、空闲、保活、探测超时和限速补充决定等待上限。达到 32 个报文的发送批次后先检查网络输入，再继续处理队列。回环不可用时，QUIC 保留 10 ms 接收超时。

[QUIC 1-RTT 换钥](../src/protocol/quic/transport/key_phase.rs)遵循 RFC 9001 第 6 节。传输层在握手完成后接管应用密钥。新阶段报文通过认证后，接收端才切换密钥并用新发送密钥确认。包号连续递增，头保护密钥保持不变。接收端最多保留一代旧密钥，保留时间为切换时的三个探测超时周期。主动换钥须等到握手确认且当前发送阶段已有报文获确认。MASQUE HTTP/3、TUIC 和 Hysteria 共用该实现。

[进程内 IP 栈](../src/engine/outbound/ip_stack.rs)为 WireGuard 与 CONNECT-IP 处理内层连接、重传、半关闭与回包分派。接收时按 MTU 和队列容量合并最多四个报文，释放栈锁后再发送或交付回包。Unix 和 Windows 同时等待对端数据、应用唤醒和协议栈定时器。每条隧道的本地回环套接字只传递唤醒信号，首个操作发出信号后合并后续通知。

[WireGuard 驱动](../src/engine/outbound/wireguard.rs)独占对端 UDP 套接字。同一网络代次和节点的 TCP、UDP 连接共享隧道。无法创建回环套接字时保留 5 ms 接收超时。

[CONNECT-IP 驱动](../src/engine/outbound/masque/ip.rs)为每个使用中的地址族维护独立的 HTTP 请求和协议栈。驱动先读取 TLS 与 HTTP/2 中尚未交付的字节，再等待底层套接字。接收端校验目标地址和源地址范围，发送端按最新通告再次校验路由。代理撤销当前地址时，驱动唤醒等待者并关闭对应隧道。地址与路由只保存在当前会话内。

同一客户端向同一目标发送 UDP 时复用已选地址和源端口。首次解析和建隧道在发布锁之外进行，登记前复查两个地址族，避免并发请求创建两份关联。每次复用都检查当前路由。TCP 链以 CONNECT-IP 为首跳时，建隧道期间的取消操作可以中断握手。隧道共享前解除该操作与外层套接字的关联，后续取消只关闭对应的内层流。

## 与 Courierust 的分工

Courierust 处理 HTTP、常规 TLS、WebSocket，以及 gRPC 的 protobuf、元数据和状态码。Corduit 负责出口选择、Xray 增量分帧、协议专用握手和连接生命周期。

```mermaid
flowchart LR
    subgraph CR["courierust（零依赖协议套件）"]
        H1["courierust_h1 / h2 / h3<br/>HTTP 分帧"]
        GRPC["courierust_grpc<br/>protobuf · 元数据 · 状态码"]
        QP["courierust_h3::qpack<br/>QPACK 字段段"]
        WS["courierust_ws<br/>RFC 6455 会话"]
        TLSc["courierust_tls<br/>TLS 1.2/1.3 + X.509"]
        QC["courierust_quic<br/>QUIC 线缆编解码"]
        POOL["courierust_pool<br/>work-stealing"]
        B64["courierust_crypto::base64"]
    end

    subgraph CT["Corduit（仓库内）"]
        QRT["protocol::quic<br/>QUIC v1 连接运行时"]
        T13["protocol::tls13<br/>数据驱动 ClientHello"]
        REAL["protocol::reality<br/>REALITY 认证"]
        WSM["protocol::ws<br/>WS 封装（唯一入口）"]
        OB["engine::outbound<br/>SS（含 SIP003）/ SSR / Snell / NaiveProxy / MASQUE<br/>VMess / VLESS / Trojan / ShadowTLS<br/>TUIC / Hysteria / Hysteria2 / WireGuard"]
        DNS["dns/<br/>profile → RecurseX 适配<br/>上游 · bootstrap · bogon"]
        NS["netstack/<br/>用户态 TCP/IP"]
    end

    H1 --> OB
    GRPC --> OB
    QC --> QRT
    TLSc --> T13 --> REAL
    WS --> WSM
    B64 -.-> CT
    POOL -.-> CT
```

指定解析器的订阅下载先完成双栈拨号，再将已连接套接字交给 Courierust HTTP/1.1。常规直连下载可使用连接池和 HTTP/2。两条路径共享重定向及正文大小限制。

## 同步并发模型

Corduit 没有 async runtime。并发是分层的，每一层只做它擅长的事：

1. **短任务**可提交给 Courierust 的工作窃取线程池。拨号解析使用[独立的阻塞工作线程](../src/common/socket.rs)，优先复用空闲线程。进程最多保留 4 个空闲解析线程，空闲 3 秒后退出。双栈查询并行发送 A 和 AAAA，无法启动辅助线程时按序查询。
2. **长连接中继**跑在专用线程上（每连接一条复制线程 + 连接线程自身各管一个方向、带半关闭），
   由监听器的连接配额限制并发数，避免中继饿死握手容量。
3. **accept 循环**每个监听器一条专用线程；接到的 socket 由 courierust 的
   per-connection 引擎（`serve_connection`）在专属线程上服务，活跃连接达到监听器配额时
   accept 线程自身阻塞，形成背压（空闲监听器在 `accept` 上阻塞，不轮询）。

阻塞由 socket 超时（`SO_RCVTIMEO` / `SO_SNDTIMEO`）约束：`WouldBlock`/`TimedOut` 即
“暂时无事”，循环在两次操作之间检查 `CancellationToken`。

### SolidTCP 的流量控制

[SolidTCP 中继](../src/netstack/solidtcp/stack/tcp_relay.rs) 用非阻塞套接字轮询，每个工作线程最多管理 32 条连接。某条连接暂时不可写时，未写完的数据留在该连接的有界队列中，同组其他连接仍可继续转发。

[连接状态机](../src/netstack/solidtcp/tcp.rs) 在上传队列从空变为非空、连接状态变化或应答需要继续处理时唤醒中继。同一报文只触发一次通知。纯重复 ACK 不会唤醒空闲中继。窗口重开、待发送数据、重传计时和 FIN 仍由[发送队列](../src/netstack/solidtcp/send.rs)跟踪。等待完整 DNS 消息或协议前缀的线程会收到后续分片通知。

同一 [TCP 管理器](../src/netstack/solidtcp/tcp.rs)下的连接共享只读配置。连接锁保护 ACK 入队和中继的窗口更新，防止过期的零窗口通知排在窗口重开之后。清理任务只在连接空闲至少 5 秒且有空缓冲区可释放时尝试获取写锁，取得锁后再次确认连接没有恢复活动。

[TUN 收包线程](../src/netstack/tun.rs)使用有界队列。队列满时，未入队的报文占用的空间会并回当前接收缓冲区，下一次读取可以复用它。Apple Packet Tunnel 会通知宿主按顺序重试，策略见 [Apple Packet Tunnel](Apple-Packet-Tunnel.md)。

## 一个分发表，三种传输

```mermaid
flowchart LR
    subgraph Transport
        CA["corduit_call<br/>(C ABI, nextjson JSON)"]
        CB["corduit_call_binary<br/>(C ABI, rustbinary 二进制)"]
        HTTP["POST /rpc<br/>(Bearer token)"]
        WS["WebSocket /ws?token=..."]
        RUST["api::*<br/>(Rust 直接调用)"]
    end
    TRUSTED["dispatch_trusted"]
    WEB["dispatch"]
    DISPATCH["dispatch_with_context<br/>检查调用权限和参数"]
    API["api::*"]
    ENGINE["引擎各模块"]
    CA --> TRUSTED
    CB --> TRUSTED
    HTTP --> WEB
    WS --> WEB
    TRUSTED --> DISPATCH
    WEB --> DISPATCH
    DISPATCH --> API
    RUST --> API
    API --> ENGINE
```

FFI 和网络请求复用[分发表](../src/rpc/mod.rs)。网络入口拒绝操作进程内 VPN 描述符和套接字保护回调。Rust 宿主可直接调用类型化 API。扩展接口时须同步更新分发表、`CORDUIT_METHODS` 及[方法参考](Methods-Reference.md)。

## 一次请求的生命周期

```mermaid
sequenceDiagram
    participant Client as 客户端（curl / JS / Dart / Rust）
    participant T as 传输层（FFI / HTTP / WS）
    participant D as rpc::dispatch_with_context
    participant A as api::*
    participant E as 引擎（Corduit / ProxyManager）

    Client->>T: {"method":"get_dns_stats"}
    T->>D: FFI 解码 JSON 或 RustBinary，网络入口校验 token 并解码 JSON
    D->>A: 验证调用权限和参数，调用 get_dns_stats
    A->>E: 读取当前解析器的计数器快照
    E-->>A: 可用的解析统计
    A-->>D: DnsStatsDto
    D-->>T: Ok(Value) / Err(String)
    T-->>Client: {"code":0,"data":...} 或 {"code":1,"error":"..."}
```

## 配置热重载生命周期

```mermaid
sequenceDiagram
    participant C as 客户端
    participant PM as ProxyManager
    participant CFG as Config RwLock
    participant R as Router
    participant I as InboundManager
    participant O as OutboundManager

    C->>PM: reload(new_config)
    PM->>O: 加载代理订阅，构建出站和代理组
    PM->>R: 编译规则，校验引用，准备规则集
    alt 准备失败
        PM-->>C: 返回错误，保留运行中的配置和监听器
    else 准备成功
        PM->>I: 构建监听器，运行中才重新绑定端口
        alt 新监听器启动失败
            I->>I: 关闭已启动的新监听器，尝试恢复旧监听器
            I-->>PM: 返回启动错误和可能的恢复错误
            PM-->>C: 返回错误，保留原配置、出站和路由
        else 可以应用配置
            PM->>O: 替换出站注册表和代理订阅
            PM->>R: 替换规则集、默认出站和规则表
            PM->>CFG: 写入新配置
            I->>I: 放行新监听器接收的连接
            PM-->>C: Ok(())
        end
    end
```

`ProxyManager` 串行执行重载。读取订阅和编译规则时不持有共享配置的写锁。每次重载都会构建新的出站注册表，配置未变的规则集则复用已加载的索引。单个订阅通过校验后即可更新自己的磁盘缓存，详见 [订阅热重载语义](Rules.md#43-两者的热重载语义)。

运行中的监听器可能需要复用旧端口，重新绑定期间接入会短暂中断。新监听器的连接处理线程会等待出站、路由和配置全部就绪。若启动失败，等待中的连接会关闭。已经开始转发的连接不参与这次切换。

`ProviderUpdater` 随引擎启动和停止，默认每 60 秒检查一次任务，按各自的 `interval` 刷新节点与规则并执行健康检查。详见[后台调度](Rules.md#6-后台-providerupdater)。

## no_std 核心

`default-features = false` 时 crate 以 `no_std + alloc` 编译：`crypto/`、`common/url`、
`protocol/{address,error}` 零 OS 依赖；线程化网络层（engine、DNS 服务器、
netstack、RPC、传输）由 `std` feature 门控。

可选 feature：`quic`（仓库内自研 QUIC v1 传输）、`tuic`、`hysteria`、`hysteria2`（三者隐含 `quic`）、
`tls13`（数据驱动 ClientHello）、`reality`、`shadowtls`（后两者隐含 `tls13`）——默认全部关闭，
默认构建里不包含这些代码。

## 安全边界

```mermaid
flowchart LR
    subgraph 对外面
        FFI["C ABI（仅同进程）"]
        RPC["127.0.0.1 HTTP/WS（token 鉴权）"]
        INBOUND["入站代理监听（HTTP/SOCKS5）"]
    end
    subgraph 边界检查
        V1["catch_unwind（FFI 不跨边界展开）"]
        V2["ct_eq 常数时间 token 比较"]
        V3["请求体/消息 16MiB 上限"]
        V4["rustbinary 64MiB + 集合上限"]
        V5["DNS 报文解析（RecurseX）<br/>段计数 · 长度字段 · 压缩指针全部设限"]
    end
    FFI --> V1
    RPC --> V2
    RPC --> V3
    FFI --> V4
    INBOUND --> V5
```

详细说明见[安全模型](Security.md)。

## no_std 边界

引擎整体**不能** no_std——它依赖 `std::net`、线程、TUN 驱动和文件系统（注意：**不需要 tokio**，但需要 `std`）。可以独立出来做 no_std 的部分：

| 模块 | 状态 |
|---|---|
| `crypto/`（哈希/MAC/流密码/AEAD/KDF/X25519/Hex/UUID；base64 走 courierust） | ✅ no_std：全模块只用 `core` + `alloc` |
| `common/url`（URL 解析） | ✅ no_std + alloc |
| `protocol/address`（SOCKS 地址编解码） | ✅ no_std + alloc |
| `protocol/error`（协议错误类型） | ✅ no_std + alloc |
| `engine` / `rpc` / `api` / `ffi` / `netstack` / `dns` / 传输层 | ❌ 依赖 std（线程、socket、文件系统、平台 API），随 `std` feature 编译 |

也就是说：**加密与线缆编解码核心可以无 std 复用（比如做固件/嵌入式端）**，但完整代理引擎需要 std——**不需要 tokio**，这是设计使然，不是遗漏。验证方式：`cargo check --no-default-features`（协议核心）与 `cargo check --all-targets`（完整引擎）。
