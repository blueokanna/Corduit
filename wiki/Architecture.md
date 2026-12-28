# 架构（Architecture）

Corduit 保留同步网络模型。协议核心支持 `no_std + alloc`，启用 `std` 后可直接嵌入多个代理引擎，也可通过 Rust API、C ABI 或 RPC 管理进程默认实例。

## 依赖方向

箭头从调用方指向它直接使用的模块。图中省略了编解码和错误类型等公共依赖，完整约束见[模块依赖测试](../tests/module_layers.rs)。

```mermaid
flowchart TD
    FFI["ffi · C ABI"] --> API["api · Rust 公开入口"]
    API --> RPC["rpc · 服务生命周期与分发"]
    API --> RT["runtime · 默认实例与平台资源"]
    RPC --> RT
    RT --> E["engine · 入站、路由与出站"]
    RT --> N["netstack · TUN 与用户态协议栈"]
    E --> D["dns · 解析策略与监听器"]
    E --> P["protocol · 协议实现"]
    E --> F["flow · 流量识别"]
    N --> F
    N --> D
    N --> T["tun_config · Fake-IP 与拦截规则"]
    E --> T
    RT --> T
    E --> G["geodata · 地址与域名分类"]
    D --> G
    G --> I["rule_index · 二进制索引"]
    E --> I
    P --> C["common · 拨号与中继"]
    D --> C
    C --> H["platform · 宿主套接字保护"]
    H --> S["signal · 取消与网络切换通知"]
    C --> S
    N --> H
```

[进程运行时](../src/runtime.rs)持有默认引擎的安装与重载逻辑。[控制服务](../src/rpc/lifecycle.rs)在启动失败时协调回滚。安装默认实例时，运行时把面板重载回调交给代理管理器，在替换配置前确认实例身份并检查 TUN 状态。独立管理器不需要访问进程单例。

[实例网络策略](../src/engine/network.rs)将 DNS 解析器和 TCP 地址并发开关作为一组设置发布。路由覆盖、订阅、策略组选择和连接表由各自的管理器持有。[拨号接口](../src/common/socket/dial.rs)在一次操作开始时取快照。仍使用同步套接字函数的协议在调用期间绑定该快照，跨线程调度时由提交方传递。配置的解析器返回错误或空集时，拨号直接失败。桌面接管期间，系统解析路径只使用接管前记录的物理 DNS。

[双实例测试](../tests/connection_dns.rs)使用两个本地上游回答同一个域名，并在一个实例重载失败、重载成功和停止后检查另一个实例的连接。进程级资源和兼容入口见 [Rust API](Rust-API.md#嵌入多个引擎)。

[流量和连接接口](../src/runtime/traffic.rs)从默认引擎的连接表生成 Rust 和 RPC 视图。订阅事件读取累计字节数，不重置轮询接口的速率计算窗口。TUN 经入站转发的连接只统计一次。每个 WebSocket 连接分别保存订阅主题、下次发送时间和日志游标。

运行 `cargo test --locked --no-default-features --test module_layers` 可检查顶层模块依赖。`engine::config` 的生产代码禁止引用 `inbound`、`outbound`、`routing` 和 `script`。测试扫描 Rust 源文件的导入、重导出、限定路径和条件编译分支，不展开过程宏。各平台的编译和设备测试仍需单独执行。

## 配置与解析器

[配置导入](../src/engine/config/import.rs) 将 JSON、YAML、TOML 和 RustBinary 统一为 NextJson 值，再校验出站、策略组、规则及订阅引用。YAML 保护层给映射键附加序号，并将锚点和引用记录在独立索引中。NextJson 原生 YAML 解码器构造值树后，导入器还原键名、检查重复项，再按预算展开已定义的别名。

[订阅声明](../src/engine/config/subscriptions.rs)定义来源、刷新间隔、健康检查和规则格式。离线导入和运行时管理器读取相同的声明。预加载使用待安装配置的解析策略，不读写运行中的 DNS 快照。

[节点字段规则](../src/engine/config/node_fields.rs)检查字段类型、别名冲突和嵌套选项，错误保留原始配置路径。[配置校验器](../src/engine/config/validator.rs)按协议调用与运行时共用的参数解析器。离线校验不创建出站、UDP 会话表或连接池。本地 VPN 配置仍可能读取证书和私钥文件。订阅导入在解析凭据之前拒绝本地文件引用。

[VLESS、VMess 和 Trojan](../src/engine/config/v2ray_options.rs) 共用[传输参数解析](../src/engine/config/transport.rs)，包括 WebSocket、gRPC、XHTTP 和 ALPN 约束。[AnyTLS](../src/engine/config/anytls_options.rs) 在导入时检查空闲会话策略，运行时才创建池。[策略组配置](../src/engine/config/group_options.rs)定义嵌套深度上限、探测地址和成员约束。[静态链校验](../src/engine/config/chain_options.rs)逐跳检查协议与目标地址的兼容性。

[引擎解析器](../src/dns/engine_resolver.rs) 在离线阶段编译 RecurseX 分域策略。拨号时先检查 IP 字面量，再按 DNS 标签匹配静态 hosts 和 `localhost` 子树。只有需要访问上游时才初始化解析器。不可达的分域组保留原有编号，避免请求落入其他组。

[上游选择](../src/dns/address.rs) 由地址解析和 TUN 原生查询共用。一次双栈查询只选择一次分域策略，A 和 AAAA 共用同一组解析器。地址过滤和按国家或地区重试分别处理两族的应答。引擎与客户端监听器各自维护 RecurseX 缓存，SolidTCP 单独管理可反查的 Fake-IP 租约。

启用持久化后，解析计划根据转发组、分域规则、静态映射、TTL 和信任锚生成缓存命名空间。重载时，旧解析器完成最后一次保存后，替换它的解析器才能恢复快照。独立实例之间不共用发布锁。独立监听器在 UDP 与 TCP 均绑定成功后启动维护线程，停止时等待服务循环退出，再关闭解析器并回收线程。

### DNS 上游规则集选择的设计约束

RecurseX 0.2.7 的监听器直接调用解析器，分域表只接收固定域名模式。按规则集选择上游需要解析器在读取缓存和合并请求之前调用动态选择器。拨号、独立 DNS 监听和 TUN 查询应使用同一选择逻辑。每次查询只读取一次规则快照，并复用规则提供器和 GeoSite 索引。

缓存和合并请求按解析角色及选定的上游组区分。规则更新后，如果域名移入另一个组，查询应使用新组的缓存。一个解析器继续共享现有缓存容量，组数增加时无需为每组分配一份缓存。UDP 截断、TCP 重试、DNSSEC 和访问控制由现有解析路径负责。显式匹配的组不可用时，应返回查询失败。

[桌面路由](../src/netstack/route/desktop.rs) 先选择可用物理出口，再绑定出站套接字，最后安装排除路由与接管路由。每条变更在成功后记入日志。启动失败和正常关闭共用逆序撤销逻辑。Apple 扩展通过 [Packet Tunnel Provider](Apple-Packet-Tunnel.md) 管理系统网络设置，内核以会话 ID 隔离不同代次的报文队列。

## 路由与出站生命周期

[出站注册表](../src/engine/outbound.rs)持有静态节点发布的 tailnet 服务。校验配置和解析订阅时不注册服务。重载先为候选配置准备等待激活的工作线程，全部就绪后再撤销旧服务、替换路由所用的出站并激活新服务。任一线程创建失败时，注册表逆序清理候选服务，[入口管理器](../src/engine/inbound.rs)关闭候选监听器并尝试恢复旧端口。控制面注册在激活后异步进行，注册失败由服务线程退避重连。

[SOCKS5 入口](../src/engine/inbound/socks5.rs)按控制连接维护 UDP 队列。调度器在同一把锁下核算待处理帧、缓冲容量和工作线程名额，路由、解析与网络 I/O 均在锁外执行。每条关联最多 24 个工作线程，额外线程空闲 10 秒后退出。控制连接关闭时取消关联、清空待处理帧并唤醒空闲线程。

在直连模式下，接收线程逐包查询当前出口。若关联空闲且目标是 IP，入口可借用接收缓冲区调用 [OutboundProxy](../src/engine/outbound.rs) 的 `try_udp_submit`。仅 `Ok(false)` 表示尚未发送，可复制到队列交给工作线程。成功时由[计量层](../src/engine/outbound/metered.rs)记账，错误时结束本次提交。入口无需访问具体协议的会话表。

原生配置校验、严格导入和路由表构建共用[规则编译器](../src/engine/config/rule_compiler.rs)。严格导入保留条件所在的字段路径。主表、命名子表及嵌套逻辑条件共享 WebAssembly 模块数量和字节预算。运行时路由器为[结构化动作](Rules.md#结构化路由动作)和字符串规则建立有序索引，生成新表失败时保留正在使用的表。

内联 `no-resolve` 目的 CIDR 按地址族和掩码分组。每组以网络地址和规则位置排序，查询时在对应地址族内做二分，再将最早位置与域名及其他候选合并。遇到 UDP 出站限制时，游标可继续查找后续匹配。已知地址可来自连接或此前规则触发的 DNS 查询。[CIDR 索引](../src/engine/routing/prefixes.rs)

[WebAssembly 条件](../src/engine/predicate.rs)通过[路由输入适配器](../src/engine/routing/wasm_input.rs)读取连接的数值元数据。短整数条件使用固定栈，其他模块由[内核解释器](../src/engine/wasm_vm.rs)在独立实例中执行。[配置转换器](../src/engine/script.rs)只在宿主主动调用时运行，输出经过完整导入校验。

[Geo 数据库](../src/geodata/geoip.rs)由路由器按需初始化。非空规则表若只含 `MATCH`、域名、CIDR 或本地 `GEOIP,LAN`、`GEOIP,PRIVATE` 等条件，路由器会跳过默认数据库的文件读取和索引构建。空规则表仍为 CN 自动直连准备数据库。启动和重载会递归检查逻辑规则中的外部 `GEOIP`、`GEOSITE` 引用，缺少资源时拒绝激活新表。宿主显式安装和 DNS 应答过滤有各自的加载路径。

路由和 DNS 可通过[共享读取器](../src/geodata/geo/file.rs)复用同一份 `Country.mmdb`、`geoip.dat` 或 `geosite.dat` 原始字节。读取器按路径串行核对文件内容，其他路径可以同时读取。文件内容变化后，已启用的读者继续使用原快照。索引直接持有输入缓冲区，分类编译结果仍由各索引单独维护。

[同步 TCP 拨号器](../src/engine/outbound/tcp.rs)只接收取消信号和目标地址。DIRECT、SOCKS4/4a、SOCKS5、HTTP CONNECT、Shadowsocks 和静态链建立上游后，才把两端交给中继。握手失败不会读取入站业务字节。中继负责半关闭、取消和连接计量，不自动重放已发送的数据。需要专用流控的出站继续使用各自的转发实现。

[自动组重试](../src/engine/outbound/group/candidate.rs)按连接记录已尝试的节点、最近一次拨号错误、剩余次数和截止时间。嵌套自动组共享这一份状态。子组耗尽可重试节点后交还未读写的客户端流，父组才能继续。手动选择、亲和策略和认证拒绝会终止父组重选。

[协议监听器](../src/engine/inbound/protocol.rs)负责认证和连接生命周期。GOST Relay 的 TCP 成功响应延迟到上游就绪后发送。Shadowsocks 入站与出站共用[协议编解码器](../src/protocol/shadowsocks.rs)和[握手期限](../src/common/stream/handshake.rs)，两端无需相互引用。

[原生 UDP 入口](../src/engine/inbound/datagrams.rs)由一个接收线程按客户端端点分配到 4 个有界队列，每次提交都通过[会话上下文](../src/engine/inbound/session.rs)重新选路。提交前释放关联表锁，停机时撤销连接登记。[Shadowsocks](../src/engine/inbound/protocol/shadowsocks/native.rs)负责报文认证、盐值检查及应答加密。[TPROXY](../src/engine/inbound/transparent/udp.rs)通过 `recvmsg` 获取原始目标，回包时临时绑定该地址，避免长驻的已连接 UDP 套接字截获后续请求。

[UDP 会话表](../src/engine/outbound/udp_sessions.rs)按回包接收方、网络代次和目标地址管理关联。DIRECT 与 SOCKS5 把报文提交和异步回包分开，同一关联可接收多次响应。VMess、Trojan 和 UoT 共用[流式 UDP 会话管理](../src/engine/outbound/stream_udp.rs)。每个关联仅有一个读取者。首个写入者在原有 DNS 上下文中拨号，回包回调在释放编解码器锁后执行。阻塞请求独立建流，避免迟到的回复被其他调用方接收。

共享 UDP 会话表在 `disconnect` 时撤销当前代次，清空登记并在锁外释放旧关联。建立中的旧连接无法登记，旧读取线程退出时也无法移除同一目标的新映射。使用独立读取线程的关联采用 512 KiB 线程栈。VLESS 在 Unix 和 Windows 上使用共享轮询线程。

DIRECT、SOCKS5、Shadowsocks 和 ShadowsocksR 共用[数据报收发](../src/common/datagram.rs)。在 Unix 和 Windows 上，套接字可读后才借用接收缓冲区，空闲时最多缓存 16 块。发送前按实际对端检查封装后的报文长度，IPv4 映射地址按 IPv4 处理。Socks5 的认证控制连接关闭时，读取线程丢弃已到达的迟到回复。

SOCKS5 的非阻塞回包路径使用每个 DIRECT 出站各自的读取线程池。在 Unix 和 Windows 上，每个线程最多管理 4 个套接字，每轮每个套接字最多读取 16 份应答。轮询列表在分配或清理会话时更新，活跃转发期间可直接复用。出站断开会唤醒读取线程并撤销旧映射，空闲映射按建立时的 `udp-idle-timeout-secs` 回收。可能阻塞的回调和无法创建回环通知套接字的环境使用独立读取线程。[回包调度](../src/engine/outbound/direct/replies.rs)

[Snell 记录层](../src/protocol/snell.rs)处理双向密钥派生、认证和记录边界。入站负责鉴权与选路，出站负责拨号和握手。Snell 与 Shadowsocks 复用[盐值窗口](../src/protocol/salts.rs)，由[监听器注册表](../src/engine/inbound/protocol/psk.rs)按内核实例、协议和凭据摘要隔离。同一凭据在重载期间沿用原窗口。接收端先验证完整记录，再登记盐值，最后交付明文。

[Vision 编解码器](../src/protocol/vless/vision.rs)由 VLESS 入站和出站共用。两端从握手开始按记录读取外层 TLS，避免预读同一 TCP 段中紧随 `DIRECT` 的字节。VLESS 响应头由 TLS 适配器写入，首个 XUDP 会话帧由 Vision 解码。XUDP 连接禁止切换为直传。

[XUDP 入站](../src/engine/inbound/protocol/udp.rs)为每个会话号创建独立的回包接收端。提交任务和已排队的回复只持有会话有效期的弱引用。收到 `END` 后，即使某次阻塞发送尚未返回，原来的回复也无法进入复用该会话号的新映射。

TUIC、Hysteria v1/v2 和 ShadowQUIC 使用同一套[会话缓存逻辑](../src/engine/outbound/quic_session.rs)，每个出站独立保存连接。并发请求等待同一次建连，各自遵守原有截止时间。DNS 查询和握手期间不持有缓存锁。断开出站会唤醒等待者并使本次建连失效。旧握手即使稍后成功，返回的连接也会关闭，无法覆盖新会话。

[Hysteria2](../src/engine/outbound/hysteria2.rs) 收到 HTTP/3 最终响应 233 后才缓存连接。控制流随连接保留，后续 TCP 流无需重新认证。UDP 还需服务端明确许可，并协商 QUIC DATAGRAM。TUIC 的认证命令没有独立应答，发送成功只能说明本地已提交认证数据。

TUIC 和两个版本的 Hysteria 共用[QUIC 关联表](../src/engine/outbound/quic_relay/associations.rs)。每条连接最多一个 UDP 读取线程，同时处理单次交换和持续回包。最后一个关联结束后线程退出，已释放的会话号隔离 30 秒。

[Smart 计时](../src/engine/outbound/group/smart/timing.rs)分别记录成功拨号与 TLS 首响应延迟。每次写入前核对代理实例和网络代次，锁繁忙时跳过采样。慢站点和地址族故障记录按需分配，每张表最多 2,048 项。两个不同主机在 60 秒内的慢样本才会影响其他目的地。任一样本被淘汰后，这项跨站惩罚随之失效。

[出站管理器](../src/engine/outbound.rs)在引擎启动后调度策略组探测。重载成功时停止旧组的调度。[订阅刷新](../src/engine/outbound/provider_groups.rs)比较成员顺序和代理实例，沿反向依赖重建受影响的组及其祖先。配置不变的节点保留会话和健康记录。停机会取消后续探测，已发出的请求可能等待网络超时。每次重启都使用新的取消令牌。

[静态代理链](../src/engine/outbound/group/chain.rs)是策略组的私有模块。它在一次注册表读取中取得全链节点的共享引用。释放读锁后仅拨号首跳，后续握手沿同一条流依次建立。HTTP CONNECT 响应后已经到达的字节交给下一跳或最终接收方。

[TCP 握手接口](../src/engine/outbound/tcp.rs)区分三种连接方式。`RelayEntry` 自行建立首跳，`SocketHandshake` 接收首跳的原始 TCP 套接字，`StreamHandshake` 可在已有流上继续协商。调度器只允许第三种接口出现在后续跳位。Mieru 和明文 GOST Relay 可以复用已有流，启用 TLS 的 GOST Relay 仅能作为首跳。所有握手共享同一截止时间。[公共流模块](../src/common/stream/handshake.rs)负责计算剩余时间和中断阻塞读写。

[NaiveProxy](../src/engine/outbound/naive.rs) 与 [MASQUE](../src/engine/outbound/masque.rs) 共用 HTTP/2 帧处理、流控和关闭逻辑。NaiveProxy 使用普通 CONNECT 承载 TCP。MASQUE 的扩展 CONNECT 需先确认对端 SETTINGS，数据由 Capsule 边界分隔。MASQUE 也可由 TLS 协商 HTTP/1.1，再执行 Upgrade。

[NaiveProxy HTTP/3](../src/engine/outbound/naive/http3.rs) 与 [MASQUE HTTP/3](../src/engine/outbound/masque/http3.rs) 共用[会话和控制流处理](../src/engine/outbound/h3/session.rs)，并与 Hysteria 2 共用[静态 QPACK 编解码](../src/engine/outbound/h3.rs)。发送 CONNECT 请求头后即可读取响应，避免请求方向的 `STOP_SENDING` 遮蔽服务端返回的错误状态。NaiveProxy 使用 DATA 帧承载有序流。MASQUE 在同一个读取线程中处理控制流、请求流与 QUIC DATAGRAM，等待输入前释放隧道锁。解码后的字段区按每个字段名称、值及 32 字节开销累计，限制为 64 KiB。认证字段设置禁止索引标志。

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

默认构建启用 `reality`，同时引入 `tls13`（数据驱动 ClientHello）。精简构建若需导入 REALITY 节点，请显式启用 `reality`。
`shadowtls` 按需启用，也会引入 `tls13`。`tuic`、`hysteria`、`hysteria2` 均按需启用，并引入 `quic`（仓库内自研 QUIC v1 传输）。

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
