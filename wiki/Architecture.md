# 架构

[English](Architecture.en.md) · [集成指南](Home.md) · [性能实测](Performance.md)

Corduit 以同步接口运行于宿主进程。独立引擎各自维护监听器、路由、解析器和出站。默认进程实例另提供兼容 API、RPC 和平台网络资源的生命周期管理。

## 组件与调用关系

```mermaid
flowchart LR
    Host["宿主应用"] --> API["Rust API / C ABI / RPC"] --> Engine["引擎实例"]
    Engine --> Ingress["代理监听与报文接管"] --> Route["流量识别与规则匹配"]
    Route --> DNS["DNS 策略与缓存"]
    DNS --> Route
    Route --> Egress["出站与协议握手"] --> Relay["TCP 中继 / UDP 关联"]
```

图中表示运行时调用关系。模块间依赖由 `cargo test --locked --no-default-features --test module_layers` 校验。配置层共用协议参数解析器，离线校验期间不建立出站、UDP 关联或连接池。导入受限订阅时，解析凭据之前会检查本地文件引用。[依赖测试](../tests/module_layers.rs) · [配置校验器](../src/engine/config/validator.rs)

| 组件 | 职责 |
| --- | --- |
| `runtime` | 管理默认实例，协调兼容 API、系统套接字与路由的启动和关闭。 |
| `engine` | 构建监听器、规则及出站。订阅刷新复用配置未变的节点，并沿依赖关系重建受影响的策略组。 |
| `dns` | 编译分域、节点和直连策略。缓存按解析角色及上游组划分，切网时淘汰旧网络结果。 |
| `wintun` | 管理 Windows 软件适配器、签名驱动包和收发环形缓冲区。向 `netstack` 提供会话，按借用期管理接收数据包。 |
| `netstack` | 处理 TUN、IPv4 与 IPv6 报文重组、用户态转发及 Fake-IP 租约。 |
| `protocol`、`common` | 负责协议分帧、握手、拨号、套接字管理与中继。 |

## 解析与选路

普通、代理节点和直连查询各用对应的解析策略。双栈查询共用一次分域选择，A 与 AAAA 分别处理。动态规则集在读取缓存前选择上游，一次查询仅使用一份规则快照。更新规则后，后续查询访问新选定上游组的缓存。[实例网络策略](../src/engine/network.rs) · [地址选择](../src/dns/address.rs)

以下为并发加密 DNS 启用且缓存未命中时的应答选择。代理测速使用通用解析策略，直连测速使用直连策略。代理路径把选出的 IP 交给指定出站，TLS 和 HTTP 使用 `speed.cloudflare.com`。[DNS 配置](Configuration.md#并发加密-dns)

```mermaid
flowchart TD
    DNS["按记录类型查询"] --> Upstreams["并发请求配置的加密上游"]
    Upstreams --> Inspect["检查已返回的应答"] --> Answer{"收到有效正应答？"}
    Answer -->|收到| Select["采用首个有效结果"]
    Answer -->|仍有查询进行中| Inspect
    Answer -->|查询结束且无正应答| Failure["按优先级返回否定结果或错误"]
```

规则按声明顺序匹配。`policy-tree`、命名子表及结构化动作共用规则编译器。`no-resolve` 地址条件可使用已知地址。自动代理组共享重试截止时间及节点尝试记录，只有尚未提交业务数据、且错误允许重试时才继续选择成员。[规则参考](Rules.md) · [规则编译器](../src/engine/config/rule_compiler.rs) · [自动组重试](../src/engine/outbound/group/candidate.rs)

## 转发与资源预算

| 转发路径 | 调度与资源边界 |
| --- | --- |
| TCP | 上游握手完成后交给中继，处理中断、半关闭和连接计量。Windows 单段读取每轮最多八次，明文 TCP 共用最多 512 KiB 的大块缓冲池。 |
| SOCKS5 UDP | 每条控制连接维护关联和有界工作队列。路由、DNS 和网络 I/O 在队列锁外执行。关闭控制连接会终止关联。 |
| DIRECT UDP | Unix 与 Windows 可使用共享回包线程。每线程最多管理四个套接字，每轮每个就绪套接字最多读 16 份应答。 |
| SolidTCP | 每个工作线程最多管理 32 条连接。每条连接的有界待写队列保留背压数据，其他连接继续处理。 |
| QUIC 出站 | 每个出站独立管理会话，拨号与握手在缓存锁外进行。每条连接最多一个 UDP 读取线程。切网后关闭旧连接，并丢弃旧映射的迟到回包。 |
| 用户态 IP 隧道 | 应用唤醒、网络输入及协议栈定时器共同驱动收发。协商后的 MTU 和接收队列限制转发批次，回包交付在栈锁外执行。 |

短任务可使用 Courierust 工作窃取线程池。阻塞解析复用专用工作线程，长连接受监听器配额约束。纯重复 ACK 不触发 SolidTCP 空闲中继，窗口更新、重传和 FIN 由发送队列处理。[TCP 中继](../src/common/stream/tcp.rs) · [SolidTCP 中继](../src/netstack/solidtcp/stack/tcp_relay.rs) · [DIRECT UDP](../src/engine/outbound/direct/replies.rs) · [QUIC 会话](../src/engine/outbound/quic_session.rs)

## 控制接口

```mermaid
flowchart LR
    FFI["C ABI"] --> Trusted["进程内分发"]
    RPC["HTTP / WebSocket"] --> Remote["令牌认证与远端权限"]
    Trusted --> Dispatch["方法分发与参数校验"]
    Remote --> Dispatch
    Dispatch --> API["类型化 API"]
    Rust["Rust 宿主"] --> API
```

FFI 和 RPC 共用分发表及参数校验。VPN 描述符和套接字保护回调限进程内调用。RPC 请求和 WebSocket 消息上限为 16 MiB，RustBinary FFI 输入上限为 64 MiB。每条 WebSocket 连接独立保存订阅及日志游标，流量事件读取累计计数器。[分发表](../src/rpc/mod.rs) · [RPC API](RPC-API.md) · [安全模型](Security.md)

## 配置热重载

```mermaid
sequenceDiagram
    participant Host as 宿主
    participant Engine as ProxyManager
    participant Listener as 监听器

    Host->>Engine: 提交新配置
    Engine->>Engine: 构建出站、编译规则并校验引用
    alt 准备失败
        Engine-->>Host: 返回错误
    else 准备完成
        Engine->>Listener: 准备候选监听器
        alt 绑定失败
            Listener->>Listener: 关闭候选并尝试恢复旧监听
            Listener-->>Engine: 返回启动和恢复状态
            Engine-->>Host: 返回错误
        else 绑定成功
            Engine->>Engine: 切换出站、规则及配置
            Engine->>Listener: 放行候选监听器的连接处理
            Engine-->>Host: 返回成功
        end
    end
```

`ProxyManager` 串行执行热重载。重新绑定端口期间可能短暂中断新连接接入，已开始转发的连接继续处理。平台路由按成功安装的顺序登记，停止或启动失败后逆序撤销。Apple Packet Tunnel 的系统网络设置由扩展进程负责。[宿主集成](Rust-API.md#嵌入多个引擎) · [桌面路由](../src/netstack/route/desktop.rs) · [Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md)

## 协议库与构建边界

Courierust 提供通用 HTTP、TLS、WebSocket、gRPC 及部分 QUIC 编解码。Corduit 管理连接状态、协议专用握手、出站选择及流控。`std` 构建包含网络引擎、RPC、DNS 监听和系统接管。`no_std + alloc` 构建可复用协议地址、部分编解码器及加密基础组件。以 `cargo check --locked --no-default-features` 校验最小构建。[Cargo 特性](../Cargo.toml) · [架构历史细节](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Architecture.md)
