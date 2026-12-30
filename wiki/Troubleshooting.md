# 故障排查

[文档首页](Home.md) · [English guide](Home.en.md#reference) · [集成验收](Verification.zh-CN.md)

## 构建环境

若 Rust 报告 `no_std` 属性位于非 crate 根模块，核对检出的修订及本地补丁。Corduit 在 `src/lib.rs` 根据 `std` 特性设置该属性。[构建边界](Architecture.md#协议库与构建边界)

### Windows 无法启动 TUN

先调用 `is_wintun_available` 核对架构，再检查宿主进程是否已提升权限。Windows 10/11 需要原生 x64 或 ARM64 进程。创建适配器时，系统会按需从内置包安装签名驱动。若被设备安装策略拒绝，请查看 `%SystemRoot%\INF\setupapi.dev.log` 中对应的 `Wintun` 条目。仅使用本地代理入站时无需安装驱动。

### 交叉编译缺少编译器或头文件

先查看报错对应的构建脚本和目标三元组。Android 应检查 NDK 与目标链接器，iOS 和 macOS 应检查 Xcode SDK。Corduit 的 MRS 规则集使用内置 Rust Zstandard 解码器，标准库构建直接支持 MRS，没有单独的 `mrs` 特性。`cargo check --target` 成功后仍需验证目标平台链接和宿主权限。

## 启动

| 症状 | 检查 |
| --- | --- |
| `start_corduit` 返回 `Invalid config` | 核对入口对应的配置结构。`test_config` 接收 `CorduitConfig` JSON，构建出站时可能访问订阅源。原生及 Clash 配置可用 `Config::import_file` 离线定位字段错误。 |
| `Address already in use` | 检查端口归属并确认此前的监听器已关闭。Windows 可用 `netstat -ano` 查询本地地址和进程。 |
| `At least one inbound must be configured` | 在 `inbounds` 中声明至少一个监听器，包含类型、标签、地址和端口。 |

下面的命令用 `jq` 将本地 `corduit-config.json` 的内容编码为 `config_json` 字符串。该文件须采用 `CorduitConfig` 结构。

```bash
jq -Rs '{method:"test_config",params:{config_json:.}}' < corduit-config.json | \
  curl -sS http://127.0.0.1:8765/rpc -H "Authorization: Bearer $T" \
    -H "Content-Type: application/json" --data-binary @-
```

## RPC 服务

| 症状 | 检查 |
| --- | --- |
| `401 Unauthorized` | HTTP 请求使用 `Authorization: Bearer <token>`，WebSocket 握手使用 `?token=<token>`。令牌遗失时重启服务并由宿主提供新令牌。 |
| RPC 返回 `404` | 核对 `POST /rpc` 的方法和路径。独立的 `GET /health` 用于服务存活检查。 |
| WebSocket 握手失败 | 从服务所在主机连接回环地址，并核对响应状态。成功升级返回 `101`，鉴权失败返回 `401`。 |
| `413 Content Too Large` | RPC 正文上限为 16 MiB。文件入口可以省去 JSON 封装，配置文件与每份节点订阅仍分别受 16 MiB 上限约束。 |

### 订阅有缓存却加载失败，或刷新后节点未变化

启动和重载时，先用待安装配置的 DNS 解析订阅地址。仅配置分域上游时，订阅主机名和每次重定向的目标都要能匹配策略或静态映射。检查 `query-budget-ms` 与物理 DNS 快照，避免把解析失败误判为订阅失效。

首次加载遇到网络错误或非 2xx 状态才尝试本地缓存。2xx 返回无效配置时会拒绝本次加载。运行中的刷新失败时保留原快照。检查重复节点名、静态出站或其他来源的同名节点，以及组内显式引用的节点是否被删除。需要跟随订阅增删的组应使用 `use`。默认规则缓存键包含名称、行为和完整 URL，旧的同名缓存不会自动复用。

## 代理行为

| 症状 | 检查 |
| --- | --- |
| 预期代理的流量走直连 | 检查当前 `mode` 与出站。`rule` 采用首条匹配规则，`global` 采用所选节点，`direct` 从直连出站发送。 |
| 节点 `alive=false` 或探测失败 | 核对服务器地址、端口、凭据、证书链及探测 URL 可达性。 |
| Fake-IP 应答后建连失败 | 检查 TUN 或透明代理是否能够恢复域名映射。仅使用本地显式代理时采用 `enhanced_mode: "normal"`。 |

### 日志出现 `No active Fake-IP lease` 或旧版的 `fake-IP address has no domain mapping`

先核对目标地址、端口和 `tun.dns-hijack`。地址池起点及后两个地址保留给 TUN。默认网段的 `198.18.0.2` 从不分配给域名。发往该地址的 DNS 流量需要匹配拦截策略，尤其要区分 UDP 与 TCP。未命中的保留地址会被拒绝，具体信息记在 debug 日志中。

普通合成地址缺少租约，常见于重启、显式重置或客户端缓存超时。启用对应协议和端口后，内核可用 HTTP 源站请求的唯一 Host 或 TLS SNI 恢复本次 TCP 连接。`Timeout` 表示等待首包数据超时，`NoHostname` 表示没有可用域名。恢复结果不会写入共享地址池。新 UDP 关联必须有有效租约，已有 UDP 关联只能在原四元组仍有效且地址未分给其他域名时沿用原域名。

`reset_fake_ip_pool` 立即清除反查映射，已通过 DNS 发出的地址在应答 TTL 到期前保留给旧缓存。此保护只在当前地址池内有效。TUN 每次新建地址池时随机选择分配起点，降低重启后与旧缓存冲突的概率。重启后仍需让客户端重新查询 DNS。地址池已满时，新的 A 查询返回 `SERVFAIL`。频繁重置小地址池会加剧这个问题。默认应答 TTL 为 10 秒。

### 出现 Network is unreachable 和 TUN connection budget exhausted

Android 的 `os error 101` 表示系统报告出站网络不可达。先核对故障时间点的物理网络、节点地址族、默认路由及 VPN 套接字保护结果。日志中的策略组名称只能说明所选路径。`198.18.0.x` 是常用 Fake-IP 地址，单凭地址无法判断映射是否异常。

`2048 live` 表示进程内 TUN 代理连接数已达上限。嗅探流程可能先确认本地 SOCKS5 连接再拨号。若此时出站失败，内核会复位对应的 TCP 流并释放名额，无需等客户端发送 FIN。观察 `suppressed` 和活动连接数能区分短时间重试与长期占用。网络恢复后若仍持续满额，按目标和连接时长检查真实并发及未关闭的流。

### 代理已建立 TCP 连接，随后收到 EOF

EOF 只表示对端关闭了流。按连接建立顺序检查，先确认节点域名、端口和系统时间，再核对 TLS 证书名称、ALPN、传输路径和代理凭据。分享日志时移除密码、UUID、订阅地址和私钥。

- WebSocket 使用 HTTP/1.1，启用 TLS 时只宣告 `http/1.1`。检查反向代理是否转发升级请求、Host 和路径。
- XHTTP 和 gRPC 要求 TLS 实际协商为 `h2`。`network` 选用 `xhttp` 或 `grpc`。单独写 `h2` 无法指定应用层传输。VMess 需要显式开启 TLS。
- XHTTP 要核对模式、路径、请求头和中间代理的流式上传支持。`packet-up` 逐个等待 POST 确认。独立下载设置、XMUX、HTTP/3 XHTTP 和非空 VLESS `flow` 会使配置校验失败。
- gRPC 要核对方法路径和 `Tun`、`TunMulti` 模式。服务名、路径与 ALPN 的约束见[传输配置](Configuration.md#vlessvmess-和-trojan-传输)。
- 检查 VMess 的 `alterId`、加密方式和 UDP 开关。需要稳定的源端口或多次回包时，使用 `udp_submit` 并为同一客户端复用 `UdpReplySink`。阻塞请求按目标串行，每次独立建流，只返回首份回复。
- `VMess UDP session limit reached` 表示 1,024 个阻塞请求目标槽位都在使用，需检查并发目标数和积压。`UDP session limit reached (1024)` 表示当前出站的持久关联已满。检查是否为每个报文新建接收端，并在客户端关闭时释放对应接收端。

可通过本机 Xray 互通套件分别检查三种协议的 TCP、UDP 和 HTTP 探测。[测试环境与测量结果](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Performance.md#vlessvmess-和-trojan-互通验证)

### 系统能解析节点域名，启用 TUN 后解析失败

1. 检查 `nameserver-policy` 的匹配范围。`example.org` 只匹配域名本身，`+.example.org` 还匹配子域。命中策略后只使用该组解析器。RecurseX 0.2.7 按 DNS 应答和缓存策略管理有效期，区分 NXDOMAIN、NODATA 与传输错误。AAAA 无记录时仍应检查 A 记录，反之亦然。
2. 检查上游自身的引导解析。若所有上游均为域名且没有独立可用的物理 DNS，应在 `default-nameserver` 中提供可达的 IP 地址。`dns.nameservers[0]` 指第一个上游。核对端口、IPv6 方括号和 TLS 身份，指定 IP 身份时该地址必须出现在引导结果中。分享配置前请移除 DoH 路径和查询参数中的令牌。`use-hosts: false` 会停用静态映射。
3. Linux 检查 `/etc/resolv.conf`，macOS 检查 `scutil --dns` 的首个解析器。只存在 `127.0.0.53` 等本地存根时，内核无法从中确定独立物理上游。Windows 检查 IPv6 链路本地 DNS 的接口索引是否与出口一致。接管期间没有物理 DNS 时，内核拒绝将引导查询送回系统解析器。
4. 若 UDP 应答被截断，确认同一 DNS 地址和端口也接受 TCP。切换网络后，重新建立物理出口和 DNS 快照。旧快照的缓存和迟到结果不会传入新网络。
5. 用 `get_dns_stats` 比较查询前后的计数。`configured` 表示引擎已有解析计划。尚未初始化、仅命中静态映射或正在初始化时，`primary` 可能为空。`fallback` 仅在引擎单独创建地区过滤用的回退解析器时有值。统计不包含独立 DNS 监听器、物理 DNS、加载新配置时的临时解析器和 TUN Fake-IP 分配。

`live_groups` 单独列出已初始化的动态缓存。`general` 和 `proxy-server` 各自按策略键排序，从 2 开始编号，同一键内的多个选择器共用一组统计。直连跟随普通策略时，命中计入 `general`。动态分组在调用 RecurseX 前就已选定，请看各组 `stats.queries` 和 `stats.cache_hits`，`policy_routed` 仅记录 RecurseX 内部的静态分流。

各组统计均包含 `queries`、`cache_hits`、`cache_misses`、`served_stale`、`prefetches`、`coalesced`、`policy_routed`、`fallback_triggered`、`failure_cache_hits` 和 `avg_resolve_us`。缓存未命中数不能换算为上游发包数。RecurseX 0.2.7 的转发路径没有完整记录上游查询和超时次数，因此接口省略这些计数。排查旧地址时同时核对 `max-ttl-cap` 和 `stale-window-secs`。TUN 返回的过期地址 TTL 为 0。

### MASQUE 代理出站

`masque` 和 `connect-udp` 只转发 UDP。显式配置 `alpn` 时只选一个值。`h3` 需要启用 `quic` 特性，`h2` 和 `h3` 都要求对端在首个 SETTINGS 中声明支持扩展 CONNECT。检查证书名称、信任链、响应状态和 `Capsule-Protocol`，不应跳过证书校验。未协商 HTTP/3 数据报时，客户端经请求流传送 Capsule。

`connect-ip` 支持 TCP 和 UDP，只接受 `h2` 或 `http/1.1`。若 TLS 成功后仍然超时，检查代理是否在 `/.well-known/masque/ip/*/*/` 返回了同族的地址分配与路由通告。若只有一个传输协议能用，检查通告的 IP 协议号。TCP 为 6，UDP 为 17，0 表示全部协议。代理收回当前地址时，该地址族的连接会断开。

CONNECT-IP 返回 401 时，确认服务端接受 `Authorization` 中的 Basic 凭据。作为 `relay` 首跳时，第二跳须填写单播 IP。出现 `outside advertised routes` 时，检查该 IP 所在区间是否允许 TCP。路由撤销后，已有 UDP 关联仍绑定原来的目标地址，内核会拒绝向已撤销的地址发送数据。

若短包成功但长包报错，先检查对端通告的上限。当前首条 HTTP/3 请求通过原生数据报最多承载 1,150 字节 UDP 载荷，超限包失败后可以继续复用原会话。可设置 `CORDUIT_MASQUE_GO` 指向 masque-go v0.7.0 的 `cmd/proxy` 可执行文件，运行 `cargo test --locked --features quic --lib reference_server_masque -- --ignored --test-threads=1`，复核证书拒绝、载荷边界和换钥后的连续收发。

### DNSSEC、MASQUE DNS 上游与缓存恢复

- 启用 DNSSEC 后收到 `SERVFAIL` 时，核对系统时间、信任锚及上游对 DO、CD、DNSKEY 和 DS 查询的支持。域名上游需有独立的 IP 引导地址。先通过独立监听器检查签名，TUN 合成地址应答会清除 AD。
- RecurseX 的 `masque://` DNS 上游要求代理和目标均使用 IP 字面量。核对 `#` 后的 TLS 身份、证书链、代理是否支持 HTTP/1.1 CONNECT-UDP Upgrade 及目标 UDP 端口。仅提供 HTTP/3 的代理无法完成这条路径。
- `persist_dns_cache` 返回 0 时，先确认是否只命中了静态映射或独立监听器。写入失败时检查目录所有者、权限和空间。重启后未命中时，核对 TTL、`frame-limit` 及上下两次的解析策略。损坏文件将按冷缓存处理。
- `strict-route` 启动失败时，分别检查指定接口的 IPv4 与 IPv6 默认路由。单栈网络应关闭严格路由。停用失败时保留进程并重试 `disable_tun_mode`，以便清理尚未撤销的路由。

### VMess 握手后立即断开

核对订阅中的 `alterId` 与服务端启用的握手版本。Corduit 在 `alterId > 0` 时选择旧版 VMess 握手，`alterId = 0` 时使用 AEAD。版本不兼容时，对端可能在应用数据到达前关闭连接。旧版模式会记录 `using the pre-AEAD handshake`，可据此确认导入值。[传输配置](Configuration.md#vlessvmess-和-trojan-传输)

## FFI

`corduit_call` 返回非零 `code` 时，从 `data` 读取诊断文本，核对方法名、参数类型和引擎状态。复制结果后，使用 `corduit_string_free` 或 `corduit_binary_free` 释放各自的原始响应。[C ABI 内存管理](FFI-API.md)

## 日志

调用 `set_log_level("debug")` 或设置 `RUST_LOG=debug,corduit=debug` 可启用调试日志。缓冲区最多保留 5,000 条记录，时间戳采用 UTC。通过 `get_logs` 读取近期日志。

## 缺陷报告

报告包括 `get_version` 与 `get_build_info` 输出、脱敏后的近期日志、`test_config` 诊断及复现步骤。[GitHub Issues](https://github.com/blueokanna/Corduit/issues)
