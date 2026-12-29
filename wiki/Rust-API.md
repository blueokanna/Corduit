# Rust API

`corduit::api` 提供同步引擎接口，无需异步运行时。网络调用受套接字超时约束。Unix 与 Windows 上的普通 TCP 转发及 VLESS UDP 回包按组调度。

`engine::Config` 提供 `import_json`、`import_yaml`、`import_toml`、`import_binary` 和 `import_file`。这些离线入口返回 `ImportedConfig`，保留引擎配置和两类订阅声明。`validate()` 可重新检查修改后的配置，不拉取订阅或读取 Geo 文件。`to_yaml()` 和 `to_binary()` 导出经过校验的原生配置，包含凭据。`.rbin` 文件未加密。启动与重载还会检查所引用的 Geo 资源。详见[配置](Configuration.md)。

> `api::init_app()`（幂等）安装日志订阅器；`start_proxy_*` / `initialize_corduit` 内部会自动处理。

## 配置文件与生命周期

```rust,no_run
use corduit::api;

fn main() -> Result<(), String> {
    api::start_proxy_from_file("config.yaml".into())?;
    let result = api::reload_config_from_file("updated.yaml".into());
    let stopped = api::stop_proxy();
    result.and(stopped)
}
```

内存中的 JSON 或 YAML 使用 `start_proxy_from_yaml` 和 `reload_config_from_yaml`。TOML 使用 `start_proxy_from_toml` 和 `reload_config_from_toml`。文件入口还支持 `.rbin`。单份输入上限为 16 MiB，重载时需传入完整配置。

### 诊断连接失败

Rust 宿主可从 `engine::Error` 的 `code()` 读取错误类别，通过 `std::error::Error::source()` 访问底层错误。监听器绑定和带上下文的网络拨号错误保留原始 I/O 原因。`error.io_cause()` 返回第一个 `std::io::Error`，可检查 `kind()` 和 `raw_os_error()`。对端明确拒绝 SOCKS5 请求时，`engine::outbound::Socks5Failure::from_error(&error)` 返回带 `status()` 的结构化错误。未知回复码按 RFC 1928 的一般失败处理。进程接口的 `CorduitError` 保留原有字符串格式，宿主需要原始错误链时应直接使用 `engine` 接口。不要把未经处理的错误链或配置内容发送到控制面。

### 嵌入多个引擎

`Corduit::new(config)` 默认创建独立实例，不再发布进程级 DNS，也不会继承进程中的订阅声明。导入文件时，将完整的 `ImportedConfig` 传给 `Corduit::from_profile(profile)`。`reload(config)` 保留当前订阅声明，`reload_profile(profile)` 同时替换配置和订阅。新入站绑定失败时，拨号策略和路由表保持原值。

| 宿主操作 | 独立实例入口 |
| --- | --- |
| 解析域名或建立 TCP 连接 | `engine.dial_context()` 返回的句柄跟随成功的重载。停机期间新请求返回 `NotConnected`，包括直拨 IP |
| 查询 DNS 统计或保存缓存 | `engine.dns_resolver()` 返回当前解析器的 `Arc`，重载后应重新获取 |
| 列出连接、按 ID 关闭连接、读取分流计数 | `engine.connection_tracker()` |
| 切换路由模式 | `engine.proxy_manager().router().set_runtime_proxy_mode(mode)` |

每个实例应使用独立的监听地址、订阅缓存文件和 DNS 持久化目录。`stop()` 关闭本实例的服务并释放解析器写入权。再次 `start()` 时，只有入站端口绑定和订阅调度器启动都成功，原有拨号句柄才恢复可用。停机前如需检查保存结果，调用 `EngineResolver::persist_cache()`。

嵌入应用应通过 `Corduit::reload` 或 `Corduit::reload_profile` 更新完整实例。自行把独立的 `ProxyManager` 接入 REST 面板时，面板只更新管理器持有的路由、出站、入站和拨号策略。外层 `Corduit::config()` 快照和客户端 DNS 监听器仍保留原设置。进程默认面板通过运行时回调更新完整实例。

日志、宿主 VPN 回调、物理出口和系统路由仍由进程管理，多个实例不能各自接管同一条系统路由。

旧代码若通过 `engine_resolver::resolver()`、`global_tracker()` 或进程级模式开关管理引擎，请将构造入口改为 `Corduit::new_process_default(config)`，并保持单一所有者。`corduit::api`、RPC 和 C ABI 继续管理进程默认实例。

### DNS 查询

[主模块](../src/dns/mod.rs) 的路径是 `corduit::dns`。`corduit::engine::dns` 直接重导出该模块。通过任一路径调用 `engine_resolver::resolver()` 都会取得当前进程注册的同一个解析器，未配置时返回 `None`。

`EngineResolver::resolve(host, port)` 保留端口，网络查询按 IPv4、IPv6 的顺序返回去重后的地址。单族成功即可使用，两族都失败时返回 A 查询错误。`resolve_ips(host, want_v6)` 只查指定地址族，可用 `negative_dns_answer()` 区分 NODATA 和 NXDOMAIN。地址查询接受一个结尾根点，空字符串、根域及含空标签的名称返回 `InvalidInput`。

## ArcadiaPlus

仍依赖 Corduit `0.4.5` 的宿主需要切换到包含以下接口的构建，重新链接应用与扩展，并使用同一版本的 [C 头文件](../include/corduit_vpn.h)。ArcadiaPlus 的发布包需单独集成和验收。

1. 将完整订阅交给 `Config::import_yaml` 或 `Config::import_json`。保留原文和两类 provider 声明，展示导入错误的字段位置。用户修改映射后重新校验。不要预先删除节点、跳过未知规则或替换出站。自定义分类映射见[规则说明](Rules.md#geosite-providers)。
2. 配置 Geo 资源后调用 `api::start_proxy_from_yaml`。确认环回 SOCKS5 或 mixed 入站可用，端口和认证与宿主设置一致。切换配置使用 `api::reload_config_from_yaml`，仅在成功后切换界面中的活动配置。变更入站、认证、IPv6 策略或客户端 DNS 映射前先停用 TUN。
3. Linux 原生接管需要可用的 `/dev/net/tun`、`iproute2` 和网络管理权限。macOS 原生接管使用 `utun`，需要配置接口和系统路由的权限。调用 `api::enable_tun_mode_with_mode`，参数为 `global`、`rule` 或 `direct`。检查调用结果、`TunStatus.enabled` 和 `TunStatus.error`。接管失败时保留诊断，不能把普通系统代理标记为全局 TUN。
4. 宿主监测默认路由和网络切换。切换时调用 `api::disable_tun_mode`，确认已停用且没有清理错误，再按新网络重新启用。退出前先撤销接管，再调用 `api::stop_proxy`。若清理失败，保留运行时并重试撤销，避免丢失待清理的路由记录。

桌面进程可在配置中设置 `tun.enable: true`，直接调用 `start_proxy_from_*`，或先调用 `initialize_corduit` 再调用 `start_corduit`。接管采用 `general.mode`，失败时尝试撤销路由并停止入站。`tun.enable` 发生变化时必须重新启动。手动调用 `enable_tun_mode_with_mode` 时仍需检查 `TunStatus.error`。低层 `engine::Corduit::start()` 只启动引擎服务。

### Apple Packet Tunnel

[Swift 扩展与签名流程](Apple-Packet-Tunnel.md) 配套使用 [C 头文件](../include/corduit_vpn.h)。扩展进程调用 `corduit_init()` 后，将 Keychain 中读取的 YAML 或 JSON 字节传给 `corduit_packet_flow_start_proxy`。该入口在内存中关闭桌面自动接管，保留 DNS 策略。路由、排除前缀和 MTU 由宿主配置。

iOS 需要签名的 `NEPacketTunnelProvider` 扩展、匹配的 Network Extension entitlement 和用户授权。应用壳负责管理 VPN 配置。扩展进程负责启动本地入站，通过 `setTunnelNetworkSettings` 配置双栈地址、路由、DNS、MTU 与出站豁免，并持续驱动 `NEPacketTunnelFlow`。macOS 采用扩展时也走这条路径，避免同时启用原生路由接管。

- 系统设置生效且 SOCKS5 入站就绪后调用 `corduit_packet_flow_start(mode, mtu)`。返回值为会话 ID，零表示失败。`0` 沿用配置，全局、直连、规则的模式值依次为 `1`、`2`、`3`。MTU 至少为 1280，建议与宿主统一为 1400。
- `readPackets` 每次回调后继续安排读取。逐包调用 `corduit_packet_flow_submit`，传入完整 IP 报文，不带 utun 四字节前缀。返回 `1` 表示已接收，`0` 表示队列已满，`-1` 表示无效报文或会话。限制重试队列并记录丢包。
- 在独立串行队列调用 `corduit_packet_flow_read`，缓冲区至少 65,535 字节，单次等待上限为 1,000 ms。正值为长度，按版本字段选择 `AF_INET` 或 `AF_INET6` 后交给 `writePackets`。零表示超时，负值需检查会话和调用参数。
- 先停止提交，再调用 `corduit_packet_flow_stop(id)`。成功返回 `0`，过期 ID 返回 `-1`，不会终止新会话。等待读循环退出再释放缓冲区和引擎。旧回调不得复用下一次会话 ID。设备验收应包含 Wi-Fi 与蜂窝切换、休眠恢复、IPv6 单栈、DNS 故障及撤销 VPN 授权。

## CorduitConfig 接口

`initialize_corduit`、`reload_corduit` 与 `test_config` 解析 `CorduitConfig` JSON，拒绝重复键和未知订阅字段。`test_config` 构建代理管理器，可能读取订阅文件或访问网络。离线校验请使用 `Config::import_*`。

```rust,no_run
// 初始化引擎（不启动）
api::initialize_corduit(config_json.to_string())?;

// 启动 / 停止 / 重载
api::start_corduit()?;
api::reload_corduit(new_config_json.to_string())?;
api::stop_corduit()?;

// 状态
let status = api::get_corduit_status()?;   // ProxyStatus
println!("running={} inbounds={}", status.running, status.inbound_count);

// 校验配置（不启动）
let ok = api::test_config(config_json.to_string())?;

// 系统信息
let info = api::get_system_info()?;
let version = api::get_version();
```

在 Windows 上，`get_system_info()` 使用系统 API 采样。超过 64 个逻辑处理器时，CPU 使用率仅覆盖调用线程的主处理器组。物理核心与逻辑线程数仍按整机统计。

## 流量与连接

```rust,no_run
// 流量统计
let stats = api::get_traffic_stats()?;          // TrafficStats
let dto = api::get_traffic_stats_dto()?;        // TrafficStatsDto

// 连接列表
let conns = api::get_connections()?;            // Vec<ConnectionInfo>
let active = api::get_active_connections()?;    // Vec<ActiveConnection>

// 关闭连接
api::close_connection(id.clone())?;
let closed = api::close_active_connection(id)?; // bool
api::close_all_connections()?;

// 连接统计 (upload, download, upload_speed, download_speed)
let (up, down, ups, downs) = api::get_connection_stats()?;
```

## 代理与分组

```rust,no_run
// 代理列表
let proxies = api::get_proxies()?;              // Vec<ProxyInfoDto>

// 分组
let groups = api::get_proxy_groups()?;          // Vec<ProxyGroupDto>
api::select_proxy("auto".to_string(), "ss-jp".to_string())?;

// 组内选择
let ok = api::select_proxy_in_group("auto".to_string(), "DIRECT".to_string())?;
let selected = api::get_selected_proxy_in_group("auto".to_string())?; // Option<String>
```

## 测速

### 分别测量直连与指定出站

`api::measure_speed` 是阻塞调用。直连传 `None`，引擎未启动也能运行。代理测速先从已初始化的引擎调用 `api::speed_proxy_tags()` 取得候选名称，再传入用户选择的标签。策略组在拨号时重新选择成员，选到 `DIRECT` 或无法建立 TCP 隧道会返回错误。以下函数供宿主工作线程调用。

```rust,no_run
use corduit::{api, common::CancellationToken, engine::speed::Measurement};

pub fn measure_direct(cancel: &CancellationToken) -> Result<Measurement, String> {
    api::measure_speed(None, cancel)
}

pub fn measure_proxy(tag: &str, cancel: &CancellationToken) -> Result<Measurement, String> {
    api::measure_speed(Some(tag), cancel)
}

pub fn proxy_choices() -> Result<Vec<String>, String> {
    api::speed_proxy_tags()
}
```

宿主为每次调用创建 `CancellationToken::new()`，保留副本供停止按钮调用 `cancel()`。同一进程同时只允许一项测速。每次通过同一条 TLS 连接向 `speed.cloudflare.com` 查询出口、下载 8 MiB、上传 2 MiB，总预算为 45 秒。`latency_ms` 记录元数据请求耗时。`ip`、`isp`、`city` 描述实际出口，`server_operator`、`server_city`、`colo` 描述测量节点。可选字段缺失时保留空值，失败时不推算速率。详见[选线与实测](Paths-and-Mesh.zh-CN.md)和[鉴权 RPC](RPC-API.md)。

### 连通性与延迟

`test_tcp_connectivity` 使用当前 DNS 策略和双栈拨号器，接受 `::1` 与 `[::1]` 两种写法。`test_shadowsocks_latency` 使用正式出站实现，计时覆盖建连、握手和收到 HTTP 最终状态行，200–399 为成功。`test_proxy_latency` 经本机 HTTP 或混合入站发起请求，参数中的地址和端口用于标记结果。测量特定出站应调用 `test_outbound_latency`。

```rust,no_run
// 单点 TCP / 代理测速
let r = api::test_proxy_latency("1.2.3.4".into(), 8388, 3000)?;
println!("latency={:?} ok={}", r.latency_ms, r.success);

let r = api::test_outbound_latency("ss-jp".into(), 3000)?;
let r = api::test_tcp_connectivity("example.com".into(), 443, 3000)?;
let r = api::test_shadowsocks_latency("1.2.3.4".into(), 8388, "pass".into(), "aes-256-gcm".into(), 3000)?;

// 批量（走 DTO 版本更省事）
let all = api::test_all_proxies_latency("http://www.gstatic.com/generate_204".into(), 3000)?;
let batch = api::test_proxies_latency(vec![("a.com".into(), 443), ("b.com".into(), 80)], 3000)?;
```

## 规则与 DNS 查询

`api::persist_dns_cache()` 与 `EngineResolver::persist_cache()` 同步保存主解析器与独立回退解析器的缓存，返回已保存的条目总数。未配置持久化或保存失败时返回错误。已配置但尚未初始化时返回 0，不会触发查询。独立 DNS 监听器持有自己的维护线程。

```rust,no_run
let rules = api::get_rules()?;                  // Vec<RuleDto>
let dns = api::get_dns_config()?;               // DnsConfigDto
let stats = api::get_dns_stats();               // DnsStatsDto
if let Some(primary) = stats.primary {
    println!("queries={} hits={}", primary.queries, primary.cache_hits);
}

api::set_proxy_mode(3)?;                        // 1=global 2=direct 3=rule
let mode = api::get_proxy_mode()?;
```

## 日志

```rust,no_run
// 最近 N 条日志（缺省 100；环形缓冲区上限 5000 条）
let logs = api::get_logs(Some(100))?;            // Vec<String>
```

## Linux/Android 透明 TCP 入站

Linux 或 Android 主机可以使用配置中的 `redir` 或 `tproxy` 入站。透明 UDP 需要在 `tproxy` 配置中显式设置 `udp: true`，与 TCP 共用端口。`endpoint_capabilities` 在这两个平台上报告 `Association`，运行前仍须检查内核权限和策略路由。

动态接口保留 TCP 行为。先启动引擎，再调用 `api::start_root_transparent_proxy()` 或 `api::start_root_tproxy_proxy()`，返回值为实际监听端口。`redir` 读取 `SO_ORIGINAL_DST`，`tproxy` 通过 `IP_TRANSPARENT` 与 `getsockname` 保留目标地址。宿主负责 Netfilter、策略路由、包标记和进程权限。停止时调用 `api::stop_root_transparent_proxy()`。

宿主必须保证转发规则、策略路由和出口保护不会把 Corduit 自身的出站连接重新捕获。UDP 透明拦截、eBPF、AF_XDP 和内核 TLS 卸载不由这些 API 宣称或启用。

## 直接使用引擎（不经过 api 层）

```rust,no_run
use corduit::engine::{Config, Corduit};

fn main() -> corduit::engine::Result<()> {
    let initial = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,REJECT']")?;
    for endpoint in initial.config.endpoint_capabilities() {
        println!("{endpoint:?}");
    }
    let mut engine = Corduit::from_profile(initial)?;
    engine.start()?;
    let replacement = Config::import_yaml(
        "mixed-port: 17890\nrules: ['DOMAIN,localhost,DIRECT','MATCH,REJECT']",
    )?;
    engine.reload_profile(replacement)?;
    engine.stop()?;
    Ok(())
}
```

`Corduit::new` 同步校验配置并构建路由表和出站注册表。`start()` 启动监听、策略组探测和订阅刷新。`stop()` 关闭监听并取消后续调度。已经发出的网络请求可能在返回或超时后才结束。

`Config::endpoint_capabilities()` 先列出入站，再列出出站，索引在两张表中各自从零开始。记录只包含方向、协议、版本、缺失的编译特性、TCP 能力及 UDP 回包方式。`Association` 支持独立回包，`SingleReply` 每次提交最多接收一次，`SelectedMember` 取决于当前成员，`Unsupported` 表示此路径不转发 UDP。离线报告无法验证服务器凭据及网络可达性。

回包能力描述 `udp_submit` 的行为。VMess 启用 UDP 时报告 `Association`。同一客户端应复用一个 `UdpReplySink`，不同客户端应分别创建接收端。对同一目标的连续提交可复用映射并接收多份回复。阻塞接口 `relay_udp_packet` 每次最多返回一份回复，VMess 为每次阻塞交换独立建流。

[OutboundProxy](../src/engine/outbound.rs) 的 `try_udp_submit` 仅尝试复用已建立的映射。该方法不解析域名、不拨号，也不等待套接字就绪。默认实现返回 `Ok(false)`。调用方应按下表处理结果。

| 返回值 | 本次请求的处理方式 |
| --- | --- |
| `Ok(true)` | 已提交，保留接收端等待回包。发送成功不能证明目标已收到数据 |
| `Ok(false)` | 确认尚未提交，可在工作线程调用 `udp_submit` |
| `Err(error)` | 终止本次提交，保留错误信息，不重放数据报 |

Hysteria2 报告 `NegotiatedAssociation`。服务端允许 UDP 且双方已协商 QUIC DATAGRAM 时，`udp_submit` 可接收多次应答。`udp: false` 时报告 `Unsupported`。旧的 `NegotiatedSingleReply` 变体保留，穷举匹配 `UdpDelivery` 的调用方需处理新增变体。

## 并发注意

- 为进程级接口指定一个生命周期管理者，串行处理启动、重载、停止及隧道切换。
- 测速、远程下载等操作使用独立工作线程。避免在持有宿主锁时调用可能回调宿主的接口。
- 独立实例应分别分配监听端口和缓存目录。系统路由、进程日志与平台 VPN 仍需统一管理。
