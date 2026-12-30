# 配置参考

[文档首页](Home.md) · [English profile guide](Profile-Workflows.md) · [协议与转发](Transports.zh-CN.md)

配置文件支持 JSON、单文档 YAML、TOML 和 RustBinary。四种格式共用一套离线校验逻辑，每份配置上限为 16 MiB。`.json`、`.toml` 和 `.rbin` 按扩展名选择解码器，其他文件按 JSON 或 YAML 文本识别。原生配置和 Clash 风格配置分别使用下列字段，同一份配置不能混用两套结构。

| 内容 | Corduit 原生配置 | Clash 风格配置 |
|---|---|---|
| 监听与全局参数 | `general`、`inbounds` | 顶层 `port`、`socks-port`、`mixed-port`、`mode` 等 |
| 节点与组 | `outbounds`，以 `tag` 标识 | `proxies`、`proxy-groups`，以 `name` 标识 |
| 订阅和规则集 | `proxy_providers`、`rule_providers` 数组 | `proxy-providers`、`rule-providers` 命名映射 |
| 自定义路由 | `rules` 对象数组 | `rules` 字符串数组，保留顺序、嵌套条件与 `no-resolve` |

Clash 配置未指定端口时，默认在 `127.0.0.1:7890` 启动混合监听。显式指定端口 `0` 可关闭相应监听。开放局域网访问需要明确指定监听端口。桌面进程 API 在启动阶段读取 [`tun.enable`](#tun)。离线导入不会打开设备、改动路由或创建缓存目录。

`Config::import_file`、`import_json`、`import_yaml`、`import_toml` 和 `import_binary` 返回 `ImportedConfig`，其中 `config`、`proxy_providers`、`rule_providers` 分别保存引擎配置与两类订阅声明。离线导入不启动监听器、不拉取订阅、不读取 Geo 文件。修改导入结果后可调用 `ImportedConfig::validate()`，它使用本次导入的订阅声明。`Config::validate()` 只检查独立配置，不读取进程默认订阅表。

`to_binary()` 和 `to_yaml()` 校验后导出完整原生配置。两者均含明文凭据。YAML 输出会通过重新解析检查语义，必要时改用带引号的流式写法。原文的注释、锚点和排版不会保留。

TOML 表路径、点分键和嵌套容器合计最多 48 层，结构计数上限为 524,288，赋值时累计复制的表头路径预算为 64 MiB。内联表中的点分路径请改写为普通表头。字面键名中的点需加引号，例如 `hosts = { "a.b" = "::1" }`。RustBinary 限制嵌套深度为 48，集合及值计数上限为 524,288，拒绝重复键、截断输入和尾随字节。

导入器校验节点选项、策略组成员、订阅声明、规则类型及目标引用。未知设置和不可用的协议会使整份配置失败，错误包含字段路径，例如 `proxy-groups[0].proxies[1]`。逻辑规则最多嵌套 8 层，策略组最多嵌套 32 层。`parse_clash_rule` 可以独立解析单条规则，目标和订阅引用需在完整配置中检查。自定义分类的资源要求见 [Geo 数据库](Rules.md#23-geo-数据库geosite--geoip--mmdb)。

NextJson 原生解码 JSON、TOML 和 YAML。JSON 与 YAML 均按转义还原后的键名判重，`"tag"` 和 `"t\u0061g"` 冲突。YAML 限制为 48 层和 524,288 个解析事件，拒绝多文档、非标量键、递归引用、标签和无法保真还原的折叠文本。数字形式的密码、短 ID 和 HTTP 头值应加引号。自动识别入口将首键带双引号的花括号映射按 JSON 解码。含 YAML 特有语法时可改用块式 YAML 或显式调用 `Config::import_yaml`。

可用 `&name` 定义锚点，并用 `*name` 引用已完成的值。`<<` 仅接受单个映射别名，按顶层键浅合并。显式字段无论写在合并键之前还是之后都优先，嵌套对象整体替换。保留锚点和展开别名共享额外的 524,288 个节点及 16 MiB 文本预算。展开后逐项执行相同的协议与引用校验。自定义域名分类见 [geosite-providers](Rules.md#geosite-providers)。

## 原生配置

下列配置引用 `GEOIP,CN`，启动前需要配置可用的 `geoip.dat` 或 `Country.mmdb`。

```json
{
  "general": {
    "mixed_port": 7890,
    "allow_lan": false,
    "bind_address": "127.0.0.1",
    "mode": "rule",
    "log_level": "info",
    "ipv6": false,
    "tcp_concurrent": true,
    "tcp_idle_timeout_secs": 120,
    "udp_idle_timeout_secs": 90
  },
  "dns": {
    "enable": true,
    "listen": "127.0.0.1:53",
    "nameservers": ["https://dns.google/dns-query", "8.8.8.8"],
    "fallback": ["8.8.4.4"],
    "enhanced_mode": "fake-ip"
  },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "port": 7890 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" },
    {
      "type": "shadowsocks",
      "tag": "ss-jp",
      "server": "1.2.3.4",
      "port": 8388,
      "password": "secret",
      "cipher": "aes-256-gcm"
    },
    {
      "type": "selector",
      "tag": "PROXY",
      "outbounds": ["DIRECT", "ss-jp"]
    }
  ],
  "rules": [
    { "type": "domain-suffix", "payload": "google.com", "outbound": "ss-jp" },
    { "type": "geoip", "payload": "cn", "outbound": "DIRECT" },
    { "type": "match", "payload": "", "outbound": "ss-jp" }
  ],
  "rule_providers": [],
  "proxy_providers": []
}
```

> 原生策略组使用 `outbounds` 指定静态成员，用 `use` 引用节点订阅。至少一项须包含有效成员。两项均接受字符串数组，也兼容编码为 JSON 字符串的数组。Clash 风格组的 `proxies` 和 `use` 必须使用实际数组。订阅展开时保留显式成员的顺序，再追加尚未列出的订阅成员。

## general（通用）

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `socks_port` | u16? | — | SOCKS5 监听端口 |
| `mixed_port` | u16? | — | HTTP+SOCKS5 混合端口（也是 TUN 捕获流量交给本地入站时优先使用的端口） |
| `authentication` | 数组 | — | `[{username,password}]` 入站认证 |
| `allow_lan` | bool | `false` | 是否允许局域网访问 |
| `bind_address` | string | `127.0.0.1` | 入站绑定地址 |
| `mode` | string | `rule` | `rule` / `global` / `direct`，详见[三种路由模式](Rules.md#1-三种模式) |
| `log_level` | string | `info` | `silent`、`error`、`warning`（或 `warn`）、`info`、`debug`。运行中可通过 `set_log_level` 调整。以 `silent` 启动时不安装日志订阅器，动态调整会返回错误 |
| `ipv6` | bool | `false` | 启用 IPv6 |
| `tcp_concurrent` | bool | `false` | 沿用首选地址族，交错尝试 IPv4 和 IPv6，最多同时连接 4 个地址。Windows 和 Unix 由拨号线程统一等待并关闭落选套接字。后续地址和 DNS 解析共用本次连接时限 |
| `tcp_idle_timeout_secs` | u32 | `90` | TCP 双向中继连续无有效载荷写入时的超时，范围 1–86400 秒 |
| `udp_idle_timeout_secs` | u32 | `90` | 原生 UDP 入站、DIRECT、UDP-over-TCP 及使用通用预算的出站会话的空闲时限，范围 1–86400 秒 |
| `external_controller` | string? | — | 外部控制器地址 |
| `external_ui` | string? | — | 当前构建不提供静态面板文件，严格导入拒绝此设置 |
| `secret` | string? | — | 设置 `external_controller` 时必填，包括回环地址 |

Clash 风格配置在顶层使用 `tcp-idle-timeout-secs` 和 `udp-idle-timeout-secs`。新建中继和会话在建立时取得空闲时限。SOCKS5 UDP 控制连接有自己的 300 秒空闲时限，QUIC 传输按双方通告协商。[控制面鉴权](RPC-API.md#外部控制器)

## sniffer

Clash 使用顶层 `sniffer`。原生配置和宿主 JSON 使用 `general.sniffer`。同一项只能声明一次。以下配置允许按端口观察协议，保留原连接目标。

```yaml
sniffer:
  strategy: on
  force-dns-mapping: false
  parse-pure-ip: true
  skip-domain: ['+.private.example']
  skip-src-address: ['192.0.2.0/24', '2001:db8:1::/48']
  skip-dst-address: ['203.0.113.8']
  sniff:
    HTTP: {ports: [80, '8080-8880'], override-destination: false}
    TLS:  {ports: [443, 8443], override-destination: false}
    QUIC: {ports: [443, 8443], override-destination: false}
```

省略整个配置时，内核按规则需要观察 TCP 和数据报协议。显式配置 `sniffer` 后，`strategy` 可选 `auto`、`on`、`off`，也可单独使用布尔值 `enable`。两者均省略时启用。省略 `sniff` 时使用表中三个协议和端口，显式列出协议时只处理所列协议。端口范围为 1–65535，每个协议最多 256 个区间。

`override-destination` 默认为 `false`，协议级设置优先。原始域名优先，`force-domain` 命中或 `force-dns-mapping` 作用于已映射连接时，允许按对应协议设置改写目标。`skip-domain` 优先。关闭 `parse-pure-ip` 可跳过没有映射的纯 IP 目标。改写仍受原目标拒绝规则、局域网保护和监听器授权约束。

`skip-src-address` 和 `skip-dst-address` 各接受最多 256 个 IPv4、IPv6 地址或 CIDR。地址排除优先于强制嗅探，也适用于过期 Fake-IP 的 TCP 域名恢复。TUN 使用原始流量的源和目的地址，包含客户端实际访问的合成地址。代理请求只给出域名时，内核不会为匹配目的网段额外查询 DNS。这些设置控制路由嗅探，HTTP 模块和 TLS 检查有独立的授权范围。

TCP 最多等候 150 毫秒，读取至多 16 KiB 的 HTTP 请求头或 TLS ClientHello。QUIC v1/v2 使用通过校验的 Initial 数据重组 ClientHello，每个未完成握手暂存至多 3 秒、24 个数据报、32 KiB，全进程最多 256 个。缺少可用 SNI 时不会据此改写目标。协议嗅探无需安装根证书。

## tun

Clash 配置使用顶层 `tun`。原生配置可使用顶层 `tun` 或 `general.tun`，两者同时出现会使导入失败。字段接受连字符或下划线写法，同一字段只能出现一次。[完整桌面配置](../README.zh-CN.md#桌面流量接管与-dns)采用规则模式和双栈出口。

| 字段 | 默认值 | 行为 |
|---|---|---|
| `enable` | `false` | `start_proxy_from_*` 或 `start_corduit` 启动本地入站后启用桌面接管。修改此项需重启。单独调用 `engine::Corduit::start()` 只启动引擎服务 |
| `stack` | `solidtcp` | 当前仅实现 SolidTCP。`system`、`gvisor`、`mixed` 和 `mips` 会触发配置错误 |
| `device` | 平台默认 | Linux 默认 `corduit0`，Windows 默认 `Corduit`。macOS 由系统分配，也可指定 `utun` 或 `utun` 加十进制编号 |
| `mtu` | `1400` | 1280–65535 字节，平台还可进一步限制。宿主 VPN 的 MTU 需与内核一致 |
| `auto-route` | `true` | 关闭时仍保护出站套接字，路由由宿主管理。此时不能启用严格路由或配置排除前缀 |
| `strict-route` | `false` | 启动时要求 IPv4 和 IPv6 均有可用物理默认出口。该检查不提供断网时的系统级流量阻断 |
| `auto-detect-interface` | `true` | 自动选取物理出口。关闭后必须指定 `interface` |
| `interface` | 未指定 | 限定物理出口，不能与 `device` 相同 |
| `route-exclude-address` | `[]` | 最多 1024 个网络地址对齐的 IPv4 或 IPv6 CIDR。内置排除段保留系统路由，其他排除项按物理出口处理 |
| `dns-mode` | `auto` | 决定本地 DNS 应答策略，与独立监听器开关无关 |
| `dns-hijack` | `[]` | 最多 256 个目标。`any:53` 同时匹配 TCP 与 UDP，也可指定 `udp://192.0.2.53:53` 或 `tcp://[2001:db8::53]:5353` |

`auto` 在普通模式拦截 UDP 53，在 Fake-IP 模式拦截 TCP 与 UDP 53。`native` 和 `hijack` 默认拦截 TCP 与 UDP 53。显式选择器替换默认匹配范围，`disabled` 关闭拦截。`native` 始终返回真实地址，`hijack` 遵循 `dns.enhanced-mode`。需要真实记录的 IN 查询沿用配置的分域和出站策略。Fake-IP 模式下，无法交给解析器的非地址查询返回 `SERVFAIL`。只有普通模式的 `auto` 在未配置解析器时保留普通 UDP 转发。TUN 将问题交给解析器前清除客户端 ECS，合成地址应答清除 AD 位。

拦截器每次接收一条问题，查询长度上限为 4096 字节。TCP 支持分段及流水线，最多 16 条连接，空闲超时为 15 秒。修改已生效的设备、路由、拦截策略或入站凭据前需停用 TUN。Android、HarmonyOS 和 [Apple Packet Tunnel](Apple-Packet-Tunnel.md) 由宿主安装系统路由，桌面设备名、排除路由和出口接口应从共享配置中移除。

### 仅使用 TUN

桌面宿主可以关闭系统代理开关，用 `tun.enable: true` 和 `tun.auto-route: true` 接管流量。保留一个可经回环访问的 SOCKS5 或混合入站，例如 `socks-port: 17890`，供 SolidTCP 转发数据。Corduit 管理虚拟网卡、路由和 TUN DNS。`profile_system_proxy` 返回供宿主使用的系统代理例外规则。[宿主集成](Profile-Workflows.zh-CN.md#模块规则与本地副本)

### LocalSend 与 Tailscale

Windows、macOS 和 Linux 自动接管保留现有局域网与 Tailscale 路由。默认排除 `0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/3`、`fc00::/7`、`fe80::/10` 和 `ff00::/8`。IPv6 回环仍由系统处理。Linux UID 标记接管也将这些目标交回系统路由。

LocalSend 默认通过 `224.0.0.167:53317/UDP` 发现设备，并在局域网地址间用 TCP 53317 传输。若 Windows 将发现组播选到 Wintun，Corduit 为该组播地址恢复原接口的路由，并清理 Wintun 上该地址的旧目标缓存。停机时移除本次添加的路由。宿主 Tailscale 保留 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48` 的路由，后者与 Corduit 的 TUN 地址分开。Corduit 内置的 `tailscale` 节点可用于显式代理规则。[LocalSend 协议](https://github.com/localsend/protocol) · [组网出站](#ikev2anyconnectglobalprotectsstptailscale-与-easytier)

`auto-route: false` 及 Android、HarmonyOS 的宿主 VPN 由调用方配置路由。宿主可使用系统排除路由，或将捕获范围拆成避开上述网段的前缀。随附的 Apple 宿主配置已添加这些例外。开启自动接管或 Linux UID 标记时，Fake-IP 地址池需避开排除路由，默认池为 `198.18.0.0/16`。

进入 TUN 的 UDP 报文若源地址或目的地址为组播、未指定地址、受限广播或已知定向广播，协议栈会在 DNS 和 SOCKS5 处理前丢弃，避免发现报文循环进入代理。IPv4 映射地址按 IPv4 检查。Fake-IP 地址池和 TUN 网卡各按自己的前缀排除定向广播，`/31` 和 `/32` 的网卡没有定向广播。例如 `198.18.0.0/22` 的广播是 `198.18.3.255`，`198.18.1.255` 仍可作为主机使用，除非它也是实际网卡的广播地址。[过滤与租约测试](../src/netstack/solidtcp/dns.rs)

## dns（DNS）

[RecurseX 0.2.7](https://crates.io/crates/recurse-x/0.2.7) 负责引擎解析、客户端监听、物理 DNS 快照和 TUN DNS 报文编解码。各解析器独立维护缓存。SolidTCP 管理 Fake-IP 租约、地址反查和客户端应答策略。`dns.enable` 控制独立监听器，关闭它仍可为引擎配置上游。

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enable` | bool | `false` | 启动面向客户端的 DNS 监听器（UDP + TCP 同一地址） |
| `ipv6` | bool | `true` | 关闭时仅查询 A，AAAA 请求返回空应答。上游及显式连接仍可使用 IPv6 地址。TUN 还受 `general.ipv6` 约束 |
| `concurrent_encrypted_dns` | bool | `false` | 对最多 16 个加密主上游并发查询。未启用跟随出站模式时要求 `DIRECT` 是直连出站。与回退列表、显式代理组及本地 DNSSEC 校验互斥 |
| `listen` | string | `127.0.0.1:53` | 监听地址；`enable` 为真时解析失败就算配置错误 |
| `nameservers` | string[] | `8.8.8.8, 1.1.1.1` | 主上游。写法见下 |
| `encrypted_dns_follow_outbound_mode` | bool | `false` | 让 TCP DNS、DoT、DoH、DoQ 和 DoH3 跟随实例出站模式。另接受 `encrypted-dns-follow-outbound-mode` |
| `fallback` | string[] | `[]` | 配置回退上游后，符合过滤条件的主上游应答才会触发复查 |
| `default_nameserver` | string[] | `[]` | 解析上游主机名，需要 IP 字面量。未设置时优先使用直连 `nameservers` 或 `fallback` 中的 IP。普通直连上游可继续使用物理 DNS 快照或系统解析器，跟随出站模式的端点禁止此回退 |
| `nameserver_policy` | map | `{}` | 裸域名精确匹配。`+.example.com`、`*.example.com` 和 `.example.com` 匹配域名及子域。优先匹配更具体的规则 |
| `proxy_server_nameserver` | string[] | `[]` | 只解析代理服务器主机名 |
| `proxy_server_nameserver_policy` | map | `{}` | 节点专用分域策略。仅设置策略且未命中时使用普通解析器 |
| `proxy_server_hosts` | map | `{}` | 节点专用静态地址。公共静态地址优先 |
| `direct_nameserver` | string[] | `[]` | 用于直连目标，未设置时沿用普通解析器 |
| `direct_nameserver_follow_policy` | bool | `false` | 开启后，直连目标命中普通分域策略时优先使用该策略 |
| `fallback_filter.geoip` | bool | `true` | 引擎拨号时按本地 GeoIP 数据库检查应答，需要配置回退上游和可用数据库。DNS 监听器使用特殊地址、`ipcidr` 与 `domain` 过滤条件 |
| `fallback_filter.geoip_code` | string | `CN` | 触发回退查询的国家或地区代码 |
| `fallback_filter.ipcidr` | string[] | `[]` | 命中这些网段即视为可疑（与内置 bogon 表叠加） |
| `fallback_filter.domain` | string[] | `[]` | 这些域名总是走 `fallback` |
| `enhanced_mode` | string | `normal` | `normal` / `fake-ip`。`fake-ip` 是 **netstack（TUN）** 的职责：只有它能反查合成地址；`dns.listen` 始终回真实地址 |
| `fake_ip_range` | string | `198.18.0.1/16` | fake-IP 池（必须 IPv4，/16–/24） |
| `fake_ip_filter` | string[] | `[]` | 域名模式及规则集引用，见 [Fake-IP 过滤](#fake-ip-过滤) |
| `fake_ip_filter_mode` | string | `blacklist` | `blacklist` 让命中项走真实解析，`whitelist` 只给命中项分配合成地址 |
| `always_real_ip` | string[] | `[]` | 两种模式都优先走真实解析的整名模式，支持 `*` 与 `?` |
| `fake_ip_ttl` | u32 | `10` | 交给客户端的 fake 地址 TTL（秒），实际值不会超过 TUN Fake-IP 租约寿命 |
| `hosts` | map | `{}` | 静态映射先于缓存和上游。值可为单个 IP 或最多 128 个逗号分隔的 IP，导入时也接受 IP 数组。支持双栈，按首次出现顺序去重。精确域名优先于通配模式，禁止单独的 `*` |
| `use_hosts` | bool | `true` | 是否启用 `hosts` |
| `aliases` | map | `{}` | 精确域名到域名的本地 DNS 别名，要求启用 `use_hosts`。最多 256 项、8 跳，不接受循环、IP、通配符或 `localhost` |
| `dnssec` | bool | `false` | 使用 RecurseX 在本地验证 DNSSEC 签名链 |
| `dnssec-trust-anchors` | DS[] | RecurseX 默认值 | 可选的自定义信任锚。指定时必须启用 DNSSEC |
| `persist` | object | 关闭 | 指定缓存目录、保存周期与快照读取上限，见[持久化缓存](#持久化缓存) |
| `cache_size` | usize | `4096` | RecurseX 温缓存容量，1–65,536 条 |
| `query_budget_ms` | u64 | `5000` | 查询预算，1–60,000 毫秒 |
| `max_ttl_cap` | u32 | `604800` | 正应答 TTL 上限，0–604,800 秒 |
| `negative_ttl_cap` | u32 | `300` | 负应答 TTL 上限，0–300 秒 |
| `stale_window_secs` | u32 | `86400` | 过期应答可复用窗口，0–259,200 秒，设为 0 关闭 |

表中最后五项缓存与预算参数也接受连字符写法，例如 `query-budget-ms`。同一字段的两种写法不能并存。引导解析单独使用 3 秒预算，路由和拨号也可能更早超时。TUN 转发的真实上游地址取剩余 TTL、配置上限与 60 秒三者中的最小值，复用过期应答时返回 0。静态映射使用 RecurseX 默认的 60 秒 TTL，Fake-IP 按 `fake_ip_ttl` 和租约寿命中较短的一项应答。

### 节点和直连分流

TCP DNS、DoT、DoH、DoQ 和 DoH3 支持两种互斥的选路方式。DoQ 和 DoH3 需要 `quic` 特性和支持 UDP 的出站。每条 QUIC 连接固定使用同一节点和 UDP 关联。

- **显式策略组**。Clash 使用 `https://1.1.1.1/dns-query#出口`，原生配置使用 `https://1.1.1.1/dns-query#proxy=出口`。主上游最多 16 个端点，须使用 IP 字面量、指定同一已声明的组，并配置独立的 `proxy-server-nameserver`。按配置顺序重试。若选中的成员为 `DIRECT`，该查询失败。
- **跟随出站模式**。设置 `dns.encrypted-dns-follow-outbound-mode: true` 后，主上游及分域上游跟随实例的直连、全局或规则模式。规则匹配解析器的原始域名、实际 IP、端口和[协议](Rules.md)。普通 UDP DNS 保持直连。域名端点优先使用静态映射，其次使用 `default-nameserver` 或直连主组的 UDP 地址。缺少引导地址或发生代理节点解析递归时，相关连接失败。[并发应答选择](#并发加密-dns)

离线校验会拒绝缺少静态映射和独立引导地址的自动选路域名端点。同组的其他代理上游 IP 和节点专用的 `proxy-server-nameserver` 都不能作为引导地址。清理内存缓存会同时更换拨号使用的引导解析器，独立监听器保留自己的缓存。

代理 DNS 配置禁止同组明文与加密上游混用、额外的 `fallback` 和本地 DNSSEC 验证。每个解析器同时最多执行 32 次代理交换，`query_budget_ms` 包含上游引导、拨号和重试。[代理缓存与端点限制](Profile-Workflows.zh-CN.md#导入与启用)

### 并发加密 DNS

`dns.concurrent-encrypted-dns` 默认为 `false`。启用后，最多 16 个主上游在同一预算内查询。地址解析按 A 和 AAAA 分别选择，首个含有请求记录的有效应答结束该类型的查询。其余应答按 NODATA、NXDOMAIN、服务端错误的顺序保留。上游须由同一信任策略管理，因为每个参与查询的端点都会收到域名。启用后可在 `nameserver` 列表配置多个 DoH 或 DoT 端点，无需开启 DNS 监听器。

测速直连使用直连 DNS 策略，配置 `direct-nameserver` 时优先使用该组。测速走代理时，并发模式按通用 DNS 策略解析测速域名，将选出的地址交给指定代理，仍以 `speed.cloudflare.com` 为 TLS 和 HTTP 身份。关闭并发模式时，代理继续接收域名并自行解析。普通代理流量沿用其自身的域名处理策略。

以下配置仅使用两组 DoH 上游。`enable: false` 关闭独立 DNS 监听器，测速和内核拨号仍可访问解析器。

```yaml
dns:
  enable: false
  concurrent-encrypted-dns: true
  nameserver:
    - https://223.5.5.5/dns-query
    - https://1.1.1.1/dns-query
```

专用代理组 `DNS-EXIT` 可承载 TUN 截获的公开 DNS 查询。为该组指定可用的远端节点，局域网域名可通过独立的分域策略查询。[并发应答选取](Architecture.md#解析与选路) · [公网测速结果](Verification.zh-CN.md#公网-https-测速)

```yaml
tun:
  enable: true
  auto-route: true
  dns-mode: hijack
  dns-hijack: [any:53]
dns:
  enable: false
  enhanced-mode: fake-ip
  default-nameserver: [1.1.1.1, 8.8.8.8]
  proxy-server-nameserver: [1.1.1.1, 8.8.8.8]
  nameserver: ['https://1.1.1.1/dns-query#DNS-EXIT', 'https://1.0.0.1/dns-query#DNS-EXIT']
```

`default-nameserver` 用于引导解析，`proxy-server-nameserver` 用于代理节点域名。应用的 TXT、MX、NS、HTTPS 等记录经主上游解析。移除客户端 ECS 后，解析服务仍可看到实际连接的来源地址，代理组决定该连接的出口。

Ubuntu 验收在独立网络命名空间启用 TUN，分别从 TCP 和 UDP 查询 TXT 记录，经指定 SOCKS5 出站访问 DoH。关闭代理后，两种查询均返回 `SERVFAIL`。[验证用例](../tests/linux_tun/dns.rs)

以下 Clash 配置分别指定普通查询、代理节点和直连目标的上游。文档地址需替换为实际可达的解析器。

```yaml
dns:
  nameserver: [192.0.2.53]
  nameserver-policy:
    'router.home.arpa, +.internal.example': [192.0.2.54]
  proxy-server-nameserver: [192.0.2.55]
  proxy-server-nameserver-policy:
    '+.edge.example': [192.0.2.56]
  proxy-server-hosts:
    gateway.example: '2001:db8::7'
  direct-nameserver: [192.0.2.57]
  direct-nameserver-follow-policy: true
```

同名域名可得到不同地址。路由判断使用普通解析器，实际拨号按角色选择。默认向远端代理传递原域名。选定上游后，超时或否定应答不会引发跨组或系统重试。各角色独立缓存，持久化文件也分开保存。

`dns.use-local-host-item-for-proxy` 默认关闭。启用时要求 `use-hosts` 为真。命中静态 `hosts` 的请求在代理握手或 UDP 封装时使用映射地址，保留原始端口。代理链只改写最终目标，保留中间节点名与 UoT 控制域名。`proxy-server-hosts` 只用于解析节点。多地址映射随机选择一个 IP。持续 UDP 收发时，每个回包接收端最多保留 256 个原始目标的选择。即使多个域名指向同一个 IP 和端口，回包仍按原始目标分派。此过程不发起网络查询。

两个策略表都接受逗号分隔的选择器，共享同一组上游。域名的大小写、末尾根点和等价后缀写法不影响判重。静态 `hosts` 和 `proxy-server-hosts` 也分别判重，同一张表内不能同时使用 `+.example.org`、`*.example.org` 或 `.example.org` 表示同一后缀。普通默认上游写在 `nameserver`。

导入模块的 `[Host]` 时，精确域名与前导 `*.` 均可映射至固定 IP 或 `server:` 指定的解析器。每个静态条目最多 128 个地址，按出现顺序去重。每个模块最多 256 项解析策略、128 组上游，每组最多 16 个端点。支持 UDP 字面 IP、`tcp://`、`tls://`、`https://`、`h3://` 和 `quic://`，后两种分别使用 DoH3 和 DoQ。解析器名称在同一模块中有精确 IP 映射时，导入器展开地址并保留校验名称。增强模式的 `system` 和 `syslib` 需要宿主通过 [profile_copy](Profile-Workflows.zh-CN.md) 提供 `system_dns` 快照。`force-syslib` 暂不支持。

简单策略中的 `*.example.org` 会转为 `*.*.example.org`，只匹配子域。含复杂通配符、需要保留宽泛策略优先级或超过 128 条策略的批次使用 `host-glob:序号:模式`，例如 `host-glob:3:stun?.example.org`。每张策略表最多 256 个此类选择器。序号为 1 至 65535 的整数，序号和模式各自唯一，按序号升序取首个匹配项。`*` 可跨越点号，`?` 匹配一个非点字符。同组上游共享内存缓存。

连续导入时，新批次的有序选择器从已有最大序号之后追加。已有普通通配策略优先于后续批次。若新静态映射会覆盖已有普通域名策略或有序策略，整次合并失败。静态地址仍优先于实时规则集和 GeoSite。

`nameserver-policy` 和 `proxy-server-nameserver-policy` 都支持 `rule-set:internal` 和 `geosite:private`。前者须引用 `behavior: domain` 的规则提供器，后者可通过 `geosite-providers` 映射到同类提供器。每张表最多 64 个动态选择器。普通域名模式优先，其次是带序号的 `host-glob:`、规则集和 GeoSite。规则集和 GeoSite 在各自类别内按名称升序匹配。

一次解析的 A 和 AAAA 共用选定的上游组。提供器刷新后，下一次查询使用新规则。动态组分别使用内存缓存，不写入磁盘快照。普通解析、TUN 和独立 UDP/TCP 监听都支持动态策略。首次下载规则集前，若下载主机需要本地解析，请为它配置静态 `hosts` 或域名策略。规则源尚未就绪时，不会绕过策略去查询默认服务器。

独立监听器对同一客户端 IP 的 UDP、TCP 和所有动态上游组共用一份限流额度。`get_dns_stats` 的 `live_groups` 列出引擎中已初始化的动态缓存，独立监听器另行计数。

将 `dns.listen` 设为 `127.0.0.1:0` 时，可在启动和每次热重载后调用 `Corduit::dns_listener_addr()` 获取 UDP、TCP 共用的实际地址。监听器未启用、已停止或绑定失败时返回 `None`。

### Fake-IP 过滤

TUN 默认使用 `fake-ip-filter-mode: blacklist`，命中任意一项的域名走真实 DNS。设置为 `whitelist` 后只有命中的域名才有资格获得 Fake-IP，空白名单会让所有域名走真实解析。静态 hosts、别名、本地域名和反向查询仍优先处理。裸域名按后缀匹配。`time.*.test` 中的星号匹配一级，`*.stun.*.*` 匹配任意前缀，`*` 匹配全部。Clash 导入可将 `rule-set:one,two` 或 `geosite:cn,private` 展开为独立选择器。宿主 JSON 支持 `fake-ip-*` 和 `fake_ip_*`，同一字段只能声明一次。

`host-glob:` 采用整名匹配。`host-glob:time.example.org` 只匹配该域名，`host-glob:*-update.example.org` 也匹配 `a.b-update.example.org`。`?` 只匹配一个非点字符。整名模式合计最多 128 项，每项最多 16 个通配符。导入模块的 `always-real-ip` 追加列表时，默认模式将其写入 `fake-ip-filter` 的 `host-glob:` 项。白名单模式将它单独写入 `dns.always-real-ip`，保证真实解析优先。命中 `rcode://success` 的域名不会分配合成地址。保留地址 `198.18.0.244` 不分配给普通 Fake-IP 租约，详见[提前拒绝规则](Rules.md)。

```yaml
dns:
  enhanced-mode: fake-ip
  fake-ip-filter: ['+.home.arpa', 'rule-set:internal', 'geosite:private']
rule-providers:
  internal:
    type: file
    behavior: domain
    format: text
    path: ./rules/internal.txt
```

`rule-set:` 必须引用已声明且 `behavior: domain` 的提供器。`geosite:` 使用已加载的 GeoSite 类别，也可由 `geosite-providers` 显式映射到域名规则集。选择器会在加载配置时校验，提供器刷新后的内容在后续查询中生效。此过滤决定 TUN 是否分配地址，真实应答的上游仍由 DNS 分流策略选择。

### 上游写法

| 写法 | 传输 |
|---|---|
| `8.8.8.8`、`8.8.8.8:53`、`8.8.8.8@53` | UDP |
| `udp://…`、`tcp://…` | UDP / TCP |
| `tls://dns.google`、`tls://8.8.8.8:853#dns.google` | DoT |
| `https://dns.google/dns-query` | DoH |
| `h3://dns.google/dns-query` | DoH3 |
| `quic://dns.adguard.com` | DoQ |
| `masque://192.0.2.10:443/192.0.2.53:53#relay.example` | 经 TLS 验证的 CONNECT-UDP，示例地址需替换 |

端口取值为 1–65,535。裸 IPv6 地址不拆分端口，指定端口时使用 `[2001:db8::53]:5353`。MASQUE 在斜线后指定目标套接字。DoH 和 DoH3 的 HTTP 路径连同查询参数最多 8,192 字节，须以 `/` 开头，空格、反斜杠和非 ASCII 字符须进行百分号编码。省略 HTTP 路径或只写 `/` 时使用 `/dns-query`。

引导解析并发查询 A 和 AAAA，按 IPv4 在前的顺序为每个地址建立 RecurseX 转发条目。TLS 默认校验原主机名，显式 `#name` 可指定其他身份，例如 `https://8.8.8.8:443/dns-query#dns.google`。若 `#name` 为 IP，只有与它相同的地址可用。导入时会拒绝无效端口、错误的 IPv6 括号、非法 TLS 身份及不符合要求的 DoH 路径，错误信息按字段和下标定位。

`localhost` 在本地处理。`use-hosts: false` 同时禁用引擎与 TUN 的静态 hosts 映射。引擎区分 NXDOMAIN、NODATA 和传输错误。命中分域策略后，上游失败不会触发默认上游查询。仅配置分域上游时，未命中规则的请求不会转入根递归。常规回退使用 RecurseX 的缓存和过滤逻辑。按国家或地区筛选需要额外的 GeoIP 查询，由引擎单独管理回退解析器。

桌面 TUN 在安装路由前捕获物理 DNS。每次捕获独立创建 RecurseX 解析器，按应答 TTL 缓存，并行查询 A 和 AAAA。UDP 应答截断时向同一端点重试 TCP。快照更换后丢弃旧查询结果。Linux 从 `/etc/resolv.conf` 读取直接可用的上游，macOS 只读取 `scutil --dns` 的首个解析器。两者均跳过环回存根和缺少可用物理出口的地址族。Windows 带接口作用域的 IPv6 DNS 需要匹配的出口。没有可用物理服务器时，接管期间不会调用系统解析器。此时应提供 IP 上游或独立的引导地址。

要仅使用分域上游或静态映射，须显式设置 `nameservers: []`。省略该字段会加载默认上游。仅启用静态映射时，未命中的域名沿用物理 DNS 或系统解析路径。独立监听器、DNSSEC 和持久化均需要可用的上游或策略组。监听器在 UDP 和 TCP 均绑定成功后启动维护任务，停止时一并回收。

### DNSSEC 与 MASQUE

`dns.dnssec` 默认为 `false`。设为 `true` 后，RecurseX 根据本地信任锚验证签名链。上游的 AD 位无法替代验证。使用域名上游时，`default-nameserver` 或主、回退组必须包含 IP 字面量。分域策略需要覆盖验证链所需的 DNSKEY 和 DS 查询。独立监听器按本地验证状态、记录新鲜度和客户端 CD、DO、AD 位生成应答。

省略 `dns.dnssec-trust-anchors` 使用 RecurseX 的默认信任锚。自定义列表会替换默认值，只能在启用 DNSSEC 时配置，长度为 1–64。每条 DS 包含 `name`、`keyTag`、`algorithm`、`digestType` 和十六进制 `digest`。摘要类型 2 对应 32 字节，类型 4 对应 48 字节。部署前从域管理方核对 DS 并安排密钥轮换。

MASQUE 地址的代理和目标均为 IP 字面量。代理端口默认 443，目标端口和 `#` 后的代理 TLS 身份必填。IPv6 写作 `masque://[2001:db8::1]/[2001:db8::53]:53#relay.example`。斜线后是 UDP 目标。RecurseX 验证代理证书，通过 HTTP/1.1 Upgrade 建立 CONNECT-UDP 隧道，使用 RFC 9297 数据报胶囊转发 DNS。此配置只作用于 DNS 上游。代理可以看到目标和 DNS 数据。每个组内禁止混用 MASQUE 与直连上游。默认组使用 MASQUE 时，回退组也必须使用 MASQUE。显式分域组按各自配置转发。

### 持久化缓存

省略 `dns.persist` 只使用内存缓存。启用时 `path` 必填，指向可写目录。新建 Unix 目录权限为 `0700`，现有目录必须属于当前用户且不可由组或其他用户写入。快照包含未加密的域名和应答，应使用应用私有目录，并为每个同时运行的实例分配独立路径。

```toml
[dns.persist]
path = './corduit-cache/dns'
save-interval-ms = 60000
frame-limit = 33554432
```

`save-interval-ms` 默认 60000，非零范围为 1000–86400000。设为 0 时关闭周期保存，正常停机仍会写入。`frame-limit` 默认 32 MiB，允许 1024–134217728 字节，限制读取的快照帧大小。该值不限制磁盘总占用。损坏或超限的快照不会阻止冷启动。

引擎、监听器和独立回退解析器按角色及 DNS 策略隔离快照。引导解析、物理 DNS 和订阅预加载不写入该目录。恢复按原到期时间计算剩余 TTL，不继承已验证标记。`persist_dns_cache` 同步保存活动引擎缓存，未初始化时返回 0。监听器由自己的维护线程保存。更换策略后，旧文件可在引擎停机时清理。

同一进程内，每份快照同一时间只允许一个写入者。独立监听器停止后，仍存活的解析器副本会继续占用该文件。其他实例使用内存缓存。切网后，进程只恢复本次切网以来已完成写入的快照。进程重启后无法从文件判断物理网络是否相同。需要跨进程隔离时，请为每个网络使用独立目录或关闭持久化。

物理网络变化后，宿主在持有套接字的进程内调用 `notify_network_change`。引擎及托管监听器按需重建解析器，丢弃旧网络的迟到应答。监听端口、客户端限流和有效的 Fake-IP 租约保持不变。

`system://physical` 使用当前物理网络的明文 UDP DNS。移动宿主首次启动和切网时传入 `{"system_dns":["192.0.2.53","2001:db8::53"]}`，断网或无法确定物理网络时传入 `{"system_dns":[]}`。地址必须来自隧道外的接口，禁止传入 VPN 或本地监听地址。分域组必须单独使用该选择器，缺少地址时返回 `SERVFAIL`。默认组可另含字面 IP 的 UDP 上游，此时禁止配置 `fallback`。含动态物理 DNS 的配置不能启用 `persist`。

## inbounds（入站）

```json
{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "port": 7890 }
```

严格导入接受 `http`、`socks5`、`mixed`、`mitm`、`shadowsocks`、`snell`、`trojan`、`vless` 和 `gost-relay`。通用字段为 `type`、`tag`、`listen` 和 `port`。HTTP、SOCKS5 和混合入口使用 `general.authentication`。`mitm` 单独配置签发证书和主机范围。

Shadowsocks 2017 和 2022 使用 `cipher` 和 `password`，Snell v3 至 v6 使用 `psk`。Trojan、VLESS 和 GOST Relay v1 要求本地证书、私钥和协议凭据。这五种入口均默认开启 UDP。参见[协议与转发](Transports.zh-CN.md)。

Linux 和 Android 的本地配置还可在 `inbounds` 中声明 `redir` 或 `tproxy`。可移植配置导入拒绝这两种入口。`redir` 仅接收 TCP，通过 `SO_ORIGINAL_DST` 读取重定向前的目标。`tproxy` 默认只绑定 TCP。显式设置布尔值 `udp: true` 后，监听器在相同地址和端口绑定 UDP。任一套接字初始化失败都会中止这次加载。`tun` 仍由平台接口启动。

宿主负责授予透明套接字所需权限、配置策略路由和 Netfilter 规则，并排除内核自身的出站和回复流量。UDP 要求内核逐包提供原始目标地址。缺少目标、控制数据截断、组播、受限广播和 IPv6 链路本地报文都会被丢弃。使用通配地址时，监听端口保留给入口本身，选择不会与业务目标冲突的端口。

## outbounds（出站）

通用字段：`type`、`tag`、`server?`、`port?`，其余协议字段 flatten 进 `options`。

### 图标元数据

节点和策略组的 `icon` 可写 Material Symbols 名称，如 `material:auto_awesome`，或不含用户信息、查询串和片段的 HTTPS 地址。Material Symbols 还支持对象写法，用于向采用 Material Design 3 Expressive 的宿主传递字形样式。

```yaml
icon:
  source: 'material:auto_awesome'
  family: rounded
  fill: true
  weight: 600
  grade: 25
  optical-size: 32
```

| 字段 | 取值 | 默认 |
| --- | --- | --- |
| `family` | `outlined`、`rounded`、`sharp` | `rounded` |
| `fill` | 布尔值 | `false` |
| `weight` | 100–700 | 400 |
| `grade` | −25–200 | 0 |
| `optical-size` | 20–48 | 24 |

Rust 宿主可调用 `OutboundConfig::icon_metadata()` 读取完整设置。DTO 的 `icon` 字段提供来源字符串。显示、字体加载及 HTTPS 图标下载由宿主管理。

### 协议字段

| 协议 | `type` 值 | 常用 options |
|---|---|---|
| 直连 | `direct` | — |
| 拒绝 | `reject` | — |
| Shadowsocks | `shadowsocks` / `ss` | `password`、`cipher`（2017 AEAD 或 [2022](Transports.zh-CN.md#shadowsocks-2022)）、`udp`、`udp-over-tcp`、`udp-over-tcp-version`。SIP003 使用 `plugin` 与 `plugin-opts`，支持 `obfs`、`simple-obfs`、`obfs-local`、`v2ray-plugin` 和 `shadow-tls`。 |
| ShadowsocksR | `shadowsocksr` / `ssr` | `password`, `cipher`（SSR 方法名，如 `aes-256-cfb`、`chacha20-ietf`、`rc4-md5`）, `protocol`（`origin` / `auth_sha1_v4` / `auth_aes128_md5` / `auth_aes128_sha1`）, `obfs`（`plain` / `http_simple` / `http_post` / `tls1.2_ticket_auth`）, `obfs-host`（伪装域名；逗号分隔时每次连接随机取一个，末位是数字的域名会被丢弃——SNI 里出现 IP 本身就是特征；含空白/控制字节或超长的值在解析时直接报错）, `protocol-param`（`uid:key`） |
| ShadowTLS（需 `shadowtls` 特性） | `shadowtls` / `shadow-tls` | `version` 为 1、2 或 3，默认 3。v2、v3 要求 `password`。`sni` 必填，多个主机名用 `;` 或 `,` 分隔。另支持 `alpn`、`insecure`、`skip-cert-verify`。v3 的 `fingerprint` 可选 `chrome`、`ios`、`randomized`、`off`，默认 `chrome`。v1、v2 使用 `off`。 |
| NaiveProxy | `naive` / `naiveproxy` / `naive-proxy` / `naive+https` / `naive+quic` | 默认 HTTP/2 CONNECT，`quic: true` 或 `alpn: [h3]` 选择 HTTP/3，需 `quic` 特性。`type: naive+quic` 固定使用 HTTP/3，导出为 `type: naive` 和 `quic: true`。只允许单个 ALPN，显式选项需一致。强制校验证书。可选 `username`（别名 `user`）与 `password` 必须成对提供，`sni` 与 `server-name` 互斥。UDP 需对端支持 `udp-over-tcp`，默认关闭。 |
| MASQUE | `masque` / `connect-udp` | `server`、`port`，可选 `sni`、`alpn` 和成对的 `username`、`password`。校验代理证书，支持 HTTP/3、HTTP/2 扩展 CONNECT 和 HTTP/1.1 Upgrade。仅适用于 UDP 路由 |
| MASQUE IP | `connect-ip` | `sni`、成对的 `username` 和 `password`、`alpn`。只接受 HTTP/2 和 HTTP/1.1。需启用 `ip-tunnel`，可转发 TCP 和 UDP、经隧道探测 HTTP 延迟或作为 TCP 链首跳 |
| Snell | `snell` | `psk`、`version`（3 至 6，默认 4）、`udp`、`client-id`。v3–v5 支持 `obfs`、`obfs-host`、`obfs-uri`。v6 支持 `mode` 和 `user-key`。每条 TCP 隧道使用独立连接。 |
| VMess | `vmess` | `uuid`、`alter-id` 或 `alterId`、`cipher`、`tls`、`sni`、`udp`、`packet-encoding`、`network` 或 `transport`。`alterId` 为零时使用 AEAD，大于零时使用旧版握手。XHTTP 和 gRPC 需要 `tls: true` |
| VLESS | `vless` | `uuid`、`server`、`port`、`sni`、`udp`、`packet-encoding`、`security`、`network` 或 `transport`。`flow: xtls-rprx-vision` 要求 TCP 上的 TLS 1.3 或 REALITY。 |
| Trojan | `trojan` | `password`、`sni`、`udp`、`network` 或 `transport`。TLS 默认开启且不能关闭 |
| WireGuard | `wireguard` | 必填 `private-key`、`public-key`（对端公钥）。可选 `preshared-key`、`local-address`（默认 `10.0.0.2`）、`mtu`（IPv4 为 576 至 65,472，IPv6 最小 1,280，默认 1,420）。支持 TCP、UDP 和经隧道的 HTTP 延迟探测 |
| TUIC（需 `tuic` 特性） | `tuic` | `version: 4` 使用 `token`，`version: 5` 使用 `uuid` 和 `password`，两组凭据互斥。省略版本时按凭据判断。支持 `alpn`、`sni`、`disable-sni`、`skip-cert-verify`、`udp-relay-mode`（`native` 或 `quic`）、`heartbeat-interval`（100 至 86,400,000 毫秒，默认 10,000）。拥塞控制使用 NewReno。 |
| Hysteria 2（需 `hysteria2` 特性） | `hysteria2` / `hy2` | `password` 或 `auth`、`sni`、`skip-cert-verify`，ALPN 固定为 `h3`。`salamander` 要求 `obfs-password` 至少 4 字节。`down` 为接收速率提示，`up` 限制单条 QUIC 连接上所有新发 STREAM 与 DATAGRAM 载荷的总速率，单位均为 Mbps。`up` 为零或省略时不额外限速。UDP 取决于服务端认证响应 |
| Hysteria v1（需 `hysteria` 特性） | `hysteria` / `hysteria1` / `hy1` | `auth`（也可用 `auth-str` 或 `password`）、`obfs`（XPlus 预共享串）、`sni`、`skip-cert-verify`、`alpn`（默认 `hysteria`）、`udp`。`up` 和 `down` 为正整数，单位 Mbps，各默认 100。拒绝 FakeTCP 和 WeChat 封装。 |
| VLESS / Trojan / VMess + REALITY（需 `reality` feature） | `vless` / `trojan` / `vmess` | 在这些出站的 options 里加 `security: "reality"`, `public-key`（服务端 X25519 公钥，base64 或 64 位 hex）, `short-id`（hex，≤8 字节）, `server-name`（伪装 SNI）, `fingerprint`（`chrome`/`ios`/`randomized`/`off`，默认 `chrome`） |
| SOCKS5 | `socks5` / `socks` | `username`, `password`, `udp` |
| AnyTLS | `anytls` | TCP 上的 TLS，要求 `password`。`idle-session-check-interval` 和 `idle-session-timeout` 以秒计，默认为 30 和 60。`min-idle-session` 取 0 至 32，默认 0。`udp-over-tcp-version` 可选 1 或 2，默认 2。设置 `udp: false` 或 `udp-over-tcp: false` 时须省略版本。 |
| GOST Relay | `gost-relay` / `gost` | 版本 1。`username` 与 `password` 成对提供。`tls` 默认关闭，使用凭据时请启用 TLS。`sni` 仅适用于 TLS。`nodelay: true` 等待首个应答。 |
| Mieru | `mieru` | v3，必填 `username`、`password`。`protocol: tcp` 承载 TCP 流和 UDP 关联，`udp: false` 关闭 UDP 关联。`low-entropy-mode` 可选 32、40、48、56，默认 0。启用后可设置 `low-entropy-rotation`，正值向右迭代旋转，负值向左，范围 −15 至 15，默认 0。[传输与互通](Transports.zh-CN.md#mieru) |
| SSH | `ssh` | 必填 `username` 和 `host-key`。主机公钥接受 OpenSSH `SHA256:` 指纹或 `ssh-ed25519` 公钥。`password` 与内联未加密 OpenSSH Ed25519 `private-key` 二选一。TCP 使用 `direct-tcpip`，UDP 可通过 `udp: true` 启用 OpenSSH 点对点隧道。[UDP 配置](Transports.zh-CN.md#ssh-udp) |
| ShadowQUIC | `shadowquic` | 需 `quic` 特性。必填 `username`、`password` 及域名形式的 `sni` 或 `server-name`。`udp` 默认开启。 |
| OpenVPN | `openvpn` | 需 `ip-tunnel` 特性。支持 IPv4 或双栈 TUN、AES-GCM。`proto` 可选 `tcp` 或 `udp`，默认 TCP。`mtu` 为 576 至 1500，默认 1400。服务端分配 IPv6 时至少需要 1280。可使用成对的 `username` 和 `password`、成对的 `client-cert` 和 `client-key`，或同时使用两组凭据。客户端证书需要 TLS 1.3。`ca-cert` 替换系统信任根。必须验证服务器证书。按服务端设置选填 `tls-auth` 或 `tls-crypt`，两者互斥。仅 `tls-auth` 接受 `auth` 和 `key-direction`。[控制通道配置](Transports.zh-CN.md#openvpn-控制通道) |
| 数独 | `sudoku` | 原生 KIP 客户端。需要 `key`，支持两种 AEAD、自定义布局和 TCP 隧道内的 UDP。[参数与限制](Transports.zh-CN.md#数独) |
| SOCKS4 / SOCKS4a | `socks4` / `socks4a` / `socks4-a` | `version` 可选 `4` 或 `4a`，默认 `4a`。`user-id` 也接受 `username`。默认由远端解析域名，`version: 4` 由本机解析。两者的 TCP 目标均不支持 IPv6。仅 4a 可显式启用 UoT。 |
| HTTP / HTTPS | `http` | `username`、`password`、`tls`、`sni`、`skip-cert-verify`、`alpn`、`fingerprint`（需 `tls13`）。HTTPS 使用 `tls: true` 或 `security: tls`。该出站使用 HTTP/1.1 CONNECT，ALPN 应保留 `http/1.1` |
| 选择组 | `selector` / `select` | `outbounds: [tag,...]`，可选 `use: [provider]` |
| 测速组 | `url-test` / `urltest` | `outbounds`, `url`, `interval` |
| 回退组 | `fallback` | `outbounds`, `url` |
| 负载均衡 | `load-balance` | `outbounds`、`use`、`strategy`。`smart` 可使用 `url` 或 `urls` |

> `tuic`、`hysteria` 和 `hysteria2` 默认关闭，启用其中任一特性时会同时启用 `quic`。配置校验会拒绝当前构建缺少的协议，并提示所需特性。
>
> Hysteria v1 在控制流上协商认证和速率，每条 TCP 连接使用独立的双向流。Hysteria 2 通过 HTTP/3 `POST /auth` 认证，成功状态码为 233，TCP 请求帧带 `0x401` 前缀。两者的混淆方式分别为 XPlus 和 Salamander。

> ShadowsocksR 支持 `origin`、`auth_sha1_v4`、`auth_aes128_md5` 和 `auth_aes128_sha1`。TCP 混淆可选 `plain`、`http_simple`、`http_post` 或 `tls1.2_ticket_auth`。原生 UDP 关联可通过 `udp: false` 关闭。`auth_chain_a/b`、`random_head`、`table` 和 AEAD 方法不在支持范围内。

> ShadowTLS v1 完成 TLS 1.2 握手后转发原始 TCP 流。v2 支持 TLS 1.2 和 1.3，并在首个客户端记录携带服务端握手字节的 HMAC-SHA1 截断值。v3 使用 TLS 1.3，两个方向独立维护滚动 HMAC-SHA1。默认校验证书。

> **NaiveProxy** 支持 `naive+https://` 和 `naive+quic://` 分享链接，分别选择 HTTP/2 和 HTTP/3。每个普通 CONNECT 的伪头仅含 `:method` 和 `:authority`。客户端发送 `padding` 和 `padding-type-request: 1, 0`。服务端用 `padding-type-reply` 选择类型 1 或 0，重复或未知类型会使握手失败。旧版服务端省略该字段时，响应中有 `padding` 就使用类型 1，否则使用类型 0。类型 1 在收发两个方向分别处理前 8 条记录。记录可以跨 DATA 帧。`extra-headers` 最多 32 项，计入每项 32 字节开销后不超过 8 KiB。认证、分帧和填充字段禁止覆盖。

> **ShadowTLS** 单独使用时承载 TCP。配置 `ss-opts` 可以在隧道内运行 Shadowsocks，其中只填写 `cipher`（或 `method`）与 `password`。此时可设置 `udp: true` 或 `udp-over-tcp: true` 启用 UoT，版本可选 1 或 2，对端需支持相同的内层协议。
>
**MASQUE 出站** 默认协商 HTTP/2 或 HTTP/1.1。显式选择 `alpn: [h2]` 或 `alpn: [http/1.1]` 后只允许该协议，协商失败即终止。只有 CONNECT-UDP 支持 `alpn: [h3]`，需要 `quic` 特性。代理地址为 IP 时需用 `sni` 指定证书对应的 DNS 名称。`udp` 可省略或设为 `true`。上文的 RecurseX DNS 上游仍使用 HTTP/1.1。

HTTP/3 和 HTTP/2 均要求代理在初始 SETTINGS 中启用 `SETTINGS_ENABLE_CONNECT_PROTOCOL`，客户端随后才发送含 `:protocol = connect-udp` 或 `:protocol = connect-ip` 的请求及可选 Basic 凭据。代理须返回 2xx 并确认 `Capsule-Protocol: ?1`。HTTP/1.1 使用 Upgrade，要求返回 101、确认请求的协议和 Capsule。

CONNECT-UDP 双方启用 `SETTINGS_H3_DATAGRAM` 且 QUIC 对端声明最大数据报帧长度时，通过 QUIC DATAGRAM 转发 UDP。每个目标和客户端关联共用一条请求流，数据报携带四分之一流编号与上下文编号 0。当前每条连接仅有一个请求，单次发送最多 1,150 字节 UDP 载荷，另受对端帧长度限制。超限时返回错误，原会话可继续使用。未协商 HTTP/3 数据报时使用请求流上的 RFC 9297 Capsule，与 HTTP/2 和 HTTP/1.1 一样，单个 UDP 载荷上限为 65,507 字节。

**CONNECT-IP** 使用 RFC 9484 的 `/.well-known/masque/ip/*/*/`。配置 Basic 凭据后，CONNECT-IP 使用 `Authorization`，CONNECT-UDP 使用 `Proxy-Authorization`。代理须分配可用的源地址，并通告包含目标地址和传输协议的路由。单节点的目标域名由内核解析。同一 UDP 关联复用目标 IP 和源端口，每次发送都重新校验路由。IPv4 和 IPv6 按需分别建隧道，每条最多 256 个 TCP 和 UDP 会话。内层 MTU 为 1,280 字节，UDP 载荷上限分别为 1,252 和 1,232 字节。

[IPv6 报文检查](../src/engine/outbound/masque/ip/packet.rs)按扩展头后的最终协议匹配路由。接收端可处理允许跳过的逐跳选项和目的选项、类型非零且剩余段数为零的路由头，以及原子分片。实际分片、要求丢弃的选项、截断的扩展头、ICMP 和其他非 TCP/UDP 报文均丢弃。

每次 `ROUTE_ADVERTISEMENT` 整体替换现有路由。已撤销范围内的报文停止转发，代理收回源地址时关闭对应隧道。路由只作用于进程内 IP 栈。每个 Capsule 至多 64 KiB，一次通告至多 4,096 个区间，按地址族、协议号和起始地址排序。同协议区间不得重叠，协议号 0 的区间也不得覆盖同族的特定协议区间。客户端不会向代理分配本地地址。每条隧道最多处理 1,024 个对端地址请求标识。

用 `cargo test --locked --features ip-tunnel --lib outbound::masque::ip -- --test-threads=1` 运行[本地 TLS 对端测试](../src/engine/outbound/masque/ip/tests.rs)和[控制消息测试](../src/engine/outbound/masque/ip/control.rs)。

2026-12-21 在 Windows x64 上使用 [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) 的 HTTP/2 服务端复测。外层监听 IPv4 回环，内层 IPv4 和 IPv6 各双向校验 131,073 字节 TCP 载荷。UDP 分别先回显 1,252 和 1,232 字节，再用同一映射回显 17 字节。未受信证书在 TLS 阶段被拒绝，错误密码收到 HTTP 401。测试只允许转发到临时回环监听器。将 `CORDUIT_XRAY` 设为可执行文件路径后运行 `cargo test --locked --features ip-tunnel --lib reference_server_connect_ip_http2 -- --ignored --nocapture`。测试自行创建临时配置和证书文件，发行包不包含 Xray。
>
> Snell 默认选择 v4。v6 两端的 `mode` 须一致。`default` 使用由 PSK 派生的记录整形，`unshaped` 使用加密记录，`unsafe-raw` 承载明文。`user-key` 是 v6 的 `client-id` 别名，最长 255 字节。
>
> Shadowsocks SIP003 支持 `obfs` 的 `http` 和 `tls` 模式、`v2ray-plugin` 的 `websocket` 模式，以及要求 `shadowtls` 特性的 `shadow-tls` v1–v3。配置插件后原生 UDP 关闭。HTTP CONNECT、SOCKS4a、SOCKS5、Shadowsocks 和 NaiveProxy 可通过 `udp-over-tcp: true` 将数据报封装到 TCP 流。`udp-over-tcp-version` 可选 1 或 2，默认 2。两端必须使用相同版本。该选项与 `udp: false` 互斥。
>
> 同样地，`fingerprint` 需要 `tls13` feature，`security: reality` 需要 `reality` feature（隐含 `tls13`）。REALITY 只实现客户端：session id 按参考格式密封（version/时间/short-id + AES-256-GCM，AAD 为 session-id 清零后的 ClientHello），服务端认证用临时证书证明（证书签名字段 = HMAC-SHA512）；`mldsa65-verify` 未实现，配置里出现会直接报错，收到真证书（回落/MITM）是硬错误。不宣告证书压缩（RFC 8879）与 ALPS。
>
> 三者复用进程内的 Rust QUIC v1 客户端。TUIC v5 使用当前 TLS 会话导出的 32 字节令牌，单向流发送认证命令，双向流承载 TCP。`native` 通过 QUIC DATAGRAM 承载 UDP，`quic` 使用单向流。关闭 SNI 仍按配置的证书身份校验。

TUIC、Hysteria v1 和 Hysteria 2 按会话号和包号重组 UDP 分片，每条连接最多保留 64 个未完成包，超时 10 秒。每条连接最多维持 256 个活动关联。`udp: false` 在本地禁用 UDP。Hysteria 2 还要求对端协商 QUIC DATAGRAM，并在认证响应中返回 `hysteria-udp: true`。协商成功后，同一关联可接收多份回复。
>
> 配置校验拒绝启用 TUIC 的 `reduce-rtt` 或 `zero-rtt-handshake`，也拒绝 Hysteria 2 的 `fingerprint`、`ports` 和 `hop-interval`。Hysteria v1 使用独立控制流建立 UDP 关联。

Hysteria 2 的上传限制采用令牌桶，突发容量为 20 毫秒的发送量，上限 64 KiB。重传、握手和报头不计入该额度。实际吞吐量还受流量控制、NewReno 和网络条件影响。UDP 分片与 TCP 数据共用额度。

#### WireGuard 会话与地址

WireGuard 出站仅连接已配置的对端；节点发现、控制面和组网分别由独立的 `tailscale` 与 `easytier` 出站提供。

每个出站配置一个对端。单栈可用 `local-address` 或 `localAddress`，也可用 `ip` 指定 IPv4、`ipv6` 指定 IPv6。双栈同时填写 `ip` 和 `ipv6`，MTU 至少为 1,280。地址可带前缀长度。`privateKey`、`publicKey` 或 `peer-public-key`、`presharedKey` 或 `pre-shared-key` 分别是对应密钥的别名。密钥由 32 字节经 Base64 编码。拒绝重复别名和 `udp: false`。`reserved` 可填写三个字节组成的数组或对应的 Base64 字符串，与 `amnezia-wg-option` 互斥。

域名目标默认使用内核解析策略。设置 `remote-dns-resolve: true` 时需同时填写 `dns`，提供 1 至 8 个隧道内可达的 DNS 服务器 IP。查询使用隧道内的 UDP 53，遇到截断响应在同一隧道内改用 TCP 53。失败时不会回退到系统 DNS。此模式允许下一跳使用域名。外层对端可独立使用 IPv4 或 IPv6。

同一出站共享一个外层 UDP 套接字，内层最多 256 个 TCP 和 UDP 会话，包含尚未释放的关闭中连接。TCP 由进程内协议栈处理握手、重传、流量控制和半关闭。异步 UDP 按调用方与目标复用，闲置 60 秒或调用方释放后回收。单次 UDP 载荷上限为内层 MTU 减去 IPv4 的 28 字节或 IPv6 的 48 字节。网络切换会使旧会话失效。HTTP 测速要求目标返回成功或重定向状态，HTTPS 还需完成证书校验。

`wireguard_interop_with_sing_box` 通过环境变量 `CORDUIT_SING_BOX` 读取独立参考程序。Windows x64 使用 sing-box 1.14.10 的用户态 WireGuard 端点，已验证预共享密钥、单次 UDP 请求的两次回复、带查询参数的 HTTP 204 和 HTTP 503。此程序只用于互通测试。

`wireguard` 的 `amnezia-wg-option` 接受 AmneziaWG 1.x 和 2.x 的报文选项。`h1` 至 `h4` 可用整数或互不重叠的区间，`s1` 至 `s4` 为前缀长度，须与对端一致。`jc`、`jmin`、`jmax` 控制握手前的随机数据报。`i1` 至 `i5` 按顺序发送，支持 `<b 0x…>`、`<t>`、`<r N>`、`<rc N>` 和 `<rd N>`。选项键名忽略大小写。

出站在首次握手及换钥期间处理 Cookie 质询。每轮定时握手最多立即重试一次，缓存的 Cookie 在 115 秒后失效。换钥成功后，旧会话在原有效期内接收迟到报文，两个会话分别检查重放。Cookie、错误回复、换钥及过期行为由本地测试验证，未对独立对端施加高负载。

#### IKEv2、AnyConnect、GlobalProtect、SSTP、Tailscale 与 EasyTier

默认 feature 集启用 `ikev2`、`sstp`、`tailscale`、`easytier` 与 `tls-mitm`；关闭对应 feature 时，配置校验会明确拒绝该出站/入站，而不是回退直连。

| 出站 | 类型写法 | 选项与行为 |
|---|---|---|
| IKEv2 | `ikev2` / `ike` / `ipsec` | `server`/`port`（默认 500，NAT-T 为 4500，自动探测 NAT-T 与 4 字节 Non-ESP 标记，`nat-t` 可强制开启或关闭探测）、`auth`/`auth-method`（`psk`、`cert`、`eap`）、`psk`/`preshared-key`、`username`/`password`、`client-cert`/`client-key`、`ca-cert`（校验服务端/响应者证书）、`server-id`、`local-id`、`local-address`、`mtu`、`nat-t`、`request-internal-ip`。支持 IKE_SA_INIT 的 INVALID_KE/Cookie 重试、IKE_AUTH（PSK/证书/EAP-MSCHAPv2，EAP 含 Identity/Challenge/Response/Success 全流程）、CP 内层地址分配；证书认证实现 RFC 7427 SHA-2 数字签名（RSA、ECDSA P-256/P-384、Ed25519）及传统 ECDSA 9/10，CERTREQ 发送信任锚 SPKI 的 SHA-1；建连后应答 INFORMATIONAL/DPD、发起 DPD 探测、处理对端发起的 CREATE_CHILD_SA IKE SA 换钥（`SKEYSEED = prf(SK_d_old, g^ir_new | Ni | Nr)`、新旧 SA 角色切换与消息计数器重置、旧 SA 上的 DELETE 应答）和 CHILD_SA 换钥（含旧 SA 过渡期）与 DELETE。未协商 NAT-T 时 IKE 使用 UDP 500，ESP 使用原始 IP 协议 50 套接字并在接收时校验外层 IPv4/IPv6 头（需要 `CAP_NET_RAW` 或管理员权限；不可用时明确失败关闭，不回退错误封装）。ESP 支持 AES-GCM-16、ChaCha20-Poly1305 与 AES-CBC+HMAC-SHA2，IKE DH 支持 X25519 与 MODP-2048。NAT-T 下每 15 秒发送 RFC 3948 0xFF 保活 |
| AnyConnect | `anyconnect` / `cstp` | `ip-tunnel` 提供 CSTP v1。必填 `server`、`port`、`cookie`（宿主登录后取得的 `webvpn` 原始值）。可选 `sni` 或 `server-name`、内联 PEM `ca-cert` 和 `mtu`。强制校验证书，使用网关分配的地址与隧道内 DNS。[会话与功能边界](Transports.zh-CN.md#anyconnect-cstp) |
| GlobalProtect | `globalprotect` / `gpst` / `global-protect` / `globalconnect` | `ip-tunnel` 提供 GPST。必填 `server`、`port`、`username`、`authcookie`。可选 `portal`、`domain`、`computer`、`sni` 或 `server-name`、内联 PEM `ca-cert` 和 `mtu`。网关认证由宿主完成。[网关协商与路由限制](Transports.zh-CN.md#globalprotect-gpst) |
| SSTP | `sstp` | `server`/`port`、`username`/`password`、`auth`（`mschapv2` 默认、`pap`、`eap`）、`ca-cert`、`sni`、`local-address`、`ipv6-address`、`mtu`。使用校验证书的 TLS 和 `SSTP_DUPLEX_POST`。认证后完成 SSTP 绑定，再协商 IPCP 和可选的 IPv6CP。[双栈配置](Transports.zh-CN.md#sstp) |
| Tailscale | `tailscale` / `ts` | 控制面模式：`auth-key`/`preauth-key`、`control-url`（官方默认 `https://controlplane.tailscale.com`，Headscale 填其 HTTP/HTTPS 地址）、`hostname`、`state-file`（持久化 machine/node/disco 密钥）、`machine-key`/`node-key`、`control-key`/`server-public-key`、`ca-cert`、`mtu`、`advertise-exit-node`。静态 WireGuard 模式：`peer-public-key`（或 `static-peer`）、`private-key`、`preshared-key`、`local-address` 与 `server`/`port`（或 `endpoint`）。控制面支持 ts2021 Noise IK、`/key` 获取服务端公钥、HTTP/2 注册和流式 `/machine/map`（zstd 帧）、已解析的节点/AllowedIPs/Endpoint/DERP 拓扑；数据面使用 WireGuard，UDP 直连失败时回退到 DERP 中继（支持 `ca-cert` 与 `CertName: "sha256-raw:<hex>"` 固定）。后台主动维持 home DERP 连接以接收对端发起的中继流量，DERP 握手等待服务端 ServerInfo 完成 ClientInfo 验证，并按 IPv4→IPv6 顺序尝试节点端点 |
| EasyTier | `easytier` / `et` | `server`/`port`（或 `peer`/`static-peer` 的 `tcp://host:port`）、`network-name`、`network-secret`、`local-address`/`ip`/`ipv4`/`ipv6`、`peer-id`、`hostname`、`mtu`（默认 1380，上限 1900）、`secure-mode`/`secureMode`（需 `network-secret`）。使用 TCP 4 字节小端长度帧 + 16 字节 PeerManagerHeader；普通模式以 `HandShake` 校验 magic、网络名和 SipHash-1-3 摘要，默认 AES-128-GCM 载荷加密与 `ENCRYPTED` 标记；安全模式执行 `Noise_XX_25519_ChaChaPoly_SHA256`（prologue `easytier-peerconn-noise`、消息 1/2/3 protobuf、HMAC-SHA256 网络密钥证明、root-key 会话），流量按对端 ID 方向与纪元从 root key 经 HKDF-SHA256 派生密钥（支持 AES-128-GCM、AES-256-GCM、ChaCha20 非对称算法协商），使用 `epoch||seq` 12 字节随机数尾部与 256 位重放窗口（并按包数/时间轮换纪元）。通过 `OspfRouteRpc` 同步 `RoutePeerInfo` 与连接关系（RPC 分片自动合并），Data 报文按目标 IP 映射到节点 ID 并经种子/静态节点转发 |

**TLS MITM 入站**仅用于获得授权的调试。类型为 `mitm` 或 `tls-mitm`。使用 `ca-cert` 和 `ca-key` 提供内联 PEM，或用 `ca-cert-file` 和 `ca-key-file` 指定文件。文件必须同时存在或同时缺失。首次生成采用排他创建。省略证书和密钥时使用临时 CA。签发 CA 不会自动加入上游信任库。私有上游根需单独指定 `upstream-ca-cert`。

`allowed-hosts` 接受 1 至 1,024 个精确域名或 IP 地址。非回环监听必须同时配置此列表和 `general.authentication`。客户端先发送 `CONNECT host:port`，再建立 TLS。签发证书使用 CONNECT 主机名，TLS 提供的 SNI、内层 `Host` 或 `:authority` 和绝对请求目标必须与隧道一致。HTTP/1.1 流式转发每条消息体上限 4 GiB，分块编码会重新生成块长度，丢弃扩展和尾部字段。

检查监听器默认仅提供 `http/1.1`。Surge `[MITM]` 的 `h2 = true` 为已绑定的 HTTPS 目标启用 HTTP/2。未声明 `h2` 的模块可由宿主在绑定时设置 `allow_h2: true`。两端独立协商 ALPN，HTTP/2 按完整消息处理。`allow_state` 与 HTTP/2 不能同时启用。

本进程 TUN 使用的 `socks5` 或 `mixed` 入站可通过 `tun-mitm` 指向同一配置中的 `mitm` 标签。模块还须声明 `tcp-connection = true` 并在该检查监听器上绑定精确主机及端口。两个监听器的主机限制同时生效。普通 SOCKS 客户端不会获得此权限。详见[授权范围内的 TLS 检查](Profile-Workflows.zh-CN.md#授权范围内的-tls-检查)。

**真实对端互通测试**：以下测试均为 `#[ignore]`，需加 `-- --ignored` 运行：
- `ikev2_psk_interop_with_strongswan` / `ikev2_cert_interop_with_strongswan` / `ikev2_eap_interop_with_strongswan`：`CORDUIT_STRONGSWAN_PSK_PORT`（或 `_CERT_PORT` / `_EAP_PORT`，默认服务器 `127.0.0.1`，可用 `CORDUIT_STRONGSWAN_SERVER`），证书模式需 `CORDUIT_STRONGSWAN_CLIENT_CERT` / `CORDUIT_STRONGSWAN_CLIENT_KEY` / `CORDUIT_STRONGSWAN_CA_CERT`，可选 `CORDUIT_STRONGSWAN_CLIENT_ID`（证书模式默认 `client-cert.example.com`）、`SERVER_ID`、`PSK_SECRET`、`EAP_USER`、`EAP_PASSWORD`、`TARGET`、`HTTP_URL`、`NAT_T`。已在 strongSwan 6.1.0 上通过 PSK、RSA/ECDSA 证书（RFC 7427）、EAP-MSCHAPv2，以及 CBC+HMAC/MODP-2048 协商（含 UDP 回显与 HTTP over ESP）；PSK 套件另在 `CORDUIT_STRONGSWAN_NAT_T=false`、独立网络命名空间下通过 strongSwan 实测非 NAT-T 的 UDP 500 握手与原始 IP 协议 50 ESP 数据面（UDP 回显 + HTTP over ESP）。
- `ikev2_session_control_interop_with_strongswan`：需 `CORDUIT_STRONGSWAN_PSK_PORT` 与短定时器的 strongSwan 配置（`dpd_delay=3s`、child `rekey_time=7s`），可选 `CORDUIT_STRONGSWAN_SESSION_SECONDS`（默认 18），验证 DPD 应答及连续对端发起 CHILD_SA 换钥期间数据不中断。
- `ikev2_ike_rekey_interop_with_strongswan`：需 `CORDUIT_STRONGSWAN_PSK_PORT` 与短 IKE 换钥定时器的 strongSwan 配置（如 `rekey_time=10s`、`over_time=5s`、`rand_time=2s`、child `rekey_time=7s`），可选 `CORDUIT_STRONGSWAN_IKE_REKEY_SECONDS`（默认 26）。验证多次对端发起 IKE SA 换钥、旧 SA DELETE、角色反转和后续 Child SA 换钥期间内层回显不中断，且全程复用同一 `Link` 代（未断线重连）。
- `sstp_interop_with_external_server` 需要 `CORDUIT_SSTP_PORT` 与 `CORDUIT_SSTP_CA_CERT`。用 `CORDUIT_SSTP_AUTH` 选择 `mschapv2`（默认）、`pap` 或 `eap`。独立服务端配置、环境变量和测试范围见[集成验收](Verification.zh-CN.md)。
- `easytier_interop_with_reference_node` 与 `easytier_secure_mode_interop_with_reference_node`：`CORDUIT_EASYTIER_CORE` 指向官方 `easytier-core` 可执行文件；分别验证普通 `HandShake` 与 `secure-mode` Noise XX、网络密钥证明、双向安全数据帧及 OSPF 路由同步（已在 EasyTier 2.6.4 上通过，后者启用 `--secure-mode true`）。
- `control_plane_interop_with_headscale`：`CORDUIT_HEADSCALE_URL`、`CORDUIT_HEADSCALE_AUTHKEY`；可选 `CORDUIT_HEADSCALE_CA_CERT`（HTTPS 自签证书）。验证 `/key`、ts2021 Noise、EarlyNoise、HTTP/2 注册、`/machine/map` 及 `state-file` 持久化。
- `derp_relay_interop_with_headscale`：`CORDUIT_HEADSCALE_URL`、`CORDUIT_HEADSCALE_AUTHKEY`、`CORDUIT_HEADSCALE_CA_CERT`。注册两个节点并验证真实 Headscale 内嵌 DERP 的 `/derp` 升级、ServerInfo 准入、节点间加密帧转发，以及经真实 DERP 的两个 Corduit 出站间完整 WireGuard + 内层 UDP 数据面（已在 Headscale 0.29.8 上通过）。

### 数独出站

可直接配置 `type: sudoku`。`key` 使用客户端的十六进制主私钥或拆分私钥，`ascii` 和 `enable-pure-downlink` 与服务端保持一致。`custom-table` 和 `custom-tables` 互斥。`aead` 默认 `chacha20-poly1305`，也支持 `aes-128-gcm`。详见[数独传输](Transports.zh-CN.md#数独)和[独立服务端验收](Verification.zh-CN.md#原生数独客户端)。

YAML 省略 `http-mask` 时使用原始 TCP。`http-mask.mode` 可选 `legacy`、`ws`、`stream-one`、`stream`、`poll` 或 `auto`。`stream-one` 使用单次双向 POST，后三种使用分离会话。除 `legacy` 外，可设置 `tls` 和 `host`。`host` 中的端口会覆盖拨号端口，拨号地址仍取 `server`。`sudoku://` 链接省略 `hd` 和 `hm` 时按上游约定使用 `legacy`。

分离会话在明文下使用 HTTP/1.1，开启 `tls` 后通过 ALPN 协商 HTTP/2 或 HTTP/1.1。HTTP/2 每个会话独占一条 TLS 连接，服务端须允许至少两个并发流。`multiplex` 控制 HTTP/1.1 空闲连接复用。`auto` 仅在发送 KIP 命令前尝试从 `stream` 回退到 `poll`。分离会话和使用外层 TLS 的模式仅可作为代理链首跳。

### 数独客户端桥接

在 Corduit 可访问的本机环境中运行官方数独客户端。客户端配置 `rule_urls: ["global"]`，由 Corduit 决定进入该节点的流量。官方客户端的 `local_port` 监听所有接口，应在宿主防火墙或网络命名空间中限制访问。Corduit 使用该监听器的 SOCKS5 接口承载 TCP 与 UDP。以下节点假定官方客户端监听本机 1080。[独立互通测试](Verification.zh-CN.md#数独客户端桥接)

```yaml
proxies:
  - {name: sudoku, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
```

### 协议服务端

`shadowsocks`（别名 `ss`）每个监听器使用一组 `cipher` 和 `password`。支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` 和[三种 2022 版算法](Transports.zh-CN.md#shadowsocks-2022)。可选的 `user` 为通过认证的连接设置 `in-user` 路由标识。默认在同一端口绑定 TCP 和 UDP，并接受 UoT v1 和 v2。设置 `udp: false` 后仅绑定 TCP，同时拒绝 UoT。入站不加载 SIP003 插件。

`snell` 监听器使用一个非空 `psk`，最长 1,024 字节。`version` 为整数 3 至 6，默认 4。v3 的 `client-id` 为空，v4–v6 可指定最长 255 字节的精确匹配值。v6 另可配置 `mode` 和 `user-key`。`user` 为 `in-user` 规则提供固定身份。设置 `udp: false` 可关闭 UDP。

`trojan`、`vless` 和 `gost-relay`（别名 `gost`）均要求 `cert-file` 和 `key-file`。Trojan 使用 `password`，VLESS 使用 `uuid`，GOST 使用 `username` 和 `password`。多用户配置改用含 1 至 256 个对象的 `users` 数组，每项填写唯一的 `name` 和对应的 `password` 或 `uuid`。GOST 以 `name` 登录。用户名和凭据均不得重复。

Trojan 逐帧指定 UDP 目标。普通 VLESS 接受固定目标的长度分帧 UDP、逐包指定 IP 和端口的 PacketAddr，以及 XUDP。每条 TLS 连接最多并发承载 64 个 XUDP 会话。XUDP 报文可指定临时目标，省略地址时恢复当前会话的初始目标。会话与目标地址的活跃组合数合计不超过 64。`END` 只关闭对应会话。`udp: false` 禁用该监听器的全部 UDP 封装。

`vless` 监听器可设置 `flow: xtls-rprx-vision`。该选项与 `users` 同级，对整个端口生效。开启后要求 TLS 1.3，拒绝缺少 Vision 声明或流控模式不匹配的请求。TCP 使用 Vision 分帧，UDP 只接受 XUDP。普通 VLESS 入口应省略 `flow`。`xtls-rprx-vision-udp443` 是出站端口策略，不能用作监听器配置。

GOST Relay v1 接受经认证的 TCP CONNECT 和单目标 UDP，每帧使用两字节大端长度。特征区最大 8,192 字节，入口拒绝 BIND 和多路复用。

### VLESS、VMess 和 Trojan 传输

三个协议共享下表的传输设置。VLESS 默认启用 TLS，VMess 默认关闭 TLS。两者的普通 TCP、WebSocket 和 HTTPUpgrade 均可显式设置 `tls: false`。Vision 只支持原始 TCP 上的 TLS 1.3 或 REALITY。Trojan 和所有 HTTP/2 传输要求 TLS。REALITY 需要 `reality` 特性。`network` 与 `transport` 互斥。可使用 `network: xhttp` 配合 `xhttp-opts`，也可把选项放入 `transport` 映射并设置 `type: xhttp`。内联映射不能与同级传输选项混用。导入器接受 `wsSettings`、`grpcSettings`、`httpupgradeSettings`、`httpUpgradeSettings`、`xhttpSettings` 作为对应 `*-opts` 的别名，拒绝重复声明。

| `network` | 选项 | 约束 |
|---|---|---|
| `tcp`、`raw` | 无额外传输选项 | 默认传输 |
| `ws`、`websocket` | `ws-opts` 中的 `host`、`path`、`headers` | ALPN 为 `http/1.1` |
| `httpupgrade`、`http-upgrade` | `httpupgrade-opts` 中的 `host`、`path`、`headers` | ALPN 为 `http/1.1`，收到有效的 `101` 响应后使用原始字节流 |
| `h2`、`http2` | `h2-opts` 中的 `host`、`path`、`headers`、`method` | 默认使用 `PUT`，`host` 接受单个值或 1 至 32 个值的列表。内联 `transport` 也接受 `type: http` |
| `xhttp`、`splithttp` | `xhttp-opts` 中的 `host`、`path`、`headers`、`mode`、`xPaddingBytes` | ALPN 必须协商为 `h2`，填充长度允许 1 至 2048 字节 |
| `grpc` | `grpc-opts` 中的 `grpc-service-name` 或 `serviceName`、`authority`、`grpc-mode` 或 `multiMode` | ALPN 必须协商为 `h2`。`gun` 使用 `Tun`，`multi` 使用 `TunMulti`。以 `/` 开头的名称须为完整方法路径 |

普通 TLS 上的 HTTP/2、gRPC 和 XHTTP 必须协商 `h2`。如果已认证的 REALITY 服务端省略 ALPN，内核会先检查 HTTP/2 SETTINGS，再发送内层协议数据。`skip-cert-verify` 无法跳过 REALITY 证明和签名校验。

Clash 的 `reality-opts` 接受 `public-key`、`short-id` 与 `spider-x`。公钥支持无填充 Base64URL、标准 Base64 与 64 位十六进制编码。VLESS 可使用 `publicKey`、`shortId`、`spiderX` 等别名。导入器保留 YAML 短 ID 的前导零，拒绝重复字段和冲突的安全模式。`spider-x` 仅作元数据。分享链接使用 `pbk`、`sid` 与 `spx`，详见[订阅与配置导入](Profile-Workflows.zh-CN.md#导入与启用)。

XHTTP 的 `stream-one` 使用双向 POST，`stream-up` 以 GET 下载、长连接 POST 上传。两种流式传输可设置 `noGRPCHeader`。`packet-up` 按序提交 POST 并逐个等待确认，吞吐受往返时延影响。单次 POST 的 `scMaxEachPostBytes` 取值为 1 至 1,000,000，实际单次写入最多 32 KiB。`scMinPostsIntervalMs` 取值为 1 至 1000，默认 30 毫秒。`auto` 在普通 TLS 下选择 `packet-up`，在 REALITY 下选择 `stream-one`。

XHTTP 的 `headers`、`noGRPCHeader`、`xPaddingBytes`、`scMaxEachPostBytes` 和 `scMinPostsIntervalMs` 也可写在 `extra` 映射中。内外层重复字段、未知字段和与当前模式不兼容的设置会使导入失败。HTTP/2 受发送窗口约束，确认失败后不会自动重放 POST。gRPC 只接受未压缩的消息，按字段增量解码，单条消息上限为 4 MiB。

VMess 与 VLESS 出站的 `packet-encoding` 支持 `plain`、`packetaddr` 和 `xudp`。默认值为 `plain`，Vision 只允许 `xudp` 并自动启用。PacketAddr 要求 IP 目标，握手中的 `sp.packet-addr.v2fly.arpa:0` 是封装标记，每个数据报内的实际端口必须非零。需要远端解析时使用 `plain` 或 `xudp`。

普通 VLESS UDP 在初始请求写入目标地址，后续每帧使用两字节大端长度。Vision 不能与 WebSocket、gRPC 或 XHTTP 叠加。`xtls-rprx-vision` 拒绝 UDP 443，`xtls-rprx-vision-udp443` 允许该端口。XHTTP 不支持 XMUX、独立下载配置或 HTTP/1.1、HTTP/3。

VMess 的 `udp_submit` 按回包接收端、目标和网络代次复用连接。每个出站最多保留 1,024 个关联，空闲时限取 `general.udp_idle_timeout_secs`，未收完整的帧最多保留 30 秒。普通 UDP 和 PacketAddr 每包占一个分块。空分块表示流结束，因此只有普通 UDP 拒绝空载荷。XUDP 可跨分块传输，同一分块也可承载多帧。读写失败或计数器耗尽时关闭流。阻塞接口对相同目标串行执行，每次独立建流，仅读取第一份回复。需要保持端口映射或接收多次回复时，应复用同一个 `UdpReplySink`。

### 策略组

原生组用 `outbounds` 引用节点，Clash 组用 `proxies`。选择组可用 `use` 引用节点订阅。`load-balance` 的 `strategy: smart` 使用 1 至 8 个不同的 HTTP(S) 探测地址，选路与退避规则见[策略组](Rules.md#7-策略组选择健康检查与防抖)。

`relay` 按顺序串联 2 至 8 个不同的静态 TCP 节点。任意位置均可使用 SOCKS5、SOCKS4a、明文 HTTP CONNECT、未启用 TLS 的 GOST Relay、使用原始 TCP、legacy HTTP、WS 或明文 `stream-one` 的数独、Mieru、Snell v3 至 v6、ShadowsocksR 或无插件的 Shadowsocks 2017 和 2022。首跳还可使用 HTTPS 代理、NaiveProxy、使用外层 TLS 或分离会话的数独、AnyTLS、启用 TLS 的 GOST Relay、SSH、VMess、VLESS、Trojan、ShadowQUIC、TUIC、Hysteria v1/v2、WireGuard、OpenVPN、AnyConnect、GlobalProtect、SSTP、IKEv2 或 CONNECT-IP。SSH 要求第二跳的主机名为 ASCII。

客户端只拨号首跳，随后通过已建立的隧道请求下一跳。整条链共享握手期限。缺失节点、重复节点、嵌套组、`use` 和不兼容的跳点都会使配置校验失败。任一跳拒绝连接时终止该请求。桥接接口使用 `relay-chain` 标记此语义，配置文件保持 `type: relay`。

末跳为明文 HTTP CONNECT、SOCKS4a、SOCKS5 或无插件 Shadowsocks 时，可显式设置 `udp-over-tcp: true` 令整链转发 UDP。末跳须支持选定的 UoT 版本，默认 v2。原生 SOCKS5 UDP ASSOCIATE 和 Shadowsocks 原生 UDP 仍用于单独使用节点的路径。`disable-udp: true` 可关闭组上的数据报转发。

首跳为 IP 隧道时，第二跳的 `server` 必须是兼容的单播 IP。OpenVPN 和 SSTP 接受 IPv4，IPv6 取决于隧道配置和协商。两者均要求端口非零。WireGuard 要求地址与隧道内地址同族。CONNECT-IP 在建连时还会检查代理是否通告了允许该地址使用 TCP 的路由。后续握手仍可将目标域名交给远端代理。隧道建立后，取消单条链只关闭对应的内层 TCP 流。

#### Shadowsocks 多跳互通

链内 `ss` 节点要求非空字符串 `password`。`cipher` 和 `method` 最多指定一个，默认 `aes-256-gcm`。SIP003 插件会自行建立传输连接，链内节点出现 `plugin` 或 `plugin-opts` 时拒绝加载。末跳的 `udp: false` 禁止启用 UoT。Shadowsocks 发送目标地址后没有独立的成功确认，整链可达性应以实际响应为准。

2026-12-20 在 Windows x64 上使用 sing-box 1.14.10 的三个独立回环监听器，按 `aes-128-gcm`、`chacha20-ietf-poly1305`、`aes-256-gcm` 顺序串联。每个入口只转发预期的下一跳地址及端口，目标依次为域名、IPv6 地址和域名。两个方向均逐字节验证了 1、16,382、16,383、16,384 和 131,073 字节的载荷。客户端关闭写方向后，目标仍能返回最后一条回复。复测时将 `CORDUIT_SING_BOX` 设为对端程序路径，运行 `cargo test --locked --lib reference_server_shadowsocks_chain -- --ignored --nocapture`。[测试源码](../src/engine/outbound/group/chain.rs)

## rules（规则）

DNS 解析、匹配顺序和 `match` 兜底规则见[规则表](Rules.md#2-规则表rules)。

| `type` | `payload` 含义 | 示例 |
|---|---|---|
| `domain` | 精确域名 | `"example.com"` |
| `domain-suffix` | 域名后缀（自身+子域） | `"google.com"` |
| `domain-keyword` | 域名关键词 | `"youtube"` |
| `domain-regex` | 域名正则 | `"^\\w+\\.cn$"` |
| `geoip` | 国家/地区代码，或定制库里的提供商标签 | `"cn"` / `"GOOGLE"` |
| `ip-cidr` | 目标 IP 段 | `"10.0.0.0/8"` |
| `src-ip-cidr` | 源 IP 段 | `"192.168.0.0/16"` |
| `src-port` | 源端口/范围 | `"53,80-90"` |
| `dst-port` | 目标端口/范围 | `"443"` |
| `process-name` | 进程名 | `"chrome"` |
| `protocol` | `TCP`、`UDP`、`HTTP`、`HTTPS`、`QUIC` 或 `STUN` | `"QUIC"` |
| `rule-set` | 规则集名（见 rule_providers） | `"proxy"` |
| `match` | 匹配所有流量 | `""` |

规则中的 `outbound` 指向已定义的出站标签。将 `match` 置于规则表末尾，以指定其余流量的出站。

`PROTOCOL` 按实际传输和可见的协议元数据匹配。HTTP 和 HTTPS 可根据可见 URL 识别。TCP 隧道还可使用 HTTP 请求头或 TLS ClientHello 中的 HTTP ALPN。QUIC 识别使用 v1/v2 长头和同一关联内的短期记录，STUN 检查报文头、固定标识与长度。UDP 443 端口本身不能确认 QUIC。协议未识别时，`NOT` 不会将同一传输上的未知协议判为匹配。`pre-matching` 与 `extended-matching` 的作用见[配置副本](Profile-Workflows.zh-CN.md#模块规则与本地副本)。

## rule_providers / proxy_providers（外部数据源）

字段约束、第三方规则集兼容性与后台刷新机制见[提供器参考](Rules.md#4-规则与节点提供器)。

## 校验规则（边界处一次性执行）

- 端口必须在 `1..=65535`，`0` 报错；
- `bind_address` 非空；启用 IPv6 前不能绑裸 IPv6 地址；
- 至少一个 inbound；inbound/outbound 的 `tag` 非空且唯一；
- Linux 和 Android 支持 `redir` 与 `tproxy` 的 TCP 透明监听，只有 `tproxy` 可显式开启 UDP。其他平台拒绝这两类入站。TUN 通过平台 API 启动。
- Shadowsocks 2022 要求固定长度的 Base64 密钥。AES-128 使用 16 字节，AES-256 和 ChaCha20 使用 32 字节。身份密钥仅适用于 AES 出站。
- SIP003 `plugin` 按名解析，未实现的名字直接报错；`plugin-opts` 与 Snell obfs 的 host / uri / method 在解析时校验（空白、CR/LF/NUL、超长值一律拒绝，不会拼进伪造请求）；
- 代理节点必须有 `server` 和合法 `port`。静态组成员须能在导入时解析，动态成员通过 `use` 引用已声明的节点订阅。
- 所有规则的 `outbound` 必须通过交叉引用解析；`rule-set` 规则引用的名字必须存在于 `rule_providers`；
- provider 的 `interval ≥ 60`、`http` 必须 https、`file` 必须有 `path`。

## 加载方式

`api::start_proxy_from_yaml` 与 `api::reload_config_from_yaml` 接收 YAML 或 JSON 字符串。TOML 字符串使用 `api::start_proxy_from_toml` 与 `api::reload_config_from_toml`。文件入口为 `api::start_proxy_from_file` 和 `api::reload_config_from_file`，可直接读取 `.rbin`。所有入口均保留订阅声明。重载按完整配置处理，省略某一类订阅表示清空该类订阅。配置校验失败时保留原路由与策略组选择。

`Corduit::new(cfg)` 仅接收 `Config`。含订阅的配置应保留导入器返回的 `ImportedConfig`，交给 `Corduit::from_profile` 和 `reload_profile`。只调用 `reload(cfg)` 会保留实例已有的订阅声明。`initialize_corduit`、`reload_corduit` 与 `test_config` 沿用 `CorduitConfig` 数据结构，参见 [Rust API](Rust-API.md)。
