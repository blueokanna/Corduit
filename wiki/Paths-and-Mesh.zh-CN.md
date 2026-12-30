# 0.5.2 线路与私有组网

[English](Paths-and-Mesh.md) · [方法参考](Methods-Reference.md) · [配置副本](Profile-Workflows.zh-CN.md) · [性能记录](Performance.md)

## 十一项能力核对

| 能力 | 支持范围与核对依据 |
|---|---|
| TUN | SolidTCP、Linux fastun 和 Windows Wintun。Ubuntu 和 Windows Server 2025 来宾均实测持续下载、TCP 回显和 DNS。Windows 另验收了 WFP 动态过滤器和 Wintun 路由恢复。[Wintun 四轮交替对照](Performance.md#windows-server-2025-来宾) |
| System Proxy | Windows 当前用户默认连接的 WinINet HTTP 与 HTTPS 代理。一次性来宾已验证真实写入、默认 WinINet 客户端访问、拒绝不兼容重载、保留外部改写和正常停机恢复。通知失败与恢复重试另有[状态测试](../src/runtime/system_proxy.rs)。|
| Mesh / WireGuard | 本地名单、双栈主机、服务端口授权、UDP 直连、认证 ICE 和可选中继。另有托管 Tailscale / Headscale 模式。私有联系人消息使用 Corduit 自定义格式。|
| DERP Relay | 已用 Tailscale `v1.104.4` 的两个独立 `derpserver` 验证跨区域、节点重连、单侧主区域故障、对端重启后首包恢复、证书固定、Ping/Pong、大包及撤权。下文说明区域和队列边界。|
| DoH / DoT / DoQ | [Go 对端](../tests/fixtures/dns)覆盖直连和显式代理、加密传输、QUIC 关联及路由变化。可用传输取决于构建特性。|
| DNSSEC | [本地校验测试](../src/dns/verification.rs)接受有效签名，对置位 AD 的篡改数据仍拒绝。实际部署需配置可信锚和正确系统时间。|
| FakeIP | A 地址租约、反查、排除规则、过滤模式和重载。排除地址池和实际网卡的定向广播，保留所在网段中的合法 `.255` 主机。可用[慢上游压力测试](../tests/tun_dns_pressure.rs)验证本地应答与上游排队隔离。|
| IPv4 / IPv6 双栈 | DNS 双查询、独立 UDP 套接字、私有网双栈地址和服务双向回包。覆盖的测试网络见本文末尾。|
| Clash / Mihomo | 支持已实现的代理、代理组、规则、提供器和 DNS 配置。可通过[导入测试](../src/engine/config/import/tests.rs)核对兼容字段。完整配置应先离线校验。|
| sing-box | 严格转换监听、部分出站、选择组和路由条件。以 `1.14.11` 核对配置和代理链。未知字段或无法保持的语义会报错。|
| Base64 / URI | 支持明文列表和一层标准 Base64 或 Base64URL 包装。每份文档最多 16 MiB、10,000 个链接。列表中的不支持项会使整次导入失败。|

导入 sing-box 时，只有出站的节点列表缺省使用 `127.0.0.1:7890` 的 mixed 监听。显式空入站会报错。未指定 `route.final` 时保留原列表的首个出站，内部补充的直连节点不参与用户引用解析。VLESS 省略 TLS 块时使用明文 TCP，省略 `packet_encoding` 时使用 XUDP，显式空字符串关闭该封装。VMess 默认使用普通模式。详见[转换器与测试](../src/engine/config/import/sing_box.rs)。

## 配置网站和应用分流

进程内调用 `profile_copy` 时传入原始配置 `source`，再从 `text`、`file`、`url` 中选择一个来源。返回的副本需由宿主审核并启动或重载。Rust 宿主可调用 `ProfileEdits::from_file` 或 `ProfileEdits::parse_rules`。显式 `rule_format` 不能与 `routes_only: true`、`module: true` 或 Quantumult X 资源选择一起使用。

```json
{
  "source": "rules: ['MATCH,DIRECT']",
  "rule_format": "csv",
  "text": "type,payload,outbound\nDOMAIN-SUFFIX,media.example,REJECT\nPROCESS-NAME,editor.exe,DIRECT",
  "rule_presets": [{"name":"airlane", "target":"DIRECT"}]
}
```

| 文件类型 | 结构 |
|---|---|
| `.json`、`.yaml`、`.yml`、`.json5`、`.hjson` | 数组或仅含 `rules` / `payload` 数组的对象。条目可用规则字符串、原生规则对象或 `match` 与 `action` 对象。|
| `.toml` | `rules = ['DOMAIN,site.example,DIRECT']` 或等价的对象数组。|
| `.ndjson`、`.jsonl` | 每个非空行是一条独立 JSON 记录。字符串规则须带 JSON 引号。|
| `.csv` | 支持 `type,payload,outbound`、`type,payload,target`、`type,payload`、`match,action,outbound`、`rule`。一行一条记录，列内逗号需加引号，两列条件需提供外部 `target`。|

文件按扩展名选解码器。已指定的格式出错会终止导入。单份规则文档最多 16 MiB、100,000 条。规则按照来源顺序参与匹配，终止规则放在最后。`profile_presets.applications` 每项依次给出标识、域名后缀、进程名。`airlane` 匹配 `airlane.cloud` 及其子域、`AirLane` 和 `AirLane.exe`。另有 `openai`、`claude`、`github`、`telegram`、`discord`、`steam`、`youtube`、`netflix`、`spotify`。这些预设离线展开，用户指定目标。进程规则要求入站或宿主提供进程元数据，包名依赖平台支持。

在规则模式下，HTTP、SOCKS5 和 mixed 监听器可以按本机应用选线。客户端与监听器的地址都必须是回环地址。Windows 使用 IP Helper，Linux 和 Android 使用 `/proc`。远程客户端、权限不足或归属不明时，进程条件不命中。TUN 使用原始流量的地址。进程名不能用于身份认证。建议为无法识别的应用设置明确的兜底规则。

同一 HTTP 连接上的每个请求或 HTTP/2 流都按当时生效的规则选线。SOCKS5 UDP 使用首个合法数据报的发送端查询进程，因此 TCP 控制连接和 UDP 可以由不同应用建立。规则重载不会改道已经建立的 TCP 隧道。详见[进程归属与缓存](Rules.md#进程归属与缓存)。

## 决策树与固定出口

下面的配置使用保留域名和本机端口。部署时将代理端点替换为已获授权的服务。按站点限制出口时，为无法通过链路的 UDP 显式配置拒绝策略，避免匹配后续直连规则。

```yaml
mixed-port: 17890
proxies:
  - { name: primary, type: socks5, server: 127.0.0.1, port: 1081 }
  - { name: backup, type: socks5, server: 127.0.0.1, port: 1082 }
  - { name: gateway, type: http, server: gate.example, port: 3128 }
  - { name: fixed, type: http, server: exit.example, port: 3128 }
chains:
  - name: office
    entry: primary
    alternate-entries: [backup]
    via: [gateway]
    exit: fixed
    disable-udp: true
policy-tree:
  entry: start
  classifiers:
    internal: DOMAIN-SUFFIX,corp.example
    editor: PROCESS-NAME,editor.exe
    tcp: NETWORK,TCP
  actions: { tunnel: office, deny: REJECT, local: DIRECT }
  nodes:
    start:
      - { when: internal, next: restricted }
      - { when: editor, next: restricted }
      - { then: local }
    restricted:
      - { when: tcp, then: tunnel }
      - { then: deny }
```

`when` 引用无动作的规则条件。`then` 选择动作，`next` 调用子表。子表没有合适结果时返回父表继续匹配。入口先于顶层 `rules` 运行，缺少顶层后续规则时入口必须有默认动作。导入时检查循环、不可达节点、未使用声明和展开预算。最多 1,024 个节点，条件和动作各最多 4,096 项。编译后复用索引、DNS 预算、Wasm 燃料与命中计数。

每条链可提供最多 8 个入口选项和 6 个中间节点。省略 `via` 可直接从入口前往出口。每个入口生成一条完整的 Relay 链，切换时保留中间节点和出口。代理链依赖每一跳支持目标传输，UDP 不兼容时路由器继续检查后续规则。多跳会增加时延，入口和出口仍能观察各自相邻连接。

声明多个入口时，生成的 Fallback 使用 `passive: true`，按真实拨号结果判断可用性，不会在启动时访问探测站点。连续失败两次的路径在接下来 30 秒内让位给可用路径，成功后重置记录。所有路径都处于退避期时，仍可按顺序尝试。手写 Fallback 默认保留主动探测。

在 TCP 业务交付前，瞬时拨号错误可触发重试，认证拒绝会停止尝试。顶层被动组最多尝试 8 次，普通自动组最多 5 次。转发时嵌套组共享外层次数和 5 秒重试窗口。窗口限制下一次拨号的启动时间，单次拨号仍有独立超时。已发送的业务数据不会重放。[Windows 六轮验收](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-profile-routing.txt)用官方 sing-box 检查了每一跳的目标，主入口停止后成功经备用入口和原有两跳传输。

通过 `explain_route` 传入 `{"domain":"portal.corp.example","port":443,"network":"tcp"}`。返回 `outbound`、`steps` 和 `truncated`，最多记录 256 步，可附加 `ip`、`process_name`、`process_path`。预览可能按规则解析 DNS，不会建立目标连接、累积命中计数或消费拒绝限速额度。

## 两台设备组成私有网

在两端分别通过进程内 FFI 调用 `generate_mesh_key`，将 `node_key` 保存到各自的私密配置，仅通过可信渠道交换并核对 `public_key`。不要把私钥写入订阅、日志、URL 或问题报告。以下是发布本机服务一侧的配置模板，尖括号需要替换。

```yaml
socks-port: 17890
proxies:
  - name: private
    type: tailscale
    node-key: "<本机 node_key>"
    mesh:
      addresses: ["100.64.7.1", "fd01:7::1"]
      listen-port: 42000
      peers:
        - name: laptop
          key: "<对端 public_key>"
          addresses: ["100.64.7.2", "fd01:7::2"]
          allow-services: ["tcp/8443"]
    mesh-inbound:
      - { network: tcp, port: 8443, target: "127.0.0.1:443" }
rules:
  - DOMAIN-SUFFIX,mesh,private
  - IP-CIDR,100.64.7.0/24,private,no-resolve
  - IP-CIDR6,fd01:7::/64,private,no-resolve
  - MATCH,DIRECT
```

访问端使用自己的私钥和发布端的公钥。将 `endpoints` 中的文档地址换成发布端实际可达的 UDP 地址，删除不可用的地址。只访问服务时可以让系统分配本机 UDP 端口。这个例子只需发布端有可达的固定端点。

```yaml
socks-port: 17890
proxies:
  - name: private
    type: tailscale
    node-key: "<本机 node_key>"
    mesh:
      addresses: ["100.64.7.2", "fd01:7::2"]
      peers:
        - name: office
          key: "<对端 public_key>"
          addresses: ["100.64.7.1", "fd01:7::1"]
          endpoints: ["192.0.2.10:42000", "[2001:db8::10]:42000"]
rules:
  - DOMAIN-SUFFIX,mesh,private
  - IP-CIDR,100.64.7.0/24,private,no-resolve
  - IP-CIDR6,fd01:7::/64,private,no-resolve
  - MATCH,DIRECT
```

用 `Config::import_yaml` 校验这两份本地配置，或者通过进程内 `start_proxy_from_yaml` 分别启动。`profile_copy` 会拒绝含私有设备名单的配置，`test_config` 接受引擎的 JSON 结构。访问端用 SOCKS5 代理端解析将 `office.mesh:8443` 交给内核，也可使用 `100.64.7.1:8443` 或 `[fd01:7::1]:8443`。若本机服务使用 HTTPS，证书需匹配客户端访问的主机名。不要关闭证书校验。

- 每个私有网可声明 1–256 个对端，设备名、公钥、地址不得冲突。每个设备每个地址族最多一个主机地址，IPv4 可用私网或 CGNAT，IPv6 使用 ULA 且 MTU 至少为 1,280。每台对端最多 16 个 UDP 端点。没有中继时，至少需要对端端点或固定监听端口，并确保双方有初始互达途径。
- 规则模式下，局域网保护仅对所选私有出站名单内、与本机地址族匹配的对端主机放行。上例中的 `/24` 和 `/64` 用来选择规则，不能授予整个网段的访问权。其他局域网主机、其他出站、全局模式和直连模式保留原有局域网保护。重载名单时同步替换精确主机索引。
- `allow-services` 仅授权当前设备对本机发布的 `tcp/端口` 或 `udp/端口`。每项发布至少需要一份授权。更换公钥或撤销权限需更新本地名单。远程订阅不得设置私有名单、本机服务映射或状态文件。
- 发现消息只提供候选端点。Kademlia 按 XOR 距离查找，每桶 8 项，每轮至多查询 3 个邻居，每次查找最多 12 个。Gossip 定期交换联系人，Flood 最多继续传播两跳。发现信令使用方向独立凭据、序列号和 120 秒时钟窗口。保持设备时钟同步。接收端仅在已配置身份通过对应 ICE 事务后提升候选。私有信令和 CONNECT / ACCEPT / SYNC 时序用于 Corduit 节点间协作，尚未证明与通用 libp2p 或 WebRTC 栈互通。

### NAT 和中继选择

`mesh.stun` 可列出最多四个 `IP:端口`。`cloudflare-stun: true` 会在网络连接建立时解析 `stun.cloudflare.com:3478`，各取一个可用 IPv4 和 IPv6 地址。STUN 服务会看到来源地址，返回的映射需经过对端连通性检查。地址经常变化的设备可借助其他可信联系人或已配置的 DERP 协调打洞。对称 NAT、严格防火墙和双方都缺少可达初始地址的情况可能阻止直连。

在 `mesh` 下添加 `derp` 可启用中继。单区域可直接写 `derp: {host: relay.example, port: 443}`。多区域使用下列结构，并在每个对端用 `home-derp` 指定其主区域，省略时使用本地主区域。

```yaml
derp:
  home: 1
  redundant-udp: false
  regions:
    - id: 1
      nodes: [{host: relay-a.example}, {host: relay-b.example}]
    - id: 2
      nodes:
        - {host: relay-c.example, port: 443, ipv4: "192.0.2.12", ipv6: "2001:db8::12"}
```

示例使用文档保留地址，部署时换成实际中继地址。私有节点的 `host` 可以是域名或 IP。仅当 `host` 为域名时可另填 `ipv4`、`ipv6`，每个字段限一个对应地址族的单播地址。设置其中任意一项后只拨号到列出的地址，省略的地址族也不再查询 DNS。TLS 仍使用 `host` 作为服务器名称，HTTP 也保留原主机名。某个地址的 TCP、TLS、HTTP 升级或 DERP 身份认证失败时，剩余地址共用原截止时间和同一套证书要求。

每个区域最多 8 个节点，最多 8 个区域。默认执行 TLS 证书校验，`pin` 可指定可信渠道核对过的叶证书 DER 的 64 位十六进制 SHA-256 摘要。轮换固定证书前应同步配置。

默认情况下，仅发起访问的设备保持主区域连接，其他区域按需连接，空闲 90 秒后回收。发布 `mesh-inbound` 服务或启用 `redundant-udp` 的设备会与**所有已配置区域**保持连接。每个中继都能看到设备的来源地址和公钥身份。每区域使用一个工作线程和两个队列。队列容量按 MTU 计算，每个方向最多 128 包、256 KiB 载荷。省略 `mesh.derp` 即可关闭全部 DERP 连接。

`redundant-udp: true` 要求至少两个独立区域。双向保护需要两端同时启用。未分片的内层 UDP 数据报仅加密一次，两个中继队列共享密文，各自保留连接标识。接收方通过 WireGuard 会话计数器去重。IP 分片、TCP、直连 UDP、发现、握手和保活仍走单条路径。队列饱和、对端不可达或多个区域同时离线仍可能造成丢包。应选用故障域独立的区域，并预留最高两倍的 UDP 中继带宽。

新联系人通过 ICE 或已验证的端点发生变化后，下一轮 Gossip 调度提前至 250 毫秒内，常规周期仍为 3 秒。尚无已验证路径时，新学习的地址最多追加两次探测，间隔 750 毫秒。新候选优先，每次探测使用独立事务标识。

发布端通过收到有效 WireGuard 握手的区域回复，等新密钥下的首个传输包通过认证后才采用该回程区域。每 30 秒发起心跳，下一周期仍未收到匹配的 Pong 时重连。握手期间另有绝对超时。队列满、包过期、配置代次或服务授权变化都可能导致丢弃。

WireGuard 建立会话前，私有设备可借助 DERP 协调 UDP 直连。加密的 `FOUND`、`ACCEPT` 和 `SYNC` 都经请求到达的区域返回。`CONNECT` 超过 5 秒无应答后，下一次调度可尝试其他已配置区域。即使只发起访问，也可能因此多开中继连接。发现消息不会改写 WireGuard 回程区域。双栈候选可用时，若第一次探测仍未通过 ICE 验证，驱动会在 750 毫秒后尝试另一地址族。

每条通过认证的 TLS 连接都有独立的本地标识。即便在原区域重连，也要重新完成 WireGuard 握手。队列中的密文和 `PeerGone` 事件始终绑定原连接。启用 UDP 冗余后，未过期的会话在握手期间仍可通过健康的备用区域传送数据报。先到的副本可以确认会话密钥，原握手连接仍然可用时，回程继续沿用该连接。8 个区域线程的上限包含正在退出的线程。

私有网遇到不可用或健康异常区域时按配置的区域编号选用可用备用区域。`PeerGone` 只影响该区域上的相应对端，握手超时也可切换区域。托管模式由控制面决定区域。双方仍需能连接同一个可用区域。DERP 可见连接和路由元数据，WireGuard 负责业务载荷保护。

托管 Tailscale 的 `DERPMap` 采用独立语义。节点中缺省或为空的 `IPv4`、`IPv6` 允许该族 DNS 回退，`none`、错误地址或地址族不符会禁用该族。优先尝试固定地址，最多再尝试 8 个去重、交错排列的 DNS 候选。仅含 `STUNOnly` 节点的区域不能转发数据。`NoMeasureNoHome` 禁止选为本地主区域，即使本机没有合格主区域，也可以连接指定该区域的对端。

Rust 调用方可继续使用 `DerpRegion { id, nodes }` 和 `Netmap { self_node, peers, derp }`。`Netmap::apply` 保留本地主区域候选。如需在增量更新时保留对端专用区域，使用 `ControlMap::apply`，再通过 `ControlMap::region(id)` 查询两类区域。

托管模式的 `state-file` 包含明文私钥，每个身份应使用私有目录中的独立文件。文件为不超过 16 KiB 的非空 JSON 对象，仅接受 `machine_key`、`node_key` 和 `disco_key`。缺失的密钥可生成，重复、未知或格式错误的字段会导致校验失败。带公钥前缀的值不能用作私钥。写入时在同目录独占创建临时文件，同步内容后再改名替换。Unix 创建权限为 `0600`，Windows 请通过目录访问控制列表限制读取权限。

区域 Pong 只证明本机与服务器之间可通信。UDP 直连、DERP 和 TURN 上的私有对端独立跟踪 WireGuard 应答。收到业务数据后，若 10 秒内没有业务回包，会发送一次空保活。收到 `PeerGone` 或发出业务包后 15 秒没有认证传输应答，下一次出站业务触发重新握手。连续发包和 ICE 验证成功都不会推迟应答期限。

来自新端口的认证 ICE 请求会触发回程检查。只有从该地址收到事务匹配的认证应答，才会提升这个 ICE 候选。原直连路径从上次验证成功起最多保留 25 秒。握手队列另有 25 秒包龄限制，每个对端最多暂存 64 包、256 KiB，发出前复核路由归属。服务回包不进入该队列。旧会话可接收迟到的认证包，不能恢复已撤下的发送路径。应答方收到新密钥下首个有效传输包后才使用新会话发送。无待发业务时停止握手重试。

`mesh.turn` 接受 `server`、`username`、`password`，使用 UDP 长期凭据、分配和权限刷新。强制 TURN 要求同地址族、合计最多 32 个固定对端端点，每个对端至少一个，MTU 不超过 65,344。它与 DERP、STUN 和 Cloudflare 发现互斥。TURN 和 DERP 都依赖外部服务，默认配置均不启用。

进程内调用 `mesh_status` 并指定 `tag`。快照只读取已运行的驱动，包含监听端口、映射、TURN 状态、区域和设备。`derp_regions` 中的 `connections`、`pings`、`peer_gone`、`send_drops`、`receive_drops` 按当前区域线程累计。`last_ice_ms_ago` 记录上次认证检查，`selected_derp` 表示选择的区域，`session_valid` 只表示会话密钥尚有效。请用实际服务请求确认端到端可达性。

## 代理服务器的 IPv6 连接

`server` 可填域名、`2001:db8::7` 或 `"[2001:db8::7]"`，端口仍单独填 `port`。使用域名时需允许 `dns.ipv6`。要让 TUN 客户端收到 AAAA 应答，还需启用顶层 `ipv6: true`。Fake-IP 地址池分配 IPv4 地址。下例把已知 IPv6 地址仅用于代理拨号，保留节点域名。部署时替换文档地址，并检查普通 `hosts` 中是否已给同一主机设置更高优先级的映射。

```yaml
ipv6: true
dns:
  ipv6: true
  proxy-server-hosts:
    edge.example: '2001:db8::7'
```

双栈串行 TCP 拨号将另一地址族的首个地址放在第二位，第一次尝试最长 3 秒，所有候选共享总时限。开启 `tcp-concurrent: true` 后，Windows 和 Unix 在拨号线程上[同时等待最多四个连接](../src/common/socket/race.rs)，为后续地址预留时间。选出可用连接、取消或超时时，返回前会关闭其他套接字。Hysteria、Hysteria2、TUIC、ShadowQUIC、MASQUE 和 NaiveProxy 的 QUIC 拨号在可恢复的传输错误后尝试其他地址，证书和协议错误终止连接。

SOCKS5 UDP 沿用控制连接协商的地址族。原生 SS 和 SSR 在同一网络、同一出站的当前 DNS 答案中优先使用 60 秒内成功连接的 TCP 对端。仅发送 UDP 时，系统可能允许向不可达的首选地址发包。内核不会向多个地址重放业务数据。已知只有 IPv6 可达时可直接填 IPv6 地址或使用上述映射。[官方 sing-box 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ipv6.txt)覆盖 HTTP、SOCKS5 和 Shadowsocks，每轮 18 种组合，包含固定 IPv6 后的 UDP 首包。

## Windows 系统代理与测速

Windows 宿主先启动回环 HTTP 或 mixed 监听，再经进程内 FFI 调用 `enable_system_proxy` 并传 `port`。`is_system_proxy_enabled` 查询本实例是否仍拥有设置。更改监听器前先调用 `disable_system_proxy`。启用时合并原有活动代理例外与本地地址、私网、链路本地和组播例外。WinINet 的 IPv6 例外使用方括号，例如 `[::1]` 和 `[fd*]`。正常停机时仅在标志、代理地址和例外列表全部匹配本次写入时恢复快照。恢复失败可重试。此接口不改写 PAC 地址、VPN 专用设置或 WinHTTP 机器策略。快照保存在进程内，崩溃后应检查系统设置。[Windows 来宾记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-lan.txt)

保持默认的局域网绕过策略以便附近设备发现和直连。Windows Wintun 为 LocalSend、mDNS、LLMNR 和 SSDP 保留物理组播出口。Linux 上的[官方 LocalSend 双向传输](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-localsend.txt)同时验证了普通路由和严格路由。若显式捕获局域网单播，需另行检查访问策略。跨 VLAN、无线客户端隔离或主机防火墙仍可能阻断发现或文件传输。

鉴权 RPC 的 `measure_speed` 接收 `{"path":"direct"}` 或 `{"path":"proxy","tag":"office"}`。Rust 宿主在阻塞工作线程调用 `corduit::api::measure_speed(None, &cancel)`，指定代理时传入 `Some("office")`。每次测速单独创建 `corduit::common::CancellationToken`。界面由 ArcadiaPlus 等宿主应用提供。代理组实际选择 DIRECT 会报错。同一进程同时只运行一项。

每次使用同一条校验证书的 TLS 会话访问 `speed.cloudflare.com`，查询 `/meta`，下载 8 MiB，上传 2 MiB，必要时按 `/locations` 的 IATA 代码查城市。`latency_ms` 为元数据请求耗时，速率按有效字节和实际传输时间计算。`ip`、`isp`、`city` 属于出口，`server_operator`、`server_city`、`colo` 属于测速节点。缺失字段保留为空。受控 HTTPS 已核对两种路径、字节数和异常响应。

[三次公网验收](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed.txt)使用真实 DLL 和鉴权 RPC。本机临时 sing-box 1.14.11 代理在直连时均记录到 0 次 CONNECT，代理时恰好 1 次。首次验收分别命中香港和洛杉矶节点，观察到不同的 IPv6 出口。后两次两条路径都命中香港，每次共用同一 IPv6 出口。记录省略出口地址、运营商名称和用户城市。速率受公网和测速节点状况影响。填写动态库和 sing-box 的实际路径后，执行 `python -B scripts/check_speed.py --library "$LIBRARY" --sing-box "$SING_BOX"` 可以复测，两条路径合计传输 20 MiB 测速载荷。

宿主可用 `corduit::api::speed_proxy_tags()` 填充代理选线列表。[公网记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-hosts.txt)保留了直连下载 2.35 Mbps 的样本和两次 ArcadiaPlus 经 Flutter Rust Bridge 的实测。每次应用测试还检查了 TLS 握手停滞时的取消行为。测速界面由应用提供，内核没有 `/speed` 页面。

一次测速共用 45 秒预算。连接过慢或停滞时可能无法完成 10 MiB 传输，失败时不显示估算速率。[后续联调](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia.txt)中直连在约 45 秒后失败，未记录具体阶段。使用同一 DLL 单独复测，直连香港、代理洛杉矶的下载分别为 65.92、2.02 Mbps。两条路径选到了不同机房，不能用这次速率之比推算代理开销。

[2026-12-30 公网复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-ack.txt)分别记录两条路径的结果。系统 DNS 返回了一个回环 IPv4 和两个无法建立连接的 IPv6 地址，直连在建连阶段超时，代理路径在 CONNECT 后的 TLS 阶段失败。给 `check_speed.py` 添加 `--alidns-ipv4` 后，临时内核和 sing-box 均使用 `https://223.5.5.5/dns-query` 查询 IPv4。两次都通过域名证书验证，命中香港 HKG，直连下载和上传为 94.88、36.68 Mbps，代理为 93.90、28.65 Mbps。两条路径共用公网出口，代理记录的 CONNECT 次数分别为 0、1。此选项只影响测试进程，产品不会自动更换用户的 DNS。

测速取消和 DERP 区域退出时会唤醒 DNS 等待方。系统解析可能继续执行，迟到的结果无法触发拨号。每个进程为这些可取消查询提供 32 个名额，解析实际结束才释放。名额用尽立即报错，普通代理查询不占用这组名额。Windows 和 Unix 上，带取消令牌的 TCP 建连每次等待就绪最多 100 ms。完整停机还包含线程调度和清理时间。测速通过同步代理拨号时，取消信号只作用于本次调用，覆盖域名和 IP 字面量。异步协议和复用连接还取决于各自的取消实现。

[较早的取消修订版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-cancel.txt)的直连和代理均使用 IPv6。直连香港下载/上传为 57.49/28.99 Mbps，代理洛杉矶为 2.51/11.66 Mbps。两次出口不同，临时 HTTP 代理分别记录了 0 次和 1 次 CONNECT。

[TLS 调整后复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-native.txt)，系统 DNS 下两条路径仍失败。启用 `--alidns-ipv4` 后，RPC 直连下载/上传为 83.29/76.29 Mbps，代理为 97.41/72.96 Mbps，共用 IPv4 出口，均命中香港测速节点。ArcadiaPlus 两版 DLL 的两路测速也都完成。代理仅监听 IPv6 回环，公网出口为 IPv4。这次复测无法确认当前公网 IPv6 连通性。

## 复测入口

使用 Python 3.12 或更高版本，设置 `LIBRARY` 为动态库路径，在 PowerShell 执行 `python -B scripts/check_mesh_guide.py --library "$env:LIBRARY"`。[脚本](../scripts/check_mesh_guide.py)在两个独立进程中加载上面的发布端和访问端 YAML，只为发布端固定 UDP 端口。测试生成临时密钥、分配端口，用本机 TCP 服务代替 HTTPS，无需外网。[Windows 三轮实测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-mesh-guide.txt)分别通过 IPv4 和 IPv6 回环运行中英文示例。使用 `.mesh` 域名及两种组网地址共建立 36 条 TCP 连接，双向各 32,771 字节和服务端 FIN 均正确。

[Windows 故障恢复复测](../benches/records/2026-12-30-recovery/windows-hot11-network.txt)通过 156 项联合测试。[Linux 复测](../benches/records/2026-12-30-recovery/linux-hot11-network.txt)覆盖端口保持、端口改写、首次 ICE 探测丢失、IPv6 及会话期间更换 SNAT 端口。两端均通过同一组 19 项 `derper` 互通。跨区用例核对认证后的回程，发布端延迟注册用例单独检查主区域尚未就绪时的备用路径。

早期记录包括 [135 项联合测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-joint-native.txt)、[123 项联合测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts.txt)、[注册时序问题](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing.txt)、[独立 derper](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-hosts.txt)、[Headscale](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-lan.txt)、[双栈发现](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-lan.txt)和[应用分流](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-profile-lan.txt)。

在装有 Python 3.12+、iproute2、nftables 和 util-linux 的一次性 Linux 环境构建 `cargo rustc --locked --release --lib --crate-type cdylib`，执行 `sudo python3 scripts/check_private_mesh.py --library target/release/libcorduit.so`。[脚本](../scripts/check_private_mesh.py)在独立网络命名空间中运行两个进程。双 SNAT 场景使用两个网关，仅对出站包建立映射，丢弃发往网关自身的未匹配 UDP 包。漫游场景改变一侧网关的端口，另一侧保持可达。测试预先交换初始外部端点，不依赖互联网、账号或中继。

在映射随目的端变化的测试中，第一个网关对本地 STUN 服务器使用端口 42000，对另一台设备使用 42011。设备清单只列出 42000。第二个网关向某个 IP 发包后，在 30 秒内允许该 IP 回包。测试要求对端先通过 ICE 验证 42011 的回程，再发送业务数据。若两侧网关都要求回包地址和端口精确匹配，仍可能无法直连。

[Linux 六种拓扑复测](../benches/records/2026-12-30-recovery/linux-hot15-network.txt)通过 72 次 UDP 交换和 36 条 TCP 流，全程未使用中继。另测漫游时，对端在 8,007 ms 内确认了从 42000 到 42011 的端口变化。确认期间没有发送业务数据。

保持端口的双 SNAT、外部端口分别改为 42001 和 42002 的双 SNAT、路由 IPv6 各完成五轮。每轮两端都通过认证 ICE 并同时发起业务，校验 12 次双栈 UDP 交换和 6 条经 IPv4、IPv6 与 `.mesh` 访问的 TCP 流，每条 TCP 流发送 32 KiB 并核对回包设备编号及完整载荷。[15 轮原始记录与库摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-private-mesh.txt) · [同一动态库的官方隧道客户端互通记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-tunnel-peers.txt)。早期试验中，网关将源端口随机改写为未通告端口时，双方无法取得 ICE 应答。固定端点验收无法证明未知映射下的连通性。

后续构建对上述三种拓扑和单侧端口变更各跑两轮，共校验 96 次 UDP 交换和 48 条 TCP 流。更换一侧网关的 SNAT 映射后，另一端在无业务流量时通过 ICE 将对端端口从 42000 更新到 42011。两轮从开始观察到确认新端点分别用时 7,232 和 7,257 ms，包含等待下一次探测及状态采样的时间。[四种拓扑记录、源码包和动态库摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-roaming.txt)

[加入套接字唤醒的 Linux 构建](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-wake.txt)对四种拓扑各复测三轮，校验 144 次 UDP 交换和 72 条 TCP 流。三轮端口变更确认用时分别为 7,244、7,225 和 7,245 ms。

修订双栈探测后，[Linux 调试动态库](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-ice.txt)在四种拓扑各完成三轮，再次校验 144 次 UDP 交换和 72 条 TCP 流。端口变更确认用时为 7,233、7,247 和 7,247 ms。同一源码包另编译优化版做了[三轮真 TUN 测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-ice.txt)。

DERP 集成测试需要两个隔离的官方 `derpserver`，分别通过 `CORDUIT_DERP_ENDPOINT`、`CORDUIT_DERP_PIN`、`CORDUIT_DERP_SECOND`、`CORDUIT_DERP_SECOND_PIN` 设置回环端点及固定值。`CORDUIT_LOCAL_MESH_IP` 选择当前机器的非回环测试地址。验收用例见[区域线程](../src/engine/outbound/tailscale/relay.rs)、[服务授权](../src/engine/outbound/tailscale/tests/mesh_tests.rs)和[设备发现](../src/engine/outbound/tailscale/tests/discovery_tests.rs)。官方对端已验证固定地址和区域切换。另用本地协议测试服务器验证 IPv4 在 TLS 阶段停滞后通过 IPv6 完成认证与回包，以及本地没有主区域时的对端专用区域转发。[Windows 联合回归、Go 复测与工作区记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-regions.txt)

[Windows 故障复现和复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derp.txt)保留了修复前的失败。只有发起端拒绝主区域证书时，首次请求曾超时。调整发布端监听与认证回程后，六个场景各通过四轮。服务端先发 FIN 时，直连、单区域中继和发起端切换备用区域曾丢失最后 12 字节。修复后，每条双向 TCP 流都校验了 131,081 字节上传、131,101 字节下载和 FIN 后的 12 字节。六轮双栈定向测试及随后 92 项联合回归通过。

主动切断发起端已经建立的 TLS 连接后，切换区域的首个 IPv6 UDP 请求也曾超时。引入连接标识后，六轮测试均验证原区域重连和切换备用区域后的首个请求及后续双栈 TCP 传输。另有 12 轮测试覆盖 FIN 后接收缓冲区跨边界排空、有无唤醒套接字时的取消和区域线程上限。

后续 18 项测试连续完成六轮，覆盖发起端和发布端分别断线、身份文件持久化及双向持续传输。每轮每方向校验 2,048 个有序的 1,420 字节包，发送窗口为 24 个包。两端各使用一条连接，队列丢弃均为零。随后 104 项联合回归通过。

[直连升级验收](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ice.txt)复现了双方主区域信息不一致时的两次超时，以及 IPv4 探测受阻后未尝试 IPv6 的超时。修复后，9 项定向测试连续通过六轮，109 项联合回归通过。另用真实 DLL 在本机接口各复测三轮，入站回复改走共同区域、首次请求超时后换区、IPv4 受阻后改走 IPv6 的双向 ICE 确认耗时中位数依次为 571、6,605、1,324 毫秒。计时从启动服务后开始，包含状态采样。随后经 SOCKS5 校验 18 次 IPv4 和 IPv6 服务回显。上述数字只反映本机测试拓扑。

设置前述两个回环 DERP 的端点和证书摘要后，执行 `python -B scripts/check_mesh_upgrade.py --library "$LIBRARY" --ipv4 "$LOCAL_V4" --ipv6 "$LOCAL_V6"`。填写本机有效的非回环单播地址。省略 `--ipv6` 仅复测两种区域不一致场景。[脚本](../scripts/check_mesh_upgrade.py)在本机提供 STUN 应答，使用两个绑定的 UDP 端口接收并丢弃 IPv4 检查包，无需修改宿主防火墙。

也可用[独立进程验收脚本](../scripts/check_derper.py)自动启动两个官方 `derper`，每个进程使用独立的临时身份和证书，仅监听 IPv4 回环。用 `cargo test --locked --all-features --lib --no-run` 构建测试程序，再将其路径和动态库、`derper` 路径传给脚本。只传 `--derper` 和 `--library` 即可单独验证整区停机恢复，无需预设端点或证书。

```sh
python -B scripts/check_derper.py --derper "$DERPER" --library "$LIBRARY" --suite "$CORDUIT_TEST_BIN" --ipv4 "$LOCAL_V4" --ipv6 "$LOCAL_V6"
python -B scripts/check_derper.py --derper "$DERPER" --library "$LIBRARY" --in-flight
python -B scripts/check_derp_stream.py --derper "$DERPER" --library "$LIBRARY"
python -B scripts/check_derp_idle.py --derper "$DERPER" --library "$LIBRARY"
```

[空闲回收测试](../scripts/check_derp_idle.py)将访问端和发布端的主区域分别设为 1 和 2。[Windows 三轮实测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derp-idle.txt)中，业务停止 100.935 至 100.981 秒后，访问端释放区域 2。90 秒空闲时间从最后一次中继活动起算，期间可能有一次 WireGuard 被动保活。访问端主区域和发布端两个区域的连接各发送三次心跳。下一次 IPv4 请求按需重连区域 2，再验证 IPv6。三轮空闲前后合计 12 次回显全部成功，应用没有重发。

在隔离的 Linux 环境中可执行 `sudo python3 -B scripts/check_derp_cancel.py --library "$LIBRARY"`，需要 Python 3.12+、iproute2 和 nftables。脚本在新网络命名空间内丢弃发往测试端口的 SYN，切回发起用户运行内核。`--case stop` 先在 `/proc/net/tcp` 和 `/proc/net/tcp6` 确认 `SYN_SENT`，再测量停止代理的耗时并检查残留。`--case race` 分别阻断其中一个地址族，在另一个地址族收到首个 TLS 握手字节时检查落选连接是否仍存在。默认各做三轮。

#### 双向 TCP 重传与区域切换

`--in-flight` 在两端启用 `redundant-udp`。每轮先在 IPv4 传输期间停止区域 1，恢复后再在 IPv6 传输期间停止区域 2。每次发起停机前和进程退出后各提交 8 个 UDP 请求，要求每个请求均送达且只回显一次。原 TCP 连接须在 25 秒内收齐每方向 524,319 字节及双向 FIN。下表计时包含剩余数据的传输。失效链路丢弃副本时，即使另一份已送达，区域队列丢弃计数仍可能增加。

| 测试 | 区域停机次数 | UDP 回显 / 请求 | TCP 完成耗时中位数（范围），ms | 每轮队列丢弃数 |
| --- | ---: | ---: | ---: | ---: |
| [Linux 首组完整记录](../benches/records/2026-12-30-recovery/linux-derp-history.txt) | 24 | 384 / 384 | 1,207.5（1,120–3,222） | 0–10 |
| [Linux 连接代次修订](../benches/records/2026-12-30-recovery/linux-hot11-outages.txt) | 24 | 384 / 384 | 1,195.5（176–3,151） | 0–11 |
| [Windows 连接代次修订](../benches/records/2026-12-30-recovery/windows-hot11-outages.txt) | 16 | 256 / 256 | 1,152（1,129–1,184） | 1–6 |
| [Windows 共享密文](../benches/records/2026-12-30-recovery/windows-hot14-outages.txt) | 16 | 256 / 256 | 1,166（1,145–1,214） | 0–7 |
| [Linux 共享密文](../benches/records/2026-12-30-recovery/linux-hot15-outages.txt) | 24 | 384 / 384 | 1,227（332–3,204） | 0–10 |
| [Windows 同一动态库复测](../benches/records/2026-12-30-recovery/windows-hot15-outages.txt) | 16 | 256 / 256 | 1,172.5（1,145–1,216） | 0–7 |
| [Windows TCP 半关闭修复后](../benches/records/2026-12-30-recovery/windows-hot24-outages.txt) | 16 | 256 / 256 | 1,164.5（1,142–3,134） | 0–10 |

Linux 首组记录保留了早期失败。首轮 16 个请求全部送达，丢失 1 个回包。后一版在 13 次有记录的中断中送达 188/208 个请求，另有一轮在停机前即未通过回程校验。IP 栈现按已有套接字容量分批收包。发送队列满时，工作线程最多等待 100 ms，唤醒后重新核对关联。收包循环不等待队列腾出空间。以下历史测量中，每个数据报只走一条中继路径。

[Linux 三轮实测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dual.txt)使用两个独立的 Tailscale `derper` 进程，均监听回环地址。常规停机测试从区域 1 切至 2 再返回 1。双方确认区域后，双栈 UDP 回显 18/18，区域队列丢弃为零。另测 IPv4 两侧探测都被阻断时，升级到 IPv6 直连的中位数为 1,297 ms。空闲测试中，访问端停止业务 100.233 至 100.399 秒后释放非主区域，下一次双栈交换连同重连耗时 18 至 20 ms。三轮空闲前后共 12 次回显全部成功。

| Linux 停机场景 | 应用不重试时的结果 |
| --- | --- |
| 每条 TCP 连接经历两次中断 | 6 条原连接每次中断均完整传输双向各 262,175 字节，服务端半关闭后的 97 字节及双方 FIN 全部正确。 |
| 每条 TCP 连接经历一次中断 | 另 6 条原连接每方向收齐 524,319 字节。从开始停机到双向收齐耗时 1,127 至 1,177 ms，中位数为 1,167.5 ms，包含剩余传输时间。 |
| 单次中断期间的 UDP | 紧邻停机前提交的请求送达 2/48、回显 1/48。进程退出后立即提交的请求送达 47/48、回显 47/48。分组依据是请求提交给 SOCKS5 的时刻。进程退出时双方可能仍在切区。 |

在上述单次中断试验中，三轮结束时区域队列的累计丢包数分别为 11、5、2。计数包括其他流量。[测试程序](../scripts/check_derper.py)逐包核对 256 字节随机载荷，在服务端统计送达数，在客户端统计回显数，发现重复或损坏就报错。

[修复前](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-race.txt)，普通在途停机 3 轮有 1 轮停滞，另加状态采样的 10 轮有 3 轮停滞。后者两端都已连接同一备用区域，密钥有效，UDP 有回显。用两个独立的 smoltcp 套接字同时丢失累计确认，[复现](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack-reproduction.txt)了 IPv4 与 IPv6 分别停在 4,528 和 4,488 字节的现象。重传后发出的纯 ACK 序列号落到了对端接收窗口之前。

[隧道 TCP 层](../src/engine/outbound/ip_stack/tcp_recovery.rs)按连接保留已发送的最远序列位置。重传游标回退时，仅对落后的纯 ACK 校正序列号并重算校验和。数据段、握手、复位和 FIN 保持原样。执行 `cargo test --locked --lib mesh_tcp_` 可验证双向失包、序列号回绕、地址复用、停止和半关闭。

| 2026-12-30 复测 | 观察结果 |
| --- | --- |
| [官方 derper 1.104.4](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-ack.txt) | 19 项互通通过。三轮 1 → 2 → 1，双方确认区域连接后，双栈 UDP 回显 18/18，区域队列丢弃为零。阻断 IPv4 探测后升级至 IPv6 直连的中位数为 1,360 ms。 |
| [16 轮在途停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-ack.txt) | 32 条原 TCP 连接全部收齐每方向 524,319 字节，双向 FIN 正常。从发起停机到收齐的中位数为 1,212.5 ms，范围 1,152 至 1,815 ms。包含剩余传输时间。 |
| 同一批在途 UDP | 紧邻停机前向 SOCKS5 提交的请求交付 30/256，回显 30/256。进程退出后立即提交的请求交付 238/256，回显 233/256。进程退出时两端可能还没有完成切换。 |
| 同一构建连续停机两次 | 3 轮共 6 条双栈连接，在关闭服务监听端口后保持到第二次切换完成。每次每方向校验 262,175 字节，再校验服务端半关闭后的 97 字节和双向 FIN。两次收齐中位数为 3,197 和 1,199 ms。 |

改用 Courierust 原生 TLS 握手并更新证书加载后，[官方 derper 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-native.txt)通过 19 项。常规停机三轮每次都从区域 1 切换到 2 再返回 1。双方确认区域后的双栈 UDP 回显为 18/18，区域队列丢弃为零。阻断 IPv4 探测后，升级至 IPv6 直连的中位数为 1,313 ms。

[同一版的中断测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-native.txt)中，6 条原 TCP 连接连续经历两次停机，双向内容、半关闭后的 97 字节及 FIN 全部正确。另 6 条在途 TCP 连接每方向收齐 524,319 字节，停机到收齐耗时 1,132 至 1,184 ms，中位数 1,170 ms。停机前和进程退出后立即提交的 UDP 分别回显 2/48 和 48/48。两组按提交时刻划分，应用均未重发。前一版退出后仍有丢包，依赖可靠交付的业务需自行确认。

#### 较早构建的记录

[拨号取消修订版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-cancel.txt)通过 19 项互通，三轮常规停机的 18 次双栈回显全部成功。IPv4 探测被阻止时，三轮都通过 IPv6 升级至直连，耗时中位数为 1,314 ms。

[连续两次整区停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-stream.txt)每轮保持 IPv4 和 IPv6 各一条 TCP 连接，关闭业务监听端口后才中断中继。四轮共 8 条连接均经历 1 → 2 → 1，逐次校验每方向 262,175 字节、服务端半关闭后客户端发送的 97 字节和双向 FIN。两次从发起停机到双向收齐的中位数分别为 3,197 和 1,201.5 ms，包含剩余传输时间。同一构建另外三轮 `--in-flight` 中，停机前的 UDP 回显为 8/48，进程退出后为 48/48。应用没有重发请求。

[独立进程记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper.txt)覆盖 18 项 Rust 互通测试、三轮直连升级和六轮整区停机。停机测试中，两端仅用 DERP，依次经主区、停止主区后的备用区、恢复主区并停止备用区后的主区通信。每次都等两端确认区域连接状态后，各发一次 IPv4 和 IPv6 请求，36 次回显均成功，当前区域线程的收发丢弃计数均为零。测试未覆盖断线瞬间已发出的数据报。

加上 `--in-flight` 可在 TCP 双向传输中停止当前区域，同时在终止进程前、进程退出后各向 SOCKS5 发送 8 个独立 UDP 请求。测试程序不重连、不重发。[四轮带流量停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-transfer.txt)中，IPv4 和 IPv6 各 4 条 TCP 连接全部收齐每方向 524,319 字节并正确结束。从开始停止区域到双向收齐的耗时为 1,160 至 1,198 ms，中位数 1,185 ms，包括剩余数据的传输时间。

紧邻停机前发出的 64 个 UDP 请求仅收到 6 个回显，进程退出后立即发出的 64 个全部收到回显。各轮两个设备的区域收发丢弃计数合计分别为 1、2、0、6，包含其他协议流量。中继队列无法统计远端进程退出时丢失的全部在途数据。对交付有要求的应用应使用 TCP，或为自己的 UDP 消息设计确认和去重机制。

Headscale 0.29.9 的[首组验收](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale.txt)、[连接标识版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-link.txt)、[身份文件修订版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-state.txt)和[双栈发现版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-ice.txt)各通过三轮。每轮使用新的 Linux 网络命名空间、短期测试证书和数据库，启用内置 DERP 客户端校验。防火墙丢弃载荷超过 1 字节的 UDP，保留本机唤醒信号，强制 WireGuard 通过中继。用例检查注册、状态重载、双端网络映射和原始 DERP 帧。两台设备分别向对端 IPv4 和 IPv6 发起 1、37、1,200 字节的回显请求，每组校验 36 次交换。

在装有 Python 3.12+、OpenSSL、iproute2 和 nftables 的 Linux 环境中执行 `cargo test --locked --lib --no-run`。将输出中的测试程序路径和已核验的 Headscale 程序路径传给[验收脚本](../scripts/check_headscale.py)。脚本先隔离网络，随后切回发起 `sudo` 的普通用户运行服务和测试。

```sh
sudo python3 -B scripts/check_headscale.py --headscale "$HEADSCALE" --suite "$CORDUIT_TEST_BIN"
```

[独立 Go 对端](../tests/fixtures/mesh/main.go)与两个 Rust 设备在回环 UDP 上运行。它独立生成临时密钥，核对双向 ICE 请求和应答，发送加密 `Find`，解密 `Found` 并核对事务、时间、目标公钥和端点。Windows 首次运行和随后 12 次复测均通过。这个用例覆盖 Corduit 私有信令中的查询流程。使用已有 `ssh-tun` 测试模块的锁定依赖即可复测。

```powershell
go -C tests/fixtures/ssh-tun build -mod=readonly -o ../../../target/mesh-peer.exe ../mesh/main.go
$env:CORDUIT_MESH_PEER = (Resolve-Path target/mesh-peer.exe).Path
cargo test --locked --all-features --lib private_mesh_go_peer -- --ignored
```
