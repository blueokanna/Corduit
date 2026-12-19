# 规则引擎（Rules）

引擎按运行模式、目标地址及规则顺序选择出站。规则集提供匹配条件，节点订阅向策略组提供成员。原生配置和 Clash 风格配置的字段映射及离线校验见[配置参考](Configuration.md)。

---

## 1. 三种模式

模式有两个来源，**运行时模式优先**：

| 优先级 | 来源 | 取值 |
|---|---|---|
| 高 | 运行时模式（RPC `set_proxy_mode` / FFI 同名字段） | `0`=跟随配置，`1`=global，`2`=direct，`3`=rule |
| 低 | 配置文件 `general.mode` | `rule` / `global` / `direct` |

运行时模式为 `0`（跟随配置）时，才去看 `general.mode`。RPC 把模式切成 `1/2/3` 会立刻生效，直到切回 `0` 或重载配置。

三种模式的实际行为（`routing.rs::match_outbound`）：

| 模式 | 行为 |
|---|---|
| `global` | 本地目标直连。其他目标优先使用 `GLOBAL`，其次为首个选择、测速、回退或负载均衡组，再查找首个普通代理节点。无可用全局出站时拒绝连接 |
| `direct` | 使用配置中第一个 `direct` 出站 |
| `rule` | 按顺序选择首个命中的规则，未命中时使用默认出站。本地目标保留命中的直连或拒绝动作，其他动作改为直连 |

**默认出站**（`resolve_default_outbounds`，每次配置解析时算好，请求时不扫描）：
- `default`：配置里第一个出站；
- `direct`：第一个 `direct` 类型出站，否则字符串 `DIRECT`；
- `global` 按上表中的优先级选择。

`rule` 模式仅在规则表为空时启用第 2.4 节的自动直连策略。本地目标依据原始 IP 或本地主机名判定，嗅探到的域名不会覆盖 IP 目标的本地属性。

---

## 2. 规则表（rules）

配置里的 `rules` 是数组，每条规则：`{ "type", "payload", "outbound" }`。匹配**从上到下**，第一条命中立即生效，后面的不再看。`outbound` 必须能解析到已定义出站（校验器在加载时报错，而不是运行时静默直连）。

### 2.1 规则类型与精确语义

| `type` | payload 含义 | 匹配语义（对照实现） |
|---|---|---|
| `domain` | 完整域名 | 大小写不敏感**精确**相等 |
| `domain-suffix` | 域名后缀 | 匹配**自身 + 所有子域**，且带点边界：`example.com` 命中 `example.com` 和 `a.example.com`，但**不**命中 `notexample.com` |
| `domain-keyword` | 域名子串 | 域名包含该子串即命中（大小写不敏感） |
| `domain-regex` | 正则 | 对整个域名跑正则；**大小写不敏感**（DNS 名字本就不区分大小写，RFC 1035 §2.3.3）——需要区分时用内联 `(?-i)`。编译期校验，非法正则直接报配置错误 |
| `geoip` | 国家/地区码，或定制库里的提供商标签 | 目标 IP 属于该国家/地区即命中（GeoIP 库）；大小写不敏感，`A-Z{2,16}` |
| `ip-cidr` | 目标 IP 段 | 目标 IP 在 CIDR 内（支持 IPv4/IPv6） |
| `src-ip-cidr` | 源 IP 段 | 连接发起方 IP 在 CIDR 内 |
| `src-port` | 源端口 | 端口或端口范围，见下 |
| `dst-port` | 目标端口 | 同上 |
| `process-name` | 进程名 | 匹配进程的**全路径**、**文件名**或**去掉 `.exe` 的名字**（大小写不敏感） |
| `rule-set` | 规则集名 | 交给同名 `rule-provider` 判断（见 4.1 / 4.4） |
| `geosite` | 分类名，如 `netflix`、`category-ads-all` | 域名属于该 geosite 分类即命中（Geo 数据库，见 2.3 节）。与 `rule-set` **不是同一个命名空间** |
| `process-path` | 进程全路径 | 全路径（大小写不敏感）精确相等；`process-name` 只认文件名，这个是钉死可执行文件本身 |
| `network` | `tcp` / `udp` | 连接使用的传输层 |
| `in-port` | 入站监听端口 | 端口语法同 `src-port` |
| `in-type` | `HTTP` / `SOCKS5` | 客户端与之对话的入站协议 |
| `in-name` | 入站 tag | 连接落在哪个入站上 |
| `in-user` | 入站认证用户名 | 该入站认证通过的用户名 |
| `proxy-mode` | `rule` / `global` / `direct` | 命中当前生效模式。注意 `global` / `direct` 模式下规则表根本不参与匹配（模式短路），所以真正可达的只有 `rule`：有些 profile 方言用它表达模式，本引擎的模式是原生的，两者殊途同归 |
| `and` / `or` / `not` | 子规则数组 | 逻辑组合，见下 |
| `match` | 忽略 | 永远命中，一般放最后做兜底 |

逻辑组合规则把条件写在 `rules` 数组里（`payload` 留空）：`and` 要求**全部**子规则命中，`or` 要求**任一**命中，`not` 取反且**恰好**一个子规则。没有子规则的 `and`/`or`、子规则数不为 1 的 `not`、嵌套超过 **8 层**，都在加载时报配置错误——这几种组合要么恒真要么恒假，没有一种能猜出作者本意。

> `geosite` 和 `rule-set` 也容易混淆：前者查的是 `geosite.dat` 里的分类，后者查的是你在 `rule_providers` 里定义并命名的规则集。名字撞车不会互相兜底——引擎在 `Router::new` 时就检查每个 `rule-set` 引用的名字必须存在。

端口规则 payload 支持：单个端口 `53`、范围 `80-90`（含两端）、逗号分隔 `53,80-90,443`。

### 2.2 域名规则的 DNS 行为（重要）

`geoip` 和 `ip-cidr` 需要 IP，但代理流量常常只知道域名。引擎的处理是：

1. 先用已有 IP 试一次；
2. 只有域名时，解析出全部 IP，**逐个**拿去做 geoip/ip-cidr 匹配，任一命中即命中。

路由为地址查询预留 **3 秒**。超时后该地址条件不命中，后续规则仍按顺序执行。A 和 AAAA 使用同一份引擎解析器快照，任一地址族都可命中 IP 规则。

RecurseX 管理正负缓存和过期应答。路由层不再另存固定时长的结果。命中 `nameserver-policy` 后，上游失败、NXDOMAIN 或 NODATA 都不会触发系统解析。仅配置分域上游时，未命中策略的查询在本地失败。没有上游或策略组时，先查启用的静态映射，再按 TUN 状态选择物理 DNS 或系统解析器。参数范围见[配置参考](Configuration.md)。

### 2.3 Geo 数据库：`geosite` / `geoip` / `mmdb`

`geosite` 和 `geoip` 读的不是规则集，而是**数据库**。引擎认三种文件，**按内容判定，从不看文件名**：

| 文件 | 格式 | 提供什么 | 实现 |
|---|---|---|---|
| `Country.mmdb` | MaxMind DB v2 | 按 IP 查国家/地区/提供商 | `engine/mmdb.rs`（自解析，不依赖 libmaxminddb） |
| `geoip.dat` | v2ray `GeoIPList` protobuf | 国家码 → CIDR | `engine/geo/geoip.rs` |
| `geosite.dat` | v2ray `GeoSiteList` protobuf | 分类名 → 域名 | `engine/geo/geosite.rs` |

判定顺序：以 `\xab\xcd\xefMaxMind.com` 结尾 → mmdb；外层「字段 1 = 消息」且内层「字段 1 = 字符串、字段 2 = 消息」→ geosite / geoip；两者都不是 → 拒绝加载并说明。一个叫 `geosite.dat` 的 mmdb 会按 mmdb 加载，反过来也一样：社区分发的文件名从来不可靠。

**去哪找**（每个候选独立加载，装哪个算哪个）：

1. 代码注册的路径 —— `set_default_database_path()`、`set_default_geosite_path()`；
2. 环境变量 —— `CORDUIT_GEOIP_DB`、`CORDUIT_GEOSITE_DB`；
3. 可执行文件同目录 —— `Country.mmdb`、`geoip.dat`、`geosite.dat`。

离线导入只校验规则语法与引用。使用内置 Geo 管理器时，启动与重载会递归检查 `AND`、`OR`、`NOT` 内的 `GEOSITE` 和 `GEOIP` 规则。引用的 `GEOSITE` 分类缺失、为空、无法解码或存在被拒绝的条目，都会导致配置校验失败。重载失败时保留原路由表。同名 `rule-provider` 不能满足 `GEOSITE` 依赖，引用自定义规则集应使用 `RULE-SET`。

`GEOIP,LAN` 和 `GEOIP,PRIVATE` 使用内置特殊用途地址表。其他标签需要完整可用的 `geoip.dat` 分类，或已加载的 MMDB 与可解析的国家或地区代码。MMDB 可用性检查无法证明特定代码一定存在对应记录。运行期可使用 `Router::load_geoip_database(path)` 加载上述三种格式，`Router::load_geosite_database(path)` 仅接受域名分类库。

`GEOIP` 的判定顺序（`GeoIpDatabase::matches_country`）：

1. `LAN` / `PRIVATE` —— 查 IANA 特殊用途表（与 DNS 反污染闸门共用一张表），任何数据库都不参与；
2. `Country.mmdb` 里**有**该地址的记录 —— 以它为准；
3. 否则查 `geoip.dat` 的对应国家码。

只装 `geoip.dat` 的社区系 profile 因此不需要 mmdb；只装 mmdb 的 sing-box 系 profile 也照旧工作。

### geosite-providers

需要沿用自定义分类名时，可在 Clash 风格配置中使用 Corduit 扩展 `geosite-providers`。以下片段将 `GEOSITE,work` 显式绑定到本地 `domain` 规则集。宿主须提供该文件。

```yaml
rule-providers:
  corporate:
    type: file
    behavior: domain
    path: corporate.mrs
geosite-providers:
  work: corporate
rules:
  - 'AND,((GEOSITE,work),(NETWORK,tcp)),DIRECT'
  - MATCH,REJECT
```

导入器按分类名精确匹配，将命中的条件编译为 `RULE-SET,corporate`，保留逻辑层级、规则顺序与目标。未声明的规则集、非 `domain` 类型以及带 `@` 或 `!` 的映射分类会使导入失败。未映射的分类继续使用 GeoSite 数据库。导出原生配置时保留编译后的条件，编辑器应另存原始订阅以便修改映射。

`DOMAIN-REGEX` 支持 `{1,3}` 等含逗号的量词。逻辑规则内的转义括号和字符类中的括号不改变嵌套层级。YAML 中建议使用单引号保留反斜杠。

### GeoSite 条目

Corduit 对 `GEOSITE` 条目的匹配方式如下。

| `Domain.Type` | 语义 |
|---|---|
| `Plain`(0) / `RootDomain`(2) | 后缀：`example.com` 命中自身与所有子域，**不**命中 `notexample.com` |
| `Full`(3) | 精确 |
| `Regex`(1) | 整域名正则，大小写不敏感 |

数据库加载时建立分类名称和字节区间索引。路由表生效前编译并缓存规则引用的分类，未引用的分类保留索引。域名使用倒序压缩前缀树，多个域名可共享后缀路径。IP 集合在构建时合并重叠区间，匹配时通过二分查找定位目标地址。

### 2.4 大陆自动直连兜底

`rule` 模式下规则表为空时，以下两种情况直接走 `direct`：

- 域名以 `.cn` 结尾（含裸 `cn`，大小写不敏感，忽略末尾点）；
- 解析出的目标 IP **不可全球路由**，或 GeoIP 判定为 CN。「不可全球路由」用的是 DNS 反污染闸门那张 [IANA 特殊用途表](Configuration)（含多播、保留段、benchmark、`::ffff:0:0/96`、Teredo/6to4/ORCHID 等）——与 GEOIP 的 `LAN`/`PRIVATE` 伪国家码共用同一份判定，全仓库只有一张表。

**只要规则表非空，这段兜底就被跳过**，一切由你的规则说了算。想要「国内直连、其余走代理」的效果，参考第 5 节把 `cncidr` 等规则集挂进来即可，不必依赖兜底。

---

## 3. 模式怎么切（运行时）

RPC / FFI 提供 `set_proxy_mode(mode)`，参数是整数：`0`=CONFIG、`1`=GLOBAL、`2`=DIRECT、`3`=RULE。非法值会被归一化回 `0`（跟随配置），不会进入未定义状态。查询用 `get_proxy_mode()`，返回当前生效的运行时模式。

---

## 4. Provider：把外部规则和节点拉进来

### 4.1 rule-provider（规则集）

配置 JSON 顶层的 `rule_providers` 数组（与 `rules`/`outbounds` 平级，引擎启动或重载时读取）：

```json
{
  "rule_providers": [
    {
      "name": "proxy",
      "type": "http",
      "behavior": "domain",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/proxy.txt",
      "interval": 86400
    }
  ]
}
```

导入时检查以下字段。

| 字段 | 说明 |
|---|---|
| `name` | 规则集名，`rule-set` 规则用它引用；必须唯一 |
| `type` | `http` 或 `file`；`http` 必须配 `url` 且 **必须 https**（明文 http 拒绝），`file` 必须配 `path` |
| `behavior` | `domain` / `ip-cidr` / `classical`，决定怎么解析文件内容，见下 |
| `interval` | 自动更新间隔（秒），**最小 60**，小于 60 拒绝 |
| `url` / `path` | 数据来源 |

`behavior` 决定 Mihomo 文本及 YAML/JSON `payload` 列表的解析方式。

| behavior | 支持的条目 |
|---|---|
| `domain` | `example.com` 精确匹配，`.example.com` 匹配子域，`+.example.com` 匹配根域及子域，`*` 匹配单个标签。Corduit 还支持 `full:`、`keyword:`、`regexp:` / `regex:`。 |
| `ip-cidr` | IPv4 和 IPv6 CIDR。 |
| `classical` | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`PROCESS-NAME`、`PROCESS-NAME-REGEX`、`PROCESS-PATH`、`PROCESS-PATH-REGEX`、`SRC-PORT`、`DST-PORT`、`NETWORK`，以及嵌套 `AND`、`OR`、`NOT`。IP CIDR 支持 `src` 和 `no-resolve` 参数。 |

Classical 逻辑使用 `AND,((DOMAIN,example.com),(NOT,((NETWORK,udp))))` 这样的格式。每个子规则带括号，`NOT` 只接受一个子规则。载入时会拒绝空组、非法分隔符及超过 100 层或 4096 个节点的逻辑规则。`DOMAIN-WILDCARD` 匹配整个域名，模式限 4096 字节，`*` 匹配零个或多个字节，`?` 匹配一个字节。`PROCESS-NAME-REGEX` 默认忽略大小写，使用 Rust `regex` 语法，Mihomo 的 .NET 正则扩展（例如环视、反向引用）不受支持。

Classical 仍不支持 `GEOSITE`、`GEOIP`、`SRC-GEOIP`、`IP-ASN`、`SRC-IP-ASN`、`IP-SUFFIX`、`SRC-IP-SUFFIX`、`IN-PORT`、`IN-TYPE`、`IN-NAME`、`IN-USER`、`REMATCH-NAME`、`DSCP`、`UID`、`PROCESS-NAME-WILDCARD`、`PROCESS-PATH-WILDCARD`、`MATCH`、`RULE-SET` 或 `SUB-RULE`。逻辑子规则中的括号须按 Mihomo 的原始字符规则成对出现。含可解析目标 CIDR 的规则集仍由 Corduit 路由器在匹配前统一解析，逻辑分支的顺序不控制 DNS 请求。

裸域名现在按 Mihomo 语义精确匹配。需要原来的后缀匹配时，将 `example.com` 改成 `+.example.com`。

规则集按文件内容自动识别。sing-box 源格式 JSON（`{"version":5,"rules":[...]}`）、SRS 二进制格式（均支持版本 1–5）以及 Mihomo MRS 二进制 v1 的 `domain` 和 `ipcidr` 规则都由内容本身决定匹配条件。

sing-box 规则支持域名、源/目标 CIDR、源/目标端口及范围、TCP/UDP、进程名称、进程路径及路径正则，以及 `and`、`or` 和 `invert`。DNS 查询类型、Android 软件包、Wi-Fi、网络接口及 AdGuard 条件会被拒绝。Mihomo classical 支持表中列出的规则类型。MRS 会验证帧中声明的 Zstandard 校验和，携带非零字典 ID 的帧会被拒绝。两种格式均通过 Corduit 的 `file` / `http` provider 加载。

`payload` 数组中每项均须为非空字符串，例如 `{"payload":["example.com","+.example.org"]}`。JSON 和 YAML 均拒绝重复键及 `payload` 之外的字段。sing-box 源格式使用独立的 `version` 和 `rules` 解析路径。规则文本最多 32 MiB，二进制输入和解压结果各限 64 MiB。

HTTP 规则集按名称、`behavior` 和完整 URL 计算 SHA-256，字段间用零字节分隔。缓存位于系统临时目录下的 `corduit/rule-providers/<摘要>.rules`，旧版按名称保存的缓存不再复用。启动时加载规则，后续由 `ProviderUpdater` 按 `interval` 刷新。

例如，`{ "type": "rule-set", "payload": "proxy", "outbound": "PROXY" }` 引用名为 `proxy` 的规则集。启动和重载时，内核会检查所有 `rule-set` 引用，包括 `and`、`or`、`not` 嵌套的子规则。如果名称未在 `rule_providers` 中声明，内核会返回 `Rule references missing provider`。`geosite` 分类由 Geo 数据库提供，无需声明同名规则集。

### 4.2 proxy-provider（代理订阅）

配置 JSON 顶层的 `proxy_providers` 数组：

```json
{
  "proxy_providers": [
    {
      "name": "subscription",
      "type": "http",
      "url": "https://example.com/sub?token=...",
      "interval": 3600,
      "health_check": { "enable": true, "url": "http://www.gstatic.com/generate_204", "interval": 300, "timeout": 5000 }
    }
  ]
}
```

节点订阅的配置约束如下。

- `type` `http`/`file`；`http` 必须 https，`file` 必须配 `path`；
- `interval` ≥ 60 秒；
- `health_check`：可选，`enable`/`url`/`interval`/`timeout`（毫秒）/`lazy`。

节点订阅最多 16 MiB。JSON 支持 `proxies` 对象或顶层数组，YAML 支持锚点和浅合并，TOML 可使用 `[[proxies]]` 或 `proxies = [...]`。JSON 对象的结构如下。

```json
{ "proxies": [ { "type": "ss", "name": "jp-01", "server": "edge.example.org", "port": 8388, "password": "replace-before-use", "cipher": "aes-256-gcm" } ] }
```

内核逐项校验并构建节点。空订阅、无效节点、未知选项、重复名称、保留名称和策略组条目都会使本次更新失败。订阅不能覆盖静态出站、策略组或其他订阅的节点。

严格导入时，`outbounds` 引用静态成员，`use` 引用订阅。展开时先保留显式成员，再按订阅和节点的声明顺序追加成员。定时刷新和强制刷新均同步更新注册表与组成员。

```json
{
  "type": "selector",
  "tag": "PROXY",
  "outbounds": ["DIRECT"],
  "use": ["subscription"]
}
```

`use` 里的名字必须在 `proxy_providers` 里声明过，否则校验器报「references unknown proxy provider」。

### 4.3 两者的热重载语义

重载配置时，内核先解析代理订阅并加载新增或变更的规则集。如果这些数据解码失败，正在使用的配置、规则集、出站和监听器保持不变。加载成功后，内核按以下方式更新。

- **规则集**会复用配置未变的已加载实例，后台仍按 `interval` 刷新。内核在新规则集加载成功后整体替换集合，移除已删除的来源。
- **代理订阅**会先构建完整的出站注册表，再替换旧表。
- **下载与缓存**按订阅独立处理。启动或重载使用待安装配置的 DNS，定时刷新使用活动解析器。每次先联网，只有尚无运行快照且请求失败或返回非 2xx 状态时，才尝试读取并验证缓存。成功响应中的无效配置会直接报错。刷新失败时保留旧快照。节点全部构造成功或规则集编译通过后才替换对应缓存。其他订阅随后加载失败时，已写入的缓存不会回滚。
- **监听器**仅在运行时重新绑定。若新端口启动失败，内核会关闭本次已启动的监听器并尝试恢复旧监听器。若旧端口也无法重新绑定，错误信息会同时说明两次失败。重载已停止的内核不会启动监听器。

### 4.4 二进制与数据库载荷（`.srs` / `.mrs` / `.dat` / `.mmdb`）

rule-provider 的载荷**按内容判格式**（`ruleset::detect`）：扩展名和 `Content-Type` 都可伪造或配错，magic 不会。

| 载荷内容 | 结果 |
|---|---|
| 逐行文本、含 `payload` 数组的 YAML 或 JSON 对象 | 按 `behavior` 解析（见 4.1 节） |
| sing-box 二进制规则集（文件以 `SRS` 开头） | **完整解码**，见下 |
| 另一族二进制规则集（文件是 zstd 帧，帧内 `MRS` + 版本） | **完整解码**，见下 |
| `geosite.dat` / `geoip.dat` | 拒绝：那是数据库不是规则集，报错指路到 `GEOSITE,<分类>` / `GEOIP,<国家>` |
| `Country.mmdb` | 同上，指路到 Geo 数据库 |

#### `.srs`（版本 1–5）

解码后变成与文本规则集同一套可执行规则（`ruleset::HeadlessRule`），因此不需要 `behavior`：

- 支持：`network`、`domain`（精确 / 后缀 / 正则混在一个压缩域集里）、`domain_keyword`、`domain_regex`、`source_ip_cidr`、`ip_cidr`、`port`、`port_range`、`source_port`、`source_port_range`、`process_name`、`process_path`、`process_path_regex`、`and` / `or` 逻辑组合、`invert` 取反。
- 语义：同一条规则内的多个条件是 **AND**，同一规则集里的多条规则是 **OR**——与 sing-box 一致。
- **解不了的条件拒绝整份规则集**，绝不静默丢条件：`query_type`、`package_name`、`package_name_regex`、`wifi_ssid`、`wifi_bssid`、`adguard_domain`、`network_type`、`network_is_expensive`、`network_is_constrained`、`network_interface_address`、`default_interface_address`。把「只对 Wi-Fi 生效」降级成「永远生效」，是替操作员做决定；错误的路由比加载失败难发现得多。报错会点名条件，方便你换一份导出。
- 容错与上限：zlib 解压 64 MiB 上限（防解压炸弹）；每个 count / 长度字段先与剩余字节比对再分配；逻辑嵌套上限 100 层；截断的文件是**错误**，不是「短一点但能用」。

#### `.mrs`（容器版本 1）

整个文件是**一个 zstd 帧**，容器 magic 在压缩流**内部**——所以识别这个格式只能靠帧头的 zstd magic（`28 B5 2F FD`），解压之后才是：

```text
"MRS" 0x01      4 字节：magic + 容器版本
behavior        1 字节：0 = 域集，1 = 地址集
count           i64 大端：载荷条目数
extra length    i64 大端：保留字段长度，随后跳过该字节数
payload         域集 / 地址集
```

两种载荷的布局（均以大端定长整数，不是变长整数）：

- **域集**：`0x01` + `i64`(leaves 个数) + `u64`×N + `i64`(labelBitmap 个数) + `u64`×N + `i64`(labels 字节数) + 原始字节。这就是本引擎与 sing-box 共用的那棵压缩树的另一种序列化，读取时复用同一套 rank/select 索引；
- **地址集**：`0x01` + `i64`(区间数) + 每区间 `(16 字节起, 16 字节止)`，IPv4 以映射形态存放，读取时反映射回 IPv4 再与目标比较。

域集的键用的是另一套标记：`+` 表示「该域名之下任意深度」（后缀），`*` 表示「任意一个标签」（并带回溯）。因此 `.mrs` 的域集走 `SuccinctSet::has_wildcards`，单标签通配、后缀通配与精确匹配都在同一次遍历里判定，语义与写它的工具一致（包括它的回溯栈）。

边界与拒绝：容器版本不是 1、behavior 不是 0/1、inner magic 缺失、count 为 0、计数与实际字节矛盾、zstd 解压超过 64 MiB —— 一律报错并点名，不会退化成「空规则集」。behavior 的 `classical` 在该格式里没有二进制编码，报错会直接说「behavior 2」。

> 有两点刻意的差异：`behavior` 只描述**文本**怎么读，二进制载荷自带类型，两者不一致时以载荷为准（并记一条 debug），不会像上游那样直接拒绝整份文件；`.srs` 与 `.mrs` 的域集都按文件里的编码原样求值，不互相改写。

> **无 C 依赖**：`.mrs` 的 zstd 解压在仓库内实现（`ruleset::zstd`，纯 Rust、无 `unsafe`），因此两种二进制规则集都不需要 C 工具链。解码器的正确性由 `tests/data/zstd` 下参考编码器产出的固定向量逐字节验证：空帧、单字节、短文本、RLE、不可压缩数据、规则集形态文档、以及跨 128 KiB 块边界的多块输入。

---

## 5. 对照第三方规则集

公开的规则集大多以「一行一条（可带 `payload:` 前缀）」的形式分发。Corduit 的 rule-provider 三种 behavior 正好一一对应：

| 文件内容 | Corduit `behavior` |
|---|---|
| 域名后缀 / 关键词 / 正则（`proxy.txt`、`direct.txt`、`apple.txt`、`google.txt`、`gfw.txt` 等） | `domain` |
| CIDR 列表（`telegramcidr.txt`、`cncidr.txt`、`lancidr.txt`、`private.txt` 等） | `ip-cidr` |
| 逐行写全类型的混合文件（`DOMAIN,...`） | `classical` |

**典型配置**（rules 顺序即优先级：直连 → 广告/私网 → 需要代理的 → 兜底）：

```json
{
  "rule_providers": [
    { "name": "direct", "type": "http", "behavior": "domain",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/direct.txt", "interval": 86400 },
    { "name": "private", "type": "http", "behavior": "ip-cidr",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/private.txt", "interval": 86400 },
    { "name": "cncidr", "type": "http", "behavior": "ip-cidr",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/cncidr.txt", "interval": 86400 },
    { "name": "proxy", "type": "http", "behavior": "domain",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/proxy.txt", "interval": 86400 }
  ],
  "rules": [
    { "type": "rule-set", "payload": "direct", "outbound": "DIRECT" },
    { "type": "rule-set", "payload": "private", "outbound": "DIRECT" },
    { "type": "rule-set", "payload": "cncidr", "outbound": "DIRECT" },
    { "type": "rule-set", "payload": "proxy", "outbound": "PROXY" },
    { "type": "match", "payload": "", "outbound": "PROXY" }
  ]
}
```

两个注意点：

- 这类文件的域名条目是「后缀」语义（`example.com` 匹配自身与子域），正好是 Corduit `domain` behavior 的默认处理，**不需要改文件**；
- 想彻底复刻「国内直连、其余走代理」的顺序，就按上面这样把 `cncidr`/`private` 挂在最前面（直连）、`proxy` 挂在代理组前面（走代理）、最后 `MATCH` 兜底。规则表非空后，内置的「大陆直连」兜底自动让位。

> 上面的 URL 是占位地址。任何按这三种格式之一分发、且能通过 **HTTPS** 拉取的规则集都可以直接换进去（明文 http 会被拒绝加载）。

---

## 6. 后台 ProviderUpdater

引擎启动（`Corduit::start`）时启动一条专用线程（`provider-updater`），默认每 **60 秒** tick 一次，做三件事：

1. 代理订阅：按各自的 `interval` 刷新（`update_if_needed`）；
2. 规则集：按各自的 `interval` 刷新；
3. 健康检查：对启用了 `health_check` 的代理订阅跑延迟探测。

每次启动更新线程时创建独立的取消令牌。`stop` 唤醒等待中的线程，已开始的读写可继续完成。重启后旧线程的退出不会清除新线程的运行状态。刷新成功后，订阅节点和规则集直接应用到运行中的引擎。类型化配置若在组内显式列出某个订阅节点，移除该节点的刷新会被拒绝。允许成员随订阅变化时应使用 `use`。

---

## 7. 策略组：选择、健康检查与防抖

严格配置导入支持以下四类策略组。

| 组类型 | 每次选谁 | 关键选项 |
|---|---|---|
| `selector` | 用户手选的那个（没有则第一个成员）；健康状态只上报不干预 | — |
| `url-test` | 实测延迟最低的可用成员，带 **tolerance 防抖** | `url`（默认 `http://www.gstatic.com/generate_204`）、`interval`（秒）、`timeout`（毫秒）、`tolerance`（毫秒，默认 **50**） |
| `fallback` | 按配置顺序第一个可用成员 | `url`、`interval`、`timeout` |
| `load-balance` | 由 `strategy` 决定 | `round-robin`（默认）、`consistent-hashing`、`sticky-sessions`、`smart` |

`url-test` 默认保留 50 ms 切换容差，以减少延迟接近时的反复切换。设置 `tolerance: 0` 可关闭该容差。

`load-balance` 默认按连接轮转。`consistent-hashing` 对目标主机名做 FNV-1a 哈希，`sticky-sessions` 还将目标端口计入哈希键。可用成员变化时，命中结果可能改变。严格导入拒绝未知的 `strategy` 值。

### Smart 自适应选择

原生配置使用 `load-balance` 和 `strategy: smart`。Clash 风格配置还可使用 `type: smart`，此时不能再指定 `strategy`。`url` 或 `urls` 可配置 1 至 8 个不同的 HTTP(S) 探测目标。同一成员的探测按顺序执行。选路优先使用主机和端口均匹配的样本，随后使用同一地址族的样本，缺少对应数据时使用全部探测结果。IPv4 映射 IPv6 地址按 IPv4 归类。远端 DNS 解析的最终地址族可能不可见。

最近一轮探测超过三个探测周期且超过 30 秒时，该成员按无样本处理，下一轮重新计算平滑延迟和抖动。同一传输在 30 秒内对同族多个不同 IP 失败时，该地址族暂时降级。复用 UDP 路径前重新检查成员健康、样本时效、地址族和目标退避。异步提交只更新路径选择，不消除失败记录。

候选成员先按可用性、近期失败和服务质量排序，再比较平滑延迟、抖动与活跃 TCP 负载。特定目标失败后，该成员对该目标退避 5 秒，重复失败最长退避 60 秒。失败历史最多保留 2,048 项。UDP 仅选支持 UDP 的成员，最多缓存 1,024 项目标选择，60 秒内可复用。异步提交成功只能说明出站已接收数据，无法确认目标已应答。

### 健康检查

- 组内最多同时探测 8 个成员。成员连续两次探测失败后标记为不可用，探测成功后恢复。手动选择组不启动探测线程。
- 全组探测失败时，仍可在组内按策略选择。Smart 继续排除处于目标退避期的路径和不支持当前传输的成员。没有可选成员时返回错误，不会隐式直连。

---

## 8. 兼容性与限制

| 能力 | 现状 | 后果 | 替代 |
|---|---|---|---|
| sing-box `.srs` 里的客户端条件 | 识别并**拒绝整份规则集**（见 4.4） | 带 `wifi_ssid`、`package_name` 等的 `.srs` 不能加载 | 换一份不含这些条件的导出 |
| Mihomo `SUB-RULE` | **未实现**，`type` 会被当成未知规则类型拒绝 | 依赖 `sub-rules:` 段的 profile 不能直接搬 | 把子规则展开成独立的 `rule-provider` + `rule-set` 规则（语义等价，只是不共享命名空间） |
| TCP 域名探测 | 在 150 毫秒内检查最多 16 KiB 的 TLS ClientHello 或 HTTP 请求头 | 真实 IP 保留拨号地址。可分配 Fake-IP 缺少映射时，提取非本地域名并保留原端口，失败则重置连接 | 加密的内层名称及 UDP 依赖 DNS 映射或 IP 规则 |
| `DOMAIN-KEYWORD` 规模 | 逐条子串扫描，O(关键词数) | 上千条关键词的集合会拖慢每条连接 | 先用精确/后缀表达，关键词只留少量；或用 `domain-regex` 合成一条（正则内部是自动机） |
| `relay` 组 | 严格导入时拒绝 | 不支持多跳链式转发 | 需要单跳选择时可使用 `selector` 或 `url-test` |
| `IP-ASN` / `IP-SUFFIX` / `UID` / `DSCP` / `REMATCH-NAME` | 未实现（Mihomo 的规则类型） | 这些 `type` 会被拒绝 | 无等价物；不要把它们写进 profile |
