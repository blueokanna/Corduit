# 方法参考（Methods Reference）

FFI、HTTP 和 WebSocket 使用相同的方法名和命名参数。以 `_vpn_fd` 结尾的方法、`set_protect_socket_callback_enabled`、`notify_network_change`、`generate_age_key`、`age_recipient` 和[配置副本方法](Profile-Workflows.zh-CN.md#模块规则与本地副本)仅允许进程内 FFI 调用。表中 `data` 表示成功时的返回值。无参数时可省略 `params`。调用失败时，响应包含 `code` 和 `error`。

## 线路、设备与系统代理

下表列出 0.5.2 的新增接口。进程内专用方法通过 HTTP 和 WebSocket 调用会被拒绝。完整字段与配置见[线路与私有组网](Paths-and-Mesh.zh-CN.md)。

| 方法 | 参数 | 成功结果 | 调用范围 |
|---|---|---|---|
| `generate_mesh_key` | 无 | `node_key` 私钥和 `public_key` 公钥 | 进程内，需 `tailscale` |
| `mesh_status` | `tag` | 正在运行的私有组网快照 | 进程内，需 `tailscale` |
| `enable_system_proxy` | `port` | `null` | Windows 进程内 |
| `disable_system_proxy` | 无 | `null` | Windows 进程内 |
| `is_system_proxy_enabled` | 无 | 本实例是否仍持有当前设置 | Windows 进程内 |
| `explain_route` | `port` 和至少一项 `domain` 或 `ip`，可选 `network`、`process_name`、`process_path` | 选路结果和最多 256 个步骤 | FFI、HTTP、WebSocket |
| `measure_speed` | `path` 为 `direct` 时省略 `tag`，为 `proxy` 时必须传 `tag` | 线路、出口 IP、运营商、城市、延迟、传输量与上下行速率 | FFI、HTTP、WebSocket |

`profile_presets` 的 `applications` 列出离线应用范围。`profile_copy` 的 `rule_format` 指定规则文档格式，`rule_presets` 接受 `name` 和 `target` 对象数组。两个方法都只对进程内宿主开放。

## Age 密钥

通过进程内 JSON 或 RustBinary 调用 `generate_age_key`，只传入 `algorithm`。返回对象包含规范化的 `algorithm`、公开收件人 `recipient` 和未加密私钥 `identity`。系统随机源失败时，调用返回错误。

| `algorithm` | 收件人 | 私钥格式 |
|---|---|---|
| `X25519` | `age1…` | `AGE-SECRET-KEY-1…` |
| `MLKEM768-X25519` | `age1pq1…` | `AGE-SECRET-KEY-PQ-1…` |
| `ED25519` | `ssh-ed25519 …` | OpenSSH 私钥，可供 age 的 SSH 适配器使用 |

算法名忽略 ASCII 大小写。兼容输入 `MLKEY768-X25519`，输出统一为 `MLKEM768-X25519`。

`age_recipient` 只接受一个字符串参数 `identity`，成功时直接返回公开收件人字符串。可传入单行原生身份或一份未加密的 OpenSSH Ed25519 私钥。原生身份校验大小写、填充位和校验和。OpenSSH 输入上限为 16 KiB，必须只包含一把密钥。内核从种子重新推导公钥，核对文件内的每份公钥副本。多把密钥拼接、加密 PEM 和不完整输入都会返回错误。

Rust 的 `crypto::age::KeyPair::generate_with` 要求安全随机源完整填充 32 字节。`parse_identity` 支持表中三种格式，`parse_native` 仅接受规范的原生身份。重新导出 OpenSSH 私钥时会移除注释。`no_std` 构建需要 `alloc`。文件加解密由 age 客户端完成。

不要把私钥放进日志、订阅或错误报告。宿主应及时释放 FFI 响应并清理自己持有的请求和响应缓冲区。剪贴板和不可变字符串可能保留副本。

## 生命周期

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `init_app` | — | `null` | 初始化日志/TLS（幂等） |
| `start_proxy_from_yaml` | `yaml_config: string` | `null` | 从 YAML 或 JSON 字符串启动 |
| `start_proxy_from_toml` | `toml_config: string` | `null` | 从 TOML 字符串启动 |
| `start_proxy_from_file` | `config_path: string` | `null` | 读取 JSON、YAML、TOML 或 `.rbin` 文件 |
| `stop_proxy` | — | `null` | 停止代理（含引擎按 profile 起的那份外部控制器；未运行时静默返回成功） |
| `is_proxy_running` | — | `bool` | 是否运行中 |
| `reload_config_from_yaml` | `yaml_config: string` | `null` | 使用完整 YAML 或 JSON 配置重载 |
| `reload_config_from_toml` | `toml_config: string` | `null` | 使用完整 TOML 配置重载 |
| `reload_config_from_file` | `config_path: string` | `null` | 文件格式与 `start_proxy_from_file` 一致 |

```bash
curl -s -X POST http://127.0.0.1:8765/rpc -H "Authorization: Bearer $T" -H "Content-Type: application/json" \
  -d '{"method":"start_proxy_from_yaml","params":{"yaml_config":"mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"}}'
```

## 现代引擎 API

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `initialize_corduit` | `config_json: string` | `null` | 创建引擎（不启动） |
| `start_corduit` | — | `null` | 启动引擎 |
| `stop_corduit` | — | `null` | 停止引擎 |
| `reload_corduit` | `config_json: string` | `null` | 原子热重载 |
| `get_corduit_status` | — | `ProxyStatus` | `{running,inbound_count,outbound_count,connection_count,memory_usage,uptime}` |
| `get_traffic_stats` | — | `TrafficStats` | `{upload,download,upload_speed,download_speed}` |
| `test_config` | `config_json: string` | `bool` | 校验 `CorduitConfig`，可读取订阅文件和访问网络，不启动代理入站 |
| `get_system_info` | — | `SystemInfo` | 平台/CPU/内存 |
| `get_version` | — | `string` | 版本号 |
| `get_build_info` | — | `string` | 构建信息 |

## 流量 / 连接

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `get_traffic_stats_dto` | — | `TrafficStatsDto` | `{upload,download,total_upload,total_download,connection_count,uptime_secs}` |
| `get_connections_dto` | — | `[ConnectionDto]` | 连接列表 |
| `close_connection_by_id` | `id: string` | `null` | 按 id 关闭 |
| `close_all_connections_dto` | — | `null` | 关闭全部 |
| `get_connections` | — | `[ConnectionInfo]` | 连接详情 |
| `close_connection` | `connection_id: string` | `null` | 关闭单个 |
| `get_active_connections` | — | `[ActiveConnection]` | 活动连接 |
| `close_active_connection` | `connection_id: string` | `bool` | 是否关闭成功 |
| `close_all_connections` | — | `null` | 关闭全部 |
| `get_connection_stats` | — | `[u64×4]` | `[total_count,total_upload,total_download,active_count]`，流量单位为字节 |

`get_corduit_status` 和 `get_traffic_stats_dto` 的 `connection_count` 与 `active_count` 均取自活动连接跟踪器。列表和计数分别采样，期间建连或关闭会产生瞬时差异。`total_count` 记录累计建连数，连接关闭后仍保留。远端代理自行解析域名时，目的 IP 可能为空。

## 代理 / 分组

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `get_proxies` | — | `[ProxyInfoDto]` | `{tag,protocol_type,server,port,latency_ms,alive}` |
| `get_proxy_groups` | — | `[ProxyGroupDto]` | `{tag,group_type,proxies,selected}` |
| `select_proxy` | `group_tag, proxy_tag: string` | `null` | 选择代理 |
| `select_proxy_in_group` | `group_name, proxy_name: string` | `bool` | 组内选择 |
| `get_selected_proxy_in_group` | `group_name: string` | `string?` | 当前选中 |

## 测速

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `test_proxy_latency` | `server: string, port: u16, timeout_ms: u32` | `LatencyTestResult` | 经本地 HTTP 或 mixed 入站测试，`server` 和 `port` 仅标记结果。测指定节点用 `test_outbound_latency` |
| `test_outbound_latency` | `outbound_name: string, timeout_ms: u32` | `LatencyTestResult` | 按 tag 测 |
| `test_tcp_connectivity` | `server: string, port: u16, timeout_ms: u32` | `LatencyTestResult` | 纯 TCP 连通 |
| `test_shadowsocks_latency` | `server,port,password,cipher,timeout_ms` | `LatencyTestResult` | 经指定 Shadowsocks 节点请求 `/generate_204`，收到 HTTP 200–399 才算成功 |
| `test_proxies_latency` | `proxies: [{server,port}], timeout_ms: u32` | `[LatencyTestResult]` | 批量 |
| `test_proxy_latency_dto` | `tag, test_url, timeout_ms: u64` | `u64` | 毫秒延迟 |
| `test_all_proxies_latency` | `test_url, timeout_ms: u64` | `[ProxyLatencyDto]` | 全部节点 |

```bash
curl -s -X POST http://127.0.0.1:8765/rpc -H "Authorization: Bearer $T" -H "Content-Type: application/json" \
  -d '{"method":"test_outbound_latency","params":{"outbound_name":"ss-jp","timeout_ms":3000}}'
```

## 规则 / DNS / 模式

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `get_rules` | — | `[RuleDto]` | `{rule_type,payload,outbound,matched_count}`，`rule_type` 用 profile 的写法（`domain-suffix` / `ip-cidr` / `rule-set`） |
| `get_dns_config` | — | `DnsConfigDto` | 返回[上游、分域、缓存及 Fake-IP 配置](Configuration.md#dnsdns)，包括 `ipv6`、`use_local_host_item_for_proxy`、`encrypted_dns_follow_outbound_mode`、`concurrent_encrypted_dns`。静态映射只返回数量 |
| `notify_network_change` | `system_dns?: string[]` | `null` | 仅进程内调用。切换物理 DNS 并中断依赖旧出口的操作，保留有效 Fake-IP 租约。数组最多 16 个 IP，使用 UDP 53。空数组关闭物理 DNS，省略时使用桌面路由捕获的地址。无效数组会撤销旧地址并返回错误 |
| `get_dns_stats` | — | `DnsStatsDto` | `{configured,primary,fallback}`，仅统计活动引擎解析器，读取不触发查询。字段与缺省值见 [DNS 排障](Troubleshooting.md#系统能解析节点域名启用-tun-后解析失败) |
| `persist_dns_cache` | — | `usize` | 同步保存主解析器与独立回退缓存并返回条目数。已配置但未初始化时返回 0。未配置或写入失败时返回错误 |
| `set_proxy_mode` | `mode: i32` | `null` | `0` 沿用配置，`1` 全局，`2` 直连，`3` 规则 |
| `get_proxy_mode` | — | `i32` | 当前模式 |
| `get_logs` | `lines?: u32` | `[string]` | 最近日志，默认最多 100 行 |
| `clear_logs` | — | `null` | 清空进程日志缓冲区。调用返回后仍可写入新日志 |
| `set_log_level` | `level: string` | `null` | `silent/error/warning/info/debug`；**运行时真正切换**控制台过滤器（日志缓冲区不受影响）。日志系统未安装时（启动时配了 `silent`，或宿主已自行装好订阅器）返回错误，不假装成功 |

## TUN / Windows

| method | params | 返回 data | 平台 |
|---|---|---|---|
| `start_tun_mode` | `tun_name,tun_address,tun_netmask` | `null` | Windows 仅创建设备。Linux、macOS 和 iOS 使用平台隧道入口。桌面全局接管可用 `tun.enable` 或 `enable_tun_mode_with_mode` |
| `stop_tun_mode` | — | `null` | 停止隧道并报告清理错误 |
| `is_wintun_available` | — | `bool` | Windows |
| `get_wintun_dll_path` | — | `string?` | Windows |
| `ensure_wintun_dll` | — | `string` | Windows，返回驱动路径 |
| `enable_tun_mode` | — | `TunStatus` | Windows、Linux、macOS、iOS、Android。Linux 默认 `global`，其他平台默认 `rule` |
| `enable_tun_mode_with_mode` | `mode: string` | `TunStatus` | `global`、`rule` 或 `direct`。检查 `enabled` 与 `error` 确认接管结果 |
| `disable_tun_mode` | — | `TunStatus` | 停止接管并报告清理错误 |
| `get_tun_status` | — | `TunStatus` | 当前接管状态 |
| `set_windows_proxy_mode` | `mode: string` | `bool` | 切换内核运行时路由模式，保留已安装的接管路由 |
| `get_windows_proxy_mode_str` | — | `string` | Windows |
| `get_windows_tun_stats` | — | 统计对象 | Windows |
| `get_windows_tun_io_stats` | — | 最近一次约一秒的 Wintun 队列、丢包与驱动计数 | Windows，启动采样前返回 `null` |
| `list_uwp_loopback` | — | `[UwpLoopbackEntry]` | Windows；`{name,family,exempt}`，由 `Get-AppxPackage` 与 `CheckNetIsolation LoopbackExempt -s` 联表得到 |
| `set_uwp_loopback` | `family: string, exempt: bool` | `null` | Windows；family 按 `<name>_<13位哈希>` 形状校验后才进命令行（CWE-78），切换需要提权 |

## Android、Apple 平台与 OHOS VPN

| method | params | 返回 data | 平台 |
|---|---|---|---|
| `set_android_vpn_fd` / `get_android_vpn_fd` / `clear_android_vpn_fd` | 仅写入时传 `fd: i32` | 读取返回 `i32` | Android |
| `set_android_proxy_mode` / `get_android_proxy_mode` | 仅写入时传 `mode: string` | 读取返回 `string` | Android |
| `start_android_vpn` / `stop_android_vpn` | — | `bool` | Android |
| `set_ios_vpn_fd` / `get_ios_vpn_fd` / `clear_ios_vpn_fd` | 仅写入时传 `fd: i32` | 读取返回 `i32` | iOS、macOS |
| `set_ohos_vpn_fd` / `get_ohos_vpn_fd` / `clear_ohos_vpn_fd` | 仅写入时传 `fd: i32` | 读取返回 `i32` | OHOS |
| `start_ohos_vpn` / `stop_ohos_vpn` | — | `bool` | OHOS |
| `set_vpn_fd` / `clear_vpn_fd` | 仅写入时传 `fd: i32` | `null` | Android、iOS、macOS、OHOS |
| `set_protect_socket_callback_enabled` | `enabled: bool` | — | Android |

## 本地 RPC 服务控制

仅鉴权后的 WebSocket 连接提供 `subscribe`、`unsubscribe`。两者属于连接级操作，参数与事件格式见[流量与日志订阅](RPC-API.md#流量与日志订阅)。下表列出进程级服务管理方法。

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `start_rpc_server` | `port: u16, token?: string` | `null` | 起服务（token 缺省自动生成） |
| `stop_rpc_server` | — | `null` | 停服务 |
| `get_rpc_server_status` | — | `RpcServerStatus` | `{running,addr,token_set}`（**不含 token**） |

## 外部控制器

| method | params | 返回 data | 说明 |
|---|---|---|---|
| `start_external_controller` | `external_controller: string, secret: string` | `null` | 在配置地址启动外部控制器，所有地址均须提供非空密钥 |
| `stop_external_controller` | — | `null` | 停外部控制器（幂等） |
| `get_external_controller_status` | — | `ExternalControllerStatus` | `{running,addr,secret_required}` |

## 参数类型规则

- `u16` / `u32` / `u64`：JSON 里的整数，超出范围报错；
- `i32`：有符号整数；
- `string`：必须是字符串；
- `string?` / `u32?`：可省略或传 `null`；
- `proxies`：`[{ "server": "...", "port": 443 }, ...]`。

## 运行时发现

进程内可通过 C ABI 的 `corduit_methods()` 或 Rust 的 `corduit::rpc::CORDUIT_METHODS` 获取完整方法列表。HTTP 和 WebSocket 客户端应排除仅限进程内调用的方法。
