# RPC API（网页 / 任意语言）

[English](Home.en.md#control-plane) · [方法参考](Methods-Reference.md)

本地 RPC 服务使用 Corduit 的 JSON 请求和响应格式。进程 API 绑定 `127.0.0.1`。健康检查可直接访问，实际 RPC 调用均需令牌。请求没有 ID，同一条 WebSocket 连接应依次发送调用并区分主动事件和普通响应。

## 启动

```rust,no_run
use corduit::api;
fn listen() -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("CORDUIT_RPC_TOKEN")?;
    if token.is_empty() { return Err("empty token".into()); }
    api::start_rpc_server(8765, Some(token))?;
    Ok(())
}
```

## 端点

| 端点 | 鉴权 | 说明 |
|---|---|---|
| `GET /health` | 无 | 探活，返回 `{"ok":true}` |
| `POST /rpc` | `Authorization: Bearer <token>` | 每次请求包含一个 JSON 对象 |
| WebSocket（建议使用 `/ws`） | `?token=<token>` 查询参数 | 每条消息包含一个 JSON 对象 |

使用宿主生成的随机令牌，字符集宜采用无填充的 Base64URL。查询串会包含凭据，请从日志和诊断报告中删除完整连接地址。端口设为 0 时通过 `api::get_rpc_server_status()` 获取实际地址，返回值不含令牌。

## 请求 / 响应格式

查询当前内核版本时可省略 `params`。

```json
{ "method": "get_version" }
```

0.5.2 源码构建成功后，版本查询返回以下内容。

```json
{ "code": 0, "data": "Corduit v0.5.2" }
```

调用不存在的方法 `unknown` 时，错误信息位于 `error` 字段。

```json
{ "code": 1, "error": "unknown method 'unknown'" }
```

HTTP 和 WebSocket 使用相同的请求格式。请求只接受 `method` 和 `params`，`params` 仅接受该方法声明的命名参数。无参数时可以省略 `params`、传 `null` 或传 `{}`。请求内每个对象的键名在 JSON 转义解码后必须唯一。未知字段、数组、非空标量和重复键在分发前返回 `code: 1`。

## 线路诊断

宿主应用负责显示测速结果。下表中的请求体可用于带令牌的 `POST /rpc` 或已鉴权的 WebSocket。

| 操作 | 请求体 |
|---|---|
| 直连测速 | `{"method":"measure_speed","params":{"path":"direct"}}` |
| 指定出站测速 | `{"method":"measure_speed","params":{"path":"proxy","tag":"office"}}` |
| 查看分流结果 | `{"method":"explain_route","params":{"domain":"portal.corp.example","port":443,"network":"tcp"}}` |

一次测速通过同一条 TLS 连接查询出口、下载 8 MiB 和上传 2 MiB。每个进程同时只运行一次测速。代理组实际选择直连时会返回错误。`explain_route` 最多返回 256 步，可能查询 DNS，不建立目标连接。`generate_mesh_key`、`mesh_status` 和系统代理设置接口限进程内调用。[字段和使用边界](Paths-and-Mesh.zh-CN.md)

## 外部控制器

原生配置在 `general` 内设置 `external_controller` 和 `secret`。Clash 风格配置在顶层设置 `external-controller` 和 `secret`。所有监听地址都要求非空密钥。每次实际请求均使用当前密钥鉴权，请在 `Authorization: Bearer <secret>` 中发送密钥。浏览器可从任意源发起 `OPTIONS` 预检，预检响应声明允许的方法及 `Authorization`、`Content-Type` 请求头。

配置热重载在同一地址上轮换密钥。地址变化时，内核先绑定新地址，配置生效后启用新控制器并关闭旧监听器。绑定或配置应用失败时，旧地址和密钥继续使用。删除配置中的地址会关闭由该配置启动的控制器。

嵌入 Rust 宿主时，`ExternalController::spawn()` 和 `RpcServer::spawn()` 的返回类型是 `std::io::Result`。调用方可用 `?` 处理线程或唤醒套接字的启动错误。

## curl 示例

```bash
TOKEN="${CORDUIT_RPC_TOKEN:?missing token}"
BASE="http://127.0.0.1:8765"

# 版本
curl -s -X POST "$BASE/rpc" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"method":"get_version"}'

# 当前配置需要包含名为 ss-jp 的出站
curl -s -X POST "$BASE/rpc" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"method":"test_outbound_latency","params":{"outbound_name":"ss-jp","timeout_ms":3000}}'

# 启动代理
curl -s -X POST "$BASE/rpc" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"method":"start_proxy_from_yaml","params":{"yaml_config":"mixed-port: 17890\nrules: [\"MATCH,REJECT\"]"}}'

# 省略令牌时返回 HTTP 401
curl -s -X POST "$BASE/rpc" -H "Content-Type: application/json" \
  -d '{"method":"get_version"}'
# HTTP 401 {"code":1,"error":"unauthorized"}
```

## 浏览器 JS 示例

```js
const TOKEN = window.prompt("RPC token");
const BASE = "http://127.0.0.1:8765";

async function rpc(method, params = {}) {
  const res = await fetch(`${BASE}/rpc`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${TOKEN}`,
    },
    body: JSON.stringify({ method, params }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  if (body.code !== 0) throw new Error(body.error);
  return body.data;
}

const version = await rpc("get_version");
await rpc("start_proxy_from_yaml", { yaml_config: 'mixed-port: 17890\nrules: ["MATCH,REJECT"]' });
const stats = await rpc("get_traffic_stats_dto");
```

## 流量与日志订阅

鉴权 WebSocket 支持 `subscribe` 和 `unsubscribe`。订阅属于当前连接，默认关闭。`topics` 可选 `traffic`、`logs` 或两者。重复和未知主题会被拒绝，已有订阅保持不变。重新订阅成功后替换旧主题，日志从新的订阅时刻开始读取。

```js
const ws = new WebSocket(`ws://127.0.0.1:8765/ws?token=${TOKEN}`);

ws.onopen = () => {
  ws.send(JSON.stringify({method: "subscribe", params: {topics: ["traffic", "logs"]}}));
};
ws.onmessage = (e) => {
  const resp = JSON.parse(e.data);
  if (resp.event === "telemetry" && resp.version === 1) {
    console.log(resp.traffic?.total_download, resp.logs?.length, resp.dropped);
  } else if (resp.code !== 0) {
    console.error("RPC request failed");
  }
};
function unsubscribe() {
  if (ws.readyState === WebSocket.OPEN) ws.send('{"method":"unsubscribe"}');
}
```

成功响应先于事件到达。每秒最多推送一次，阻塞的调用或网络写入可能延迟推送。未订阅的字段省略。

| 字段 | 含义 |
| --- | --- |
| `event`、`version` | 固定为 `telemetry` 和整数 `1` |
| `traffic` | 与 `get_traffic_stats_dto` 相同的累计字节数、连接数及运行时间。取样失败时为 `null`。用相邻计数差和实际时间差计算速率，计数回退时重新取基准。 |
| `logs` | 最多 64 条新增进程日志，按时间顺序排列。日志可能包含敏感信息。 |
| `dropped` | 上次读取后因缓冲区淘汰、清空或批次上限而未发送的条数 |

`unsubscribe` 无参数，`data` 表示是否取消了已有订阅。关闭连接后订阅释放。独立 REST 控制器的 `/traffic` 和 `/memory` 仍返回单次采样。

## Python 客户端

```python
import json, os, urllib.request

req = urllib.request.Request(
    "http://127.0.0.1:8765/rpc",
    data=json.dumps({"method": "get_version"}).encode(),
    headers={"Content-Type": "application/json",
             "Authorization": "Bearer " + os.environ["CORDUIT_RPC_TOKEN"]},
)
print(json.load(urllib.request.urlopen(req)))
```

## 限制与安全

- 底层 `RpcServer::bind` 只接受 IPv4 或 IPv6 回环地址。HTTP CORS 与 WebSocket 来源策略允许跨源访问，鉴权依赖令牌。
- HTTP 请求体和 WebSocket 消息各限 16 MiB。HTTP 声明的请求体超限时返回 `413`。
- HTTP 请求头截止时间为 30 秒，请求体为 300 秒，保持连接时最长空闲 600 秒，单连接最多处理 1,000 个请求。
- WebSocket 接收端静默 30 秒后发送 Ping，持续静默 60 秒后关闭连接。客户端需要响应 Ping。写入超时为 30 秒。

完整方法见[方法参考](Methods-Reference.md)。
