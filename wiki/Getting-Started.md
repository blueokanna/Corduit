# 快速开始

[English](Home.en.md#first-run) · [配置参考](Configuration.md) · [集成验收](Verification.zh-CN.md)

## 构建环境

使用 Rust 1.95 或更高版本及目标平台的 C 工具链。宿主工程与 Corduit 源码位于同一上级目录时，可在宿主的 `Cargo.toml` 添加本地依赖。

```toml
[dependencies]
corduit = { path = "../Corduit" }
```

图形应用应在工作线程运行同步的启动、测速与网络调用。[Rust API](Rust-API.md)

## 验证本地服务

在 Corduit 源码目录分别运行两个示例。

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

| 示例 | 默认地址 | 完成判据 |
| --- | --- | --- |
| `minimal` | `127.0.0.1:17890` | 混合监听启动，状态读取正常，停机检查 `proxy stopped` 为 `true`。 |
| `rpc_server` | `127.0.0.1:17895` | `/health` 返回 `ok: true`，带令牌的 `get_version` 返回 `code: 0`，进程内调用取得相同版本，最后关闭 RPC 服务。 |

若端口已被占用，可分别设置 `CORDUIT_PORT` 和 `CORDUIT_RPC_PORT`。这两个示例均在测试后释放监听，宿主应根据自身服务生命周期调用对应接口。[最小示例](../examples/minimal.rs) · [RPC 示例](../examples/rpc_server.rs)

## 接入应用

| 任务 | 接口 |
| --- | --- |
| 启动独立实例 | `Config::import_file` 返回 `ImportedConfig`，将其传给 `Corduit::from_profile`，然后调用 `start`。 |
| 修改配置 | 先导入候选配置，再通过 `reload_profile` 更新实例。 |
| 读取状态 | 进程内使用类型化 API。独立控制面板通过鉴权 RPC 获取状态并订阅流量与日志。 |
| 停止服务 | 关闭控制入口，停止引擎，并由宿主完成平台隧道及路由清理。 |

有关实例所有权、FFI 缓冲区和 VPN 描述符的约定，见[集成指南](Home.md) · [FFI API](FFI-API.md) · [RPC API](RPC-API.md)。
