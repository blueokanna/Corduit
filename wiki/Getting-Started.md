# 快速开始（Getting Started）

[English](Home.en.md#first-run) · [配置参考](Configuration.md) · [配置转换与同步](Profile-Workflows.zh-CN.md)

先验证本地监听和配置导入，再按宿主类型选择实例 API、进程 API 或回环 RPC 服务。以下程序分别运行。

## 1. 依赖

使用 Rust 1.95 或更新版本。标准库构建包含 RecurseX DNSSEC，需安装目标平台的 C 工具链。将宿主工程与本仓库放在同一目录下时，可直接引用本地检出版本。

```toml
[dependencies]
corduit = { path = "../Corduit" }
```

Corduit 使用同步接口。图形应用应将启动、测速和网络请求放在工作线程中执行。

## 2. 最小可运行示例

```rust,no_run
use corduit::engine::{Config, Corduit};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = Config::import_yaml(
        "mixed-port: 17890\nbind-address: 127.0.0.1\nrules: ['MATCH,REJECT']",
    )?;
    let engine = Corduit::from_profile(profile)?;
    engine.start()?;
    engine.stop()?;
    Ok(())
}
```

## 3. 用 Rust API 直接调用

```rust,no_run
use corduit::api;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let yaml = "mixed-port: 17890\nbind-address: 127.0.0.1\nrules: ['MATCH,REJECT']";
    api::start_proxy_from_yaml(yaml.to_owned())?;
    println!("{} running = {}", api::get_version(), api::is_proxy_running()?);
    api::stop_proxy()?;
    Ok(())
}
```

## 4. 启动本地 RPC 服务

```rust,no_run
use corduit::api;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("CORDUIT_RPC_TOKEN")?;
    if token.is_empty() { return Err("CORDUIT_RPC_TOKEN is empty".into()); }
    api::start_rpc_server(8765, Some(token))?;

    let status = api::get_rpc_server_status()?;
    println!("RPC 服务: {}", status.addr.unwrap_or_default());

    std::thread::sleep(Duration::from_secs(60));
    api::stop_rpc_server()?;
    Ok(())
}
```

在服务端与测试终端中为 `CORDUIT_RPC_TOKEN` 设置相同的一次性随机值。启动后 60 秒内可用 curl 验证版本。

```bash
curl -X POST http://127.0.0.1:8765/rpc \
  -H "Authorization: Bearer $CORDUIT_RPC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"method":"get_version"}'
```

成功时 `code` 为 0，`data` 包含实际运行的内核版本。实时监控见[流量与日志订阅](RPC-API.md#流量与日志订阅)。
