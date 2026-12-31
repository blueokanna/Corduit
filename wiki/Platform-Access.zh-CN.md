# 各平台流量接管

[English](Platform-Access.md) · [验证记录](Verification.zh-CN.md#系统流量策略)

让持有虚拟网卡或扩展会话的进程启动引擎。包隧道需要回环地址上的 SOCKS5 或 mixed 入站。每台设备的接收队列最多容纳 128 个包、1 MiB 有效载荷。队列拥塞时为 DNS 预留 4 个位置和 4 个最大 IP 包的空间。发送方向单独限制为 512 个包和 1 MiB 有效载荷。系统缓冲区、工作线程、TCP 状态和内存分配器另计。

## Windows

### 本机代理按 PID 分流

在规则模式下，将客户端的 HTTP 或 SOCKS5 代理设为 Corduit 的回环监听地址。以下配置允许 PID 为 1234 的进程直连，拒绝其他客户端。使用时填入实际 PID。Windows 会复用进程号，客户端重启后需更新规则并重载配置。也可用 `2100-2103` 指定范围，用 `1234/5678` 指定多个 PID。

```yaml
mode: rule
mixed-port: 7890
allow-lan: false
rules:
  - PROCESS-PID,1234,DIRECT
  - MATCH,REJECT
```

只有规则需要套接字归属信息时，引擎才查询 IP Helper。TCP 同时核对连接两端，UDP 要求所有匹配的本地绑定都归同一进程。远程客户端、归属不明或多个进程共用端口时，PID 正向条件不命中。已进入 Wintun 的流量也可使用这条规则。WFP 监听器从重定向上下文获取 PID 和原始地址。[回环和 TUN 测试](../src/engine/inbound/socks5.rs) · [Windows 归属查询](../src/engine/process/windows.rs)

| 宿主操作 | 选流范围 | 前提条件 |
| --- | --- | --- |
| `enable_tun_mode()` | 路由表送入隧道的 IP 报文 | 高权限进程与签名适配器驱动包 |
| `set_windows_tun_process_guard(&pids)` | 所选进程尝试从活动隧道外发起的新连接 | Wintun 路由、BFE 权限及签名 PID 驱动 |
| `set_windows_tcp_redirect(&pids)` | 所选进程新建的非回环 TCP 连接 | 运行中的引擎、BFE 权限及签名 PID 驱动 |

```rust
use corduit::api;

fn capture_client(pid: u32, run_client: impl FnOnce()) -> corduit::Result<()> {
    api::set_windows_tcp_redirect(&[pid])?;
    run_client();
    api::set_windows_tcp_redirect(&[])
}
```

### Wintun 与出口过滤

收发环各自跟踪最多 8 个在途报文，第 9 个并发预留会触发该环的位图分配。MTU 为 1500 时，每个环的容量为 1 MiB，位图大小为 32 KiB。驱动可见的游标按预留顺序推进，全部完成后释放位图。[内存与完成顺序测试](Verification.zh-CN.md#wintun-在途报文跟踪)

使用 `enable_tun_mode` 和 `disable_tun_mode` 控制签名 Wintun 设备。驱动包、Rust 适配器管理和环形缓冲实现一同编入引擎。启用 Wintun 路由后，`set_windows_tun_process_guard(&pids)` 可限制指定 PID 的出口。`guard_applications` 按可执行文件路径选流，只需系统自带的 WFP 服务。这两种策略检查双栈的新建非回环连接。宿主应持有应用策略句柄直至路由恢复。[Windows TUN](../README.zh-CN.md#windows-tun)

### TCP 连接重定向

`set_windows_tcp_redirect(&pids)` 将选定进程新建的非回环 TCP 连接交给本机的 IPv4 和 IPv6 临时监听端口。先启动代理，再设置 PID。ALE 回调保存原始目的地址和 PID，接收端读取内核重定向记录，按 `WFP` 入站类型或程序规则选择出站。传入空切片停止接管。客户端重启或 BFE 重启后，需重新选择进程。UDP 走 Wintun 路由。[会话管理](../src/runtime/windows_redirect.rs) · [内核回调](../platform/windows/wfp/corduit_pid.c)

### 驱动打包与生命周期

可选的内核模块适用于 Windows 10 2004 及以后版本。使用版本匹配的 SDK、WDK、Clang 和 LLD 构建 `x64` 或 `arm64` 目标。使用 WDK 生成目录文件，取得 Windows 接受的驱动签名，再安装 `corduit_pid.inf` 并启动按需加载的 `CorduitPid` 服务。PID 策略要求 BFE 权限和已注册的内核回调。停止策略后再停止驱动。动态 BFE 会话持有本次新增的过滤器、上下文和回调对象。[构建脚本](../platform/windows/wfp/build.ps1) · [服务清单](../platform/windows/wfp/corduit_pid.inf)

宿主需在接管期间持续持有 WFP 会话。会话结束时，系统删除动态过滤器。若内核回调注销，Windows 失去区分同一可执行文件下不同 PID 的能力，按过滤器标志放行对应程序。要求持续限制出口的宿主应监控驱动服务并保持 Wintun 应用策略生效。已有 TCP 连接沿原路径继续传输。

使用新的输出目录。`-Submission` 运行 InfVerif 和 Inf2Cat，为每种架构生成一个送签 CAB，驱动子目录内含 INF、SYS、PDB 和 CAT。可用 `-SigningThumbprint` 指定硬件开发者账号已登记的证书来签署 CAB。微软回签时会重新生成目录文件，解压对应架构的回签包后验签。[微软送签要求](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-attestation) · [验收脚本](../platform/windows/wfp/acceptance.ps1)

```powershell
foreach ($arch in 'x64', 'arm64') {
    ./platform/windows/wfp/build.ps1 -Architecture $arch -Submission
    llvm-readobj --file-headers --coff-imports "target/wfp/$arch/corduit_pid.sys"
}
./platform/windows/wfp/acceptance.ps1 -Action Inspect
./platform/windows/wfp/acceptance.ps1 -Action Test -Elevate
```

`target/wfp/submission` 下的两个 CAB 用于提交微软硬件仪表板。此次构建主机可用的送签证书为零。硬件开发者账户需已关联 EV 证书。`-Action Verify` 核对架构、服务 INF、目录签名链及内核签名策略下的目录成员关系。[微软证书要求](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-reqs)

分别核验两份回签目录中的 INF、内核二进制和目录签名。以下安装示例适用于 x64 主机，在管理员 PowerShell 中执行。ARM64 主机需改用 `returned/arm64`。提权前后脚本会核对测试程序摘要，筛选到零项时判为失败。

```powershell
foreach ($arch in 'x64', 'arm64') {
    ./platform/windows/wfp/acceptance.ps1 -Action Verify -Architecture $arch -Package "returned/$arch"
}
./platform/windows/wfp/acceptance.ps1 -Action Install -Package returned/x64
./platform/windows/wfp/acceptance.ps1 -Action Test -IncludePid
```

## macOS 和 iOS

### Packet Tunnel 扩展

Packet Tunnel 使用公开的 `NEPacketTunnelFlow` 接口。在容器应用中配置全设备或受管应用范围，引擎配置保存在已签名扩展可访问的钥匙串中。退出时先结束设备读取，再释放引擎。[扩展集成与签名](Apple-Packet-Tunnel.zh-CN.md)

### 透明代理扩展

macOS 12 及以上版本可单独构建透明代理扩展，主类为 `TransparentProxyProvider`。链接 NetworkExtension、Network、Security 和引擎，导入 `include/corduit_vpn.h`，按扩展部署形式申请 App Proxy 权限。容器应用先通过 `NETransparentProxyManager.loadAllFromPreferences` 加载本应用的配置，再调用 `CorduitTransparentProxy.manager`、保存偏好并启动已授权的连接。传入共享数据保护钥匙串中 UTF-8 配置的持久引用。扩展通过进程内 ABI 读取回环 SOCKS 凭据。TCP 双向可以独立半关闭，UDP 使用引擎支持的 UoT v1 帧。最多同时处理 256 条流，每个方向只保留一批待处理数据。[容器应用](../platform/apple/host/TransparentManager.swift) · [透明代理](../platform/apple/TransparentProxyProvider.swift)

### 原生 utun 与 PF

高权限宿主先配置真实 utun 控制套接字、接口地址、解析器豁免和物理出口，再调用 `corduit_apple_utun_start(fd, mode)`。模式值 1、2、3 分别表示全局、直连和规则。引擎复制套接字并读取系统分配的接口名和 MTU，原始描述符和路由由宿主管理。启用 PF 并在主规则集中挂接 `anchor "org.corduit/*"` 后，可用 `corduit_apple_utun_uid_guard` 限制所选 UID 在 utun 外新建 TCP 和 UDP 连接。引擎 UID 必须独立。退出时依次解除策略、恢复路由、关闭 TUN、释放原描述符。清理失败时可重试。iOS 需要系统映像授予 utun 权限并提供 `/sbin/pfctl`。[宿主 ABI](../include/corduit_vpn.h) · [PF 规则](../src/runtime/apple_pf.rs)

## Android 与鸿蒙 3/4

### VPN 服务

具备 Android 兼容环境的设备可合并服务清单、Java 源码和 JNI 保留规则，并按设备 ABI 打包 `libcorduit.so`。宿主需要 API 26 及以上版本，通过 `VpnService.prepare` 申请授权。应用将 UTF-8 配置原子写入私有目录下的 `corduit.yaml`，再启动前台服务。停止时向该服务发送带 `CorduitVpnService.ACTION_STOP` 的显式 Intent。服务负责保留文件描述符和 `protect(fd)` 回调，直至数据线程退出。重启时核对 VPN 状态和旧接口的释放。[服务实现](../platform/android/src/main/java/com/blueokanna/corduit/CorduitVpnService.java) · [清单](../platform/android/src/main/AndroidManifest.xml)

### 原生 TUN 与 UID 策略

高权限系统可设置 `tun.enable: false` 和 `tun.auto-route: false`，启动引擎后调用 `start_rooted_android_tun` 并传入独立的 IPv6 接口前缀。`attach_tun_uid_policy` 需要可写的 cgroup v2 目录、空闲标记位、独占路由表和规则优先级。内核为选中 UID 新建的 TCP 和 UDP 套接字打标，保留引擎所属 UID 的物理出口。`detach_tun_uid_policy` 停止打标，`disable_tun_mode` 移除双栈策略路由并释放设备。[UID 策略](../src/netstack/ebpf/routes.rs)

### Netfilter 策略

使用 Netfilter 时，配置两个启用 `udp: true` 的 TPROXY 入站，分别监听 `127.0.0.1` 和 `::1`。引擎就绪后，在同一网络命名空间启动策略脚本。参数依次为引擎 PID、引擎 UID、一个不同的客户端 UID、IPv4 和 IPv6 监听端口。宿主需要预留优先级 9950、路由表 31481 和标记位 `0x40000000`，并为两个地址族提供 `owner`、`MARK` 和 `TPROXY`。先终止前台脚本，确认脚本已回收自建的跳转、链、规则和路由，再停止监听。[策略脚本](../platform/android/tproxy.sh) · [隔离测试](../tests/linux_tun/android_tproxy.rs)

客户端 UID 取发起连接的套接字所属用户。下方的 19500 和 19501 分别是 IPv4 和 IPv6 监听端口。切换目标 UID 前，先结束脚本，核对策略恢复结果，再用新的 UID 启动。[模块权限](../platform/android/src/main/AndroidManifest.xml)

```sh
sh /data/local/tmp/tproxy.sh "$ENGINE_PID" "$ENGINE_UID" "$CLIENT_UID" 19500 19501
```

## 鸿蒙 NEXT

### VPN 扩展集成

VPN 扩展通过 API 22 及以上版本的 `protectProcessNet()` 保护整个进程。针对目标 ABI 构建 OHOS 版 `libcorduit.so`，将库的绝对路径传给 CMake 的 `CORDUIT_LIBRARY`。把引擎和 `libcorduit_vpn.so` 一同打包，注册类型声明，将扩展清单合并到应用模块并把扩展放入 `ets/vpn`。容器应用将私有配置保存为 `corduit.yaml`，通过 VPN 控制器请求启动。宿主 MTU 为 1400。扩展建立双栈 VPN，保护进程后启动引擎。会话编号用于拒绝过期的销毁回调。采用逐套接字 `protect(fd)` 的宿主需在接管前注册同步回调。[ArkTS](../platform/ohos/CorduitVpnExtension.ets) · [N-API](../platform/ohos/bridge.c) · [控制器](../platform/ohos/VpnControl.ets) · [模块清单](../platform/ohos/module.fragment.json5)

### 原生 TUN 服务

获准配置原生 TUN 的系统服务可调用 `start_system_ohos_tun`，配合 Android 高权限路径使用的 UID 策略。内核需具备 `/dev/tun` 或 `/dev/net/tun`、netlink 及相应的 cgroup 操作能力。原生模式和 VPN 扩展独占同一个设备生命周期。[移动 TUN 生命周期](../src/runtime/unix_tun.rs)
