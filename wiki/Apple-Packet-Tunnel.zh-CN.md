# Apple Packet Tunnel 集成

[English](Apple-Packet-Tunnel.md) · [系统流量策略验收](Verification.zh-CN.md#系统流量策略)

[Swift 扩展](../platform/apple)通过 `NEPacketTunnelProvider` 启动一个 Corduit 实例，使用 `NEPacketTunnelFlow` 收发原始 IP 包。双栈默认路由用于全系统接管。按应用 VPN 由系统先筛选来源应用，再将报文交给扩展。宿主或设备管理员负责管理 VPN 偏好和凭据。

## 构建与签名

在 Mac 上使用 Xcode 16 或更新版本、Swift 6、默认非隔离的 actor 设置和 Packet Tunnel Provider 扩展目标。最低部署版本为 iOS 或 iPadOS 15、macOS 12。按目标构建 Rust 静态库。

```sh
IPHONEOS_DEPLOYMENT_TARGET=15.0 cargo rustc --locked --release --lib --target aarch64-apple-ios --crate-type staticlib -- --print=native-static-libs
MACOSX_DEPLOYMENT_TARGET=12.0 cargo rustc --locked --release --lib --target aarch64-apple-darwin --crate-type staticlib -- --print=native-static-libs
```

1. 扩展链接对应的 `libcorduit.a`、Rust 输出的原生库及 `NetworkExtension`、`Network`、`Security` 框架。模拟器和 Intel Mac 需单独构建 `aarch64-apple-ios-sim` 和 `x86_64-apple-darwin`。桥接头设为 [corduit_vpn.h](../include/corduit_vpn.h)。
2. 将 `platform/apple` 顶层 Swift 文件加入扩展。宿主也要加入 `CorduitTunnelConfiguration.swift`、`CorduitAppScope.swift`。仅 macOS 宿主加入 [PerAppManager.swift](../platform/apple/host/PerAppManager.swift)。
3. 为扩展分配独立的 Bundle ID。`NSExtensionPointIdentifier` 设为 `com.apple.networkextension.packet-tunnel`，`NSExtensionPrincipalClass` 设为 `$(PRODUCT_MODULE_NAME).PacketTunnelProvider`。宿主与扩展都要启用 `packet-tunnel-provider` 权限和相同的 Keychain 共享组。macOS 扩展还需启用 App Sandbox 并允许网络入站和出站。

此处使用 App Store 应用扩展。macOS Developer ID 分发另需系统扩展、激活流程、`packet-tunnel-provider-systemextension` 权限和系统上下文的凭据管理，见 [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)。

## 全系统接管

将可信的 UTF-8 YAML 或 JSON 配置作为 `kSecClassGenericPassword` 写入共享 Keychain，使用 `kSecUseDataProtectionKeychain`、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` 和 `kSecReturnPersistentRef`。不要把配置正文或凭据放入 VPN 偏好或启动参数。配置中使用回环 SOCKS5 或 mixed 入站，启用 IPv6 并配置实际的上游服务。共享设备应启用回环认证。

宿主通过 `NETunnelProviderManager.loadAllFromPreferences()` 选择与扩展 ID 匹配的目的地址路由配置，首次使用时创建 `NETunnelProviderManager()`。保持 `perApp` 为空。调用 `settings.makeProtocol(providerBundleIdentifier:profileReference:)` 设置 `protocolConfiguration`，启用后依次保存、重新加载和启动。首次保存需要用户同意。监听 `NEVPNStatusDidChange`，停止后等待 `.disconnected` 再更新配置。

- `remoteAddress` 必须是数字 IP，自动排除在隧道外。其余需要直连的上游和引导地址写入 `excludedRoutes`，支持单个地址或网络对齐的 CIDR。禁止排除默认路由、覆盖隧道 DNS 的地址段和 IPv4 映射 IPv6 字面量。
- 随附的宿主保留回环、私网、链路本地、组播和 Tailscale 地址段的系统路由。LocalSend 使用系统局域网路径。隧道 DNS 地址应位于排除段之外。[路由规则](Configuration.md#localsend-与-tailscale)
- 默认接口地址为 `198.18.0.1/32` 和 `fd00:198:18::1/128`，两族均安装默认路由。DNS 覆盖全部域名，服务器必须可达。默认 MTU 为 1400，最低 1280。模式 `0/1/2/3` 分别对应配置、全局、直连和规则。
- `corduit_packet_flow_start_proxy` 在内存中关闭配置内的桌面 TUN 开关，保留 DNS 策略。路由和 MTU 由扩展设置。同一进程不要同时启动其他 TUN 或路由管理器。

## 指定应用

设置 `perApp` 后，扩展要求系统使用 `.sourceApplication`。启动时核对 `provider.appRules` 和预期签名身份集合。顺序可变，空列表、重复标识、签名要求变化或映射缺失都会在读取凭据前终止启动。系统还可通过域名和辅助进程规则进一步缩小范围。修改映射后需要重新连接。

### macOS

从可信应用的代码签名中取得签名标识和完整的指定要求。可用 `codesign -d -r- /path/to/App.app` 查看 `designated =>` 后的表达式，保留信任锚。宿主会通过 Security 检查表达式语法，系统用 `NEAppRule` 匹配签名。以下代码在主 actor 中执行。

```swift
var settings = CorduitTunnelConfiguration(remoteAddress: endpointIP, dnsServers: resolverIPs)
settings.perApp = CorduitAppScope(applications: [
    .init(signingIdentifier: signingID, designatedRequirement: requirement)
])
let manager = try settings.perAppManager(
    updating: savedPerAppManager, providerBundleIdentifier: extensionBundleID,
    profileReference: persistentReference
)
manager.localizedDescription = "Corduit"
manager.isEnabled = true
try await manager.saveToPreferences()
try await manager.loadFromPreferences()
try settings.verifyRouting(manager.routingMethod, rules: manager.copyAppRules())
try manager.connection.startVPNTunnel()
```

首次创建时传入 `nil`。更新时传入已断开、扩展 ID 一致的按应用 VPN 管理器。全系统配置单独保存。

### iOS 和 iPadOS

正式部署依赖 [MDM 应用层 VPN](https://developer.apple.com/documentation/devicemanagement/applayervpn)。受管应用与 `com.apple.vpn.managed.applayer` 载荷使用同一个 `VPNUUID`。`VPNType` 设为 `VPN`，`VPNSubType` 设为宿主 ID，`VPN.ProviderType` 设为 `packet-tunnel`，`VPN.ProviderBundleIdentifier` 设为扩展 ID，`VPN.RemoteAddress` 与 `remoteAddress` 一致。

1. 将 `settings.perApp` 设为 `CorduitAppScope(applications: managedIDs.map { .init(signingIdentifier: $0) }, managedProfileID: profileID)`。标识来自受管应用，`profileID` 是本地配置的稳定 UUID。不要提供 macOS 签名要求。
2. 将 `try settings.vendorConfiguration()` 返回的字典写入 `VendorConfig`，保留 `corduit` 字段的属性列表数据类型。使用受管配置 ID 时省略 VPN 密码和密码引用。
3. 在两个目标的 Info.plist 中设置 `CorduitProfileAccessGroup`，值为展开后的共享 Keychain 访问组。宿主通过 `try CorduitTunnelConfiguration.managedProfileQuery(profileID)` 构造查询，加入 `kSecValueData` 和 `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` 写入配置。扩展只读取该组的指定服务和账户，缺失时启动失败。

普通应用无法自行分配正式的按应用 VPN 映射。开发测试和部署限制见 [NETunnelProviderManager](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager)。

## 运行与验收

扩展每次最多处理 128 个输入包。队列满时暂停读取，间隔 2 毫秒重试两次，仍失败则计入丢包并继续。Rust 输出队列限制为 512 包和 1 MiB，扩展每批最多写回 32 包。停止时撤销会话、等待读取线程退出、停止内核并清除网络设置。过期回调无法访问下一次会话。

macOS 上运行 `cargo test --locked --test apple_packet_flow` 核对 ABI、双栈 DNS、TCP 转发和模式恢复。CI 分别检查[报文顺序与背压](../tests/apple_packet_input.swift)和[应用范围](../tests/apple_app_scope.swift)。签名设备上还需对照验证已选和未选应用的 TCP、UDP、DNS，测试映射缺失、排除路由、纯 IPv6、睡眠唤醒、切网、启动中断、快速重连及权限撤销。
