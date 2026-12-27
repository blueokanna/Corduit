# Apple Packet Tunnel

[简体中文](Apple-Packet-Tunnel.zh-CN.md) · [Verification](Verification.md#native-traffic-policy)

The [Swift extension](../platform/apple) runs one Corduit engine and exchanges IP packets through `NEPacketTunnelFlow`. It supports dual-stack destination routing and per-app VPN. Network Extension selects the apps before the provider receives packets. The containing app or the device administrator owns VPN preferences.

## Build and sign

1. Use Xcode 16 or newer, Swift 6 with nonisolated default actor isolation, and a Packet Tunnel Provider target. This setup uses iOS 15+ or macOS 12+. Build on a Mac with the matching SDK and Rust target installed. From the repository root, build each required slice with the deployment target set to match Xcode.

   ```sh
   IPHONEOS_DEPLOYMENT_TARGET=15.0 cargo rustc --locked --release --lib --target aarch64-apple-ios --crate-type staticlib -- --print=native-static-libs
   MACOSX_DEPLOYMENT_TARGET=12.0 cargo rustc --locked --release --lib --target aarch64-apple-darwin --crate-type staticlib -- --print=native-static-libs
   ```

2. Link the extension against the matching `target/<triple>/release/libcorduit.a`, the native libraries/frameworks printed by Rust, `NetworkExtension`, `Network` and `Security`. Use separate slices for iOS Simulator (`aarch64-apple-ios-sim`) and Intel Mac (`x86_64-apple-darwin`) as needed. Set the extension's **Objective-C Bridging Header** to [corduit_vpn.h](../include/corduit_vpn.h). Add the top-level `platform/apple/*.swift` files to the extension. Share `CorduitTunnelConfiguration.swift` and `CorduitAppScope.swift` with the containing app. Add [PerAppManager.swift](../platform/apple/host/PerAppManager.swift) only to the macOS app.
3. Embed and sign the `.appex` with its own bundle ID. Set `NSExtensionPointIdentifier` to `com.apple.networkextension.packet-tunnel` and `NSExtensionPrincipalClass` to `$(PRODUCT_MODULE_NAME).PacketTunnelProvider` inside `NSExtension`. Enable Network Extensions with `com.apple.developer.networking.networkextension` containing `packet-tunnel-provider` and the same Keychain Sharing access group in both signing profiles. On macOS enable App Sandbox and allow incoming and outgoing network connections for the extension's loopback listener and outbound sockets.

[Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) requires a system extension for Developer ID distribution on macOS. That packaging needs separate activation, `packet-tunnel-provider-systemextension` and system-context credential storage. This user-context app extension targets App Store distribution.

## Destination routing

Store a trusted UTF-8 Corduit YAML or JSON profile as `kSecClassGenericPassword` in the shared `kSecAttrAccessGroup`. Use `kSecUseDataProtectionKeychain`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `kSecReturnPersistentRef` with `SecItemAdd` or query the existing item's persistent reference. Keep the profile and credentials out of preferences and start options. The extension needs unattended read access. Configure a loopback SOCKS5 or mixed inbound, IPv6 and a real upstream VPN service. Disable LAN access and unnecessary listeners. Use loopback authentication on shared systems.

In an async throwing context, select the app's saved manager by provider bundle ID with `NETunnelProviderManager.loadAllFromPreferences()`, or create `NETunnelProviderManager()` on first use. Update it while disconnected. The first save requires user consent.

```swift
let settings = CorduitTunnelConfiguration(
    remoteAddress: endpointIP, dnsServers: resolverIPs, excludedRoutes: otherEndpointIPs
)
manager.protocolConfiguration = try settings.makeProtocol(
    providerBundleIdentifier: extensionBundleID, profileReference: persistentReference
)
manager.localizedDescription = "Corduit"
manager.isEnabled = true
try await manager.saveToPreferences()
try await manager.loadFromPreferences()
try manager.connection.startVPNTunnel()
```

Observe `NEVPNStatusDidChange` for connection state. Use `manager.connection.stopVPNTunnel()` and wait for `.disconnected` before changing the profile or restarting.

- Supply numeric addresses. Resolve the upstream before enabling capture. Its `remoteAddress` is automatically excluded. Include all other upstream and bootstrap destinations requiring bypass as IPv4/IPv6 literals or network-aligned CIDRs. Refresh them on endpoint changes. Exclusions bypass the VPN for every selected app. Default-route exclusions, IPv4-mapped IPv6 literals and exclusions covering a configured tunnel resolver are rejected.
- The bundled host excludes loopback, private LAN, link-local, multicast and the Tailscale address ranges. LocalSend discovery and file traffic follow the system's LAN routes. Supply tunnel DNS servers outside the excluded prefixes. [Route policy](Configuration.md#localsend-与-tailscale)
- Both default routes are installed with `198.18.0.1/32` and `fd00:198:18::1/128` by default. Override the addresses to avoid conflicts. DNS matches all domains. Supply reachable resolver IPs consistent with the profile's DNS policy. MTU defaults to 1400 and must be at least 1280. Modes `0/1/2/3` select profile/global/direct/rule.
- `corduit_packet_flow_start_proxy` turns off `tun.enable` or `general.tun.enable` in memory before starting the inbound. It preserves DNS policy. Configure interface addresses, exclusions and MTU in the host. Omit desktop-only route/device options and any conflicting profile MTU. Never enable a second TUN or native route manager in this process.

## Per-app VPN

Leaving `perApp` unset requires destination routing. A configured scope requires `.sourceApplication` and the same set of signing identities in `provider.appRules`. Ordering is immaterial. An empty list, duplicate identifier, different requirement or missing mapping stops startup before the extension reads credentials. The operating system may further restrict matches by destination or helper process. This check runs at startup. Reconnect after profile changes.

### macOS

Obtain the code signing identifier and designated requirement from the trusted, signed app. `codesign -d -r- /path/to/App.app` prints the requirement after `designated =>`. Keep the complete requirement expression, including its trust anchor. The [host adapter](../platform/apple/host/PerAppManager.swift) checks its syntax with Security and installs an [NEAppRule](https://developer.apple.com/documentation/networkextension/neapprule) for each identity. The system evaluates signatures. No process-name lookup is involved.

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

Run this on the main actor. Pass `nil` on first use. For updates select a disconnected per-app manager with the matching extension bundle ID. Keep destination-based configurations separate. Use the deployment method and entitlements approved for the distribution channel.

### Managed iOS and iPadOS

Production per-app VPN requires [device management](https://developer.apple.com/documentation/devicemanagement/applayervpn). Assign the same `VPNUUID` to the managed apps and the `com.apple.vpn.managed.applayer` payload. Set `VPNType` to `VPN`, `VPNSubType` to the containing app ID, `VPN.ProviderType` to `packet-tunnel`, `VPN.ProviderBundleIdentifier` to the extension ID and `VPN.RemoteAddress` to `remoteAddress`.

1. Set `settings.perApp` to `CorduitAppScope(applications: managedIDs.map { .init(signingIdentifier: $0) }, managedProfileID: profileID)`. Use the actual managed app IDs and a stable `UUID` for the local profile. Omit macOS designated requirements.
2. Set `VendorConfig` to the dictionary returned by `try settings.vendorConfiguration()`. Preserve `corduit` as property-list data. Omit VPN passwords and password references when using a managed profile ID.
3. Set `CorduitProfileAccessGroup` in both targets’ Info.plist to the expanded shared Keychain access group. Provision the trusted profile in the app with `try CorduitTunnelConfiguration.managedProfileQuery(profileID)`, `kSecValueData` and `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. The query fixes the service, account and access group. The extension fails if the item is unavailable.

The device administrator controls assignment. An ordinary iOS app cannot enable per-app VPN simply by saving a list of bundle identifiers. See [NETunnelProviderManager](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager) for development mapping and deployment restrictions.

## Operation and verification

The host processes one NE input batch at a time, in order, yielding to the lifecycle queue after at most 128 packets. Larger batches resume at the next packet. When the 128-slot Rust input queue is full, the host pauses new reads and retries the blocked packet twice at 2 ms intervals. If both retries fail, it counts that packet as dropped and continues with the rest of the batch.

Rust bounds output to 512 packets and 1 MiB. The host drains up to 32 replies per batch, keeps only one reply batch outstanding and cancels on terminal read or write failure. Stop invalidates the pump, joins its reader, stops the engine and clears settings. Late callbacks cannot operate on the next session.

On macOS run `cargo test --locked --test apple_packet_flow` for the in-process ABI, dual-stack DNS, TCP forwarding through a loopback SOCKS5 upstream under domain and port rules, and mode restoration. CI runs [packet ordering and backpressure](../tests/apple_packet_input.swift) and [routing scope](../tests/apple_app_scope.swift) checks with Swift 6. On a signed device, compare TCP, UDP and DNS from selected and unselected apps. Test missing mappings, excluded destinations, IPv6-only networks, sleep and path changes, interrupted startup, rapid reconnects and permission revocation. SDK checks alone cannot verify system routing or device packet delivery.
