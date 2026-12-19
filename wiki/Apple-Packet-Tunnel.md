# Apple Packet Tunnel

`platform/apple` implements a full-tunnel `NEPacketTunnelProvider` app extension for iOS and Mac App Store macOS apps. The extension owns one Corduit engine and uses public `NEPacketTunnelFlow` APIs. The containing app owns VPN preferences and credentials.

## Build and sign

1. Use Xcode 16 or newer, Swift 6 with nonisolated default actor isolation, and a Packet Tunnel Provider target. This setup uses iOS 15+ or macOS 12+. Build on a Mac with the matching SDK and Rust target installed. From the repository root, build each required slice with the deployment target set to match Xcode.

   ```sh
   IPHONEOS_DEPLOYMENT_TARGET=15.0 cargo rustc --locked --release --lib --target aarch64-apple-ios --crate-type staticlib -- --print=native-static-libs
   MACOSX_DEPLOYMENT_TARGET=12.0 cargo rustc --locked --release --lib --target aarch64-apple-darwin --crate-type staticlib -- --print=native-static-libs
   ```

2. Link the extension against the matching `target/<triple>/release/libcorduit.a`, the native libraries/frameworks printed by Rust, `NetworkExtension`, `Network` and `Security`. Use separate slices for iOS Simulator (`aarch64-apple-ios-sim`) and Intel Mac (`x86_64-apple-darwin`) as needed. Set the extension's **Objective-C Bridging Header** to the repository's `include/corduit_vpn.h`. Add all `platform/apple/*.swift` files, including `PacketInput.swift`, to the extension and only `CorduitTunnelConfiguration.swift` to the app.
3. Embed and sign the `.appex` with its own bundle ID. Set `NSExtensionPointIdentifier` to `com.apple.networkextension.packet-tunnel` and `NSExtensionPrincipalClass` to `$(PRODUCT_MODULE_NAME).PacketTunnelProvider` inside `NSExtension`. Enable Network Extensions with `com.apple.developer.networking.networkextension` containing `packet-tunnel-provider` and the same Keychain Sharing access group in both signing profiles. On macOS enable App Sandbox and allow incoming and outgoing network connections for the extension's loopback listener and outbound sockets.

[Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) requires a system extension for Developer ID distribution on macOS. That packaging needs separate activation, `packet-tunnel-provider-systemextension` and system-context credential storage. This user-context app extension targets App Store distribution.

## Configure the containing app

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

- Supply numeric addresses. Resolve the upstream before enabling capture. Its `remoteAddress` is automatically excluded. Include all other upstream and bootstrap destinations requiring bypass as IPv4/IPv6 literals or network-aligned CIDRs. Refresh them on endpoint changes. Exclusions bypass the VPN for every app. Default-route exclusions and exclusions covering a configured tunnel resolver are rejected.
- Both default routes are installed with `198.18.0.1/32` and `fd00:198:18::1/128` by default. Override the addresses to avoid conflicts. DNS matches all domains. Supply reachable resolver IPs consistent with the profile's DNS policy. MTU defaults to 1400 and must be at least 1280. Modes `0/1/2/3` select profile/global/direct/rule.
- `corduit_packet_flow_start_proxy` turns off `tun.enable` or `general.tun.enable` in memory before starting the inbound. It preserves DNS policy. Configure interface addresses, exclusions and MTU in the host. Omit desktop-only route/device options and any conflicting profile MTU. Never enable a second TUN or native route manager in this process.

## Operation and verification

The host processes one NE input batch at a time, in order, yielding to the lifecycle queue after at most 128 packets. Larger batches resume at the next packet. When the 128-slot Rust input queue is full, the host pauses new reads and retries the blocked packet twice at 2 ms intervals. If both retries fail, it counts that packet as dropped and continues with the rest of the batch.

Rust bounds output to 512 packets and 1 MiB. The host drains up to 32 replies per batch, keeps only one reply batch outstanding and cancels on terminal read or write failure. Stop invalidates the pump, joins its reader, stops the engine and clears settings. Late callbacks cannot operate on the next session.

On macOS run `cargo test --locked --test apple_packet_flow` for the in-process ABI, dual-stack DNS, TCP forwarding through a loopback SOCKS5 upstream under domain and port rules, and mode restoration. CI also runs `tests/apple_packet_input.swift` with Swift 6 to check ordering and backpressure. Verify signed builds on each platform with real upstream traffic, DNS, excluded destinations, IPv6-only networks, sleep and path changes, bad profiles, interrupted startup, rapid reconnects and permission revocation. A cross-check alone cannot verify signing, system routing or device packet delivery.
