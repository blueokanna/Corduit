# Platform traffic capture

[简体中文](Platform-Access.zh-CN.md) · [Verification](Verification.md#native-traffic-policy)

Start the engine in the process that owns the adapter or extension. Packet paths use a loopback SOCKS5 or mixed inbound. Each device has a 128-packet, 1 MiB ingress payload budget. Four slots and space for four maximum-size IP packets remain available to DNS during congestion. The 512-packet egress limit includes a separate 1 MiB payload budget. These limits cover the queues. The OS, workers, TCP state and allocator consume additional memory.

## Windows

### Route local clients by PID

In rule mode, point the client at Corduit's loopback HTTP or SOCKS5 listener. The following example allows PID 1234 to connect directly and rejects other clients. Replace 1234 with the live client PID and reload the profile after a restart. Windows can reuse process IDs. A range such as `2100-2103` and a list such as `1234/5678` also work.

```yaml
mode: rule
mixed-port: 7890
allow-lan: false
rules:
  - PROCESS-PID,1234,DIRECT
  - MATCH,REJECT
```

The engine queries IP Helper only when a rule needs the socket owner. TCP uses both endpoints. UDP requires a single owner across matching local bindings. LAN clients and ambiguous or missing owners skip the positive PID condition. These rules also work on flows already delivered through Wintun. The WFP listener receives the PID with the original destination. [Loopback and TUN tests](../src/engine/inbound/socks5.rs) · [Windows owner lookup](../src/engine/process/windows.rs)

| Host operation | Traffic selected | Prerequisites |
| --- | --- | --- |
| `enable_tun_mode()` | IP packets selected by the route table | Elevated process and signed adapter package |
| `set_windows_tun_process_guard(&pids)` | New flows of the specified PIDs leaving the active tunnel | Wintun routing, BFE access and the signed PID driver |
| `set_windows_tcp_redirect(&pids)` | New non-loopback TCP connections from the selected processes | Running engine, BFE access and the signed PID driver |

```rust
use corduit::api;

fn capture_client(pid: u32, run_client: impl FnOnce()) -> corduit::Result<()> {
    api::set_windows_tcp_redirect(&[pid])?;
    run_client();
    api::set_windows_tcp_redirect(&[])
}
```

### Wintun and outbound filtering

Each receive or transmit ring keeps up to eight packet reservations inline. An overlap of nine or more owners switches that ring to a bitmap. A session at MTU 1500 uses 1 MiB per direction and a 32 KiB bitmap for each ring that crosses the threshold. Earlier reservations still control publication order. The map is released once all reservations have completed. [Memory and completion tests](Verification.md#wintun-reservation-tracking)

Use `enable_tun_mode` and `disable_tun_mode` for signed Wintun capture. The embedded driver package and the Rust adapter and ring implementation ship with the engine. `set_windows_tun_process_guard(&pids)` adds a per-process egress restriction after Wintun routing starts. `guard_applications` accepts executable paths without the optional PID driver. The guards check new non-loopback flows on both IP families. Retain the application guard through route restoration. [Windows TUN](../README.md#windows-tun)

### TCP connection redirection

`set_windows_tcp_redirect(&pids)` directs new non-loopback TCP connections from selected processes to two ephemeral loopback listeners. Start the proxy first. The ALE callout supplies the original destination and PID, and the relay reads WFP records before applying the engine's routing rules. Use inbound type `WFP` or an executable rule. An empty slice stops capture. Reinstall after a client relaunch or BFE restart. UDP uses the routed Wintun path. [Session owner](../src/runtime/windows_redirect.rs) · [Callouts](../platform/windows/wfp/corduit_pid.c)

### Driver packaging and lifetime

Build the optional kernel package with a matching SDK, WDK, Clang and LLD for Windows 10 version 2004 or later. Select `x64` or `arm64`. Generate the catalog with the WDK, obtain a Windows-accepted driver signature, stage `corduit_pid.inf` and start the demand-start `CorduitPid` service before installing PID policies. Stop capture before stopping the service. BFE sessions own the filters, provider contexts and callouts. Opening a PID policy requires BFE permissions and a registered driver. [Build script](../platform/windows/wfp/build.ps1) · [Service manifest](../platform/windows/wfp/corduit_pid.inf)

The host must own the WFP policy for the lifetime of capture. Dynamic filters expire at session close. If a callout unregisters, Windows permits the matching image's traffic because the missing callout can no longer distinguish PIDs. A host that requires continuous egress restrictions must monitor the service and keep its Wintun application policy active. Existing TCP streams retain their original paths.

Use a clean output directory. `-Submission` runs InfVerif and Inf2Cat and creates a CAB per architecture with the INF, SYS, PDB and CAT in a driver subdirectory. Supply `-SigningThumbprint` to sign each CAB using a certificate registered with your Hardware Program account. Microsoft regenerates the catalog during signing. Extract the matching return package before verification. [Microsoft submission requirements](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-attestation) · [Acceptance script](../platform/windows/wfp/acceptance.ps1)

```powershell
foreach ($arch in 'x64', 'arm64') {
    ./platform/windows/wfp/build.ps1 -Architecture $arch -Submission
    llvm-readobj --file-headers --coff-imports "target/wfp/$arch/corduit_pid.sys"
}
./platform/windows/wfp/acceptance.ps1 -Action Inspect
./platform/windows/wfp/acceptance.ps1 -Action Test -Elevate
```

The two CABs under `target/wfp/submission` are inputs to the Hardware dashboard. The current build host found zero available submission signers. A Hardware Program account needs a registered EV certificate. The local `-Action Verify` checks the native machine type, the service INF, the catalog trust chain and its kernel-policy coverage of both members. [Microsoft certificate requirements](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-reqs)

Verify both returned catalogs against the matching release INF and each native binary. Install only the local architecture from elevated PowerShell. The test runner checks the executable digest in the elevated session and reports a failure if a test selector matches zero cases.

```powershell
foreach ($arch in 'x64', 'arm64') {
    ./platform/windows/wfp/acceptance.ps1 -Action Verify -Architecture $arch -Package "returned/$arch"
}
./platform/windows/wfp/acceptance.ps1 -Action Install -Package returned/x64
./platform/windows/wfp/acceptance.ps1 -Action Test -IncludePid
```

## macOS and iOS

### Packet Tunnel extension

The Packet Tunnel provider uses the public `NEPacketTunnelFlow` interface. Configure full-device or managed per-app routing in the containing application. Keep the keychain item accessible to the signed extension and drain the device reader before releasing the engine. [Packet Tunnel integration](Apple-Packet-Tunnel.md)

### Transparent proxy extension

On macOS 12+, build a separate transparent proxy target with `TransparentProxyProvider` as the principal class. Link NetworkExtension, Network, Security and the engine, and import `include/corduit_vpn.h`. Use the App Proxy entitlement for the selected extension packaging. In the containing app, load preferences with `NETransparentProxyManager.loadAllFromPreferences`, select this bundle's entry and call `CorduitTransparentProxy.manager`. Save the preferences and start the authorized connection. Store the UTF-8 profile in a shared data-protection keychain item and pass its persistent reference. The provider reads local SOCKS credentials through the in-process ABI. TCP preserves each half-close. UDP uses the engine's UoT v1 datagram framing. The limit is 256 concurrent flows with one outstanding batch per direction. [Host](../platform/apple/host/TransparentManager.swift) · [Provider](../platform/apple/TransparentProxyProvider.swift)

### Native utun and PF

For a privileged native host, configure a real utun control socket, addresses, resolver bypass and physical egress first. Call `corduit_apple_utun_start(fd, mode)` with 1 for global, 2 for direct or 3 for rule mode. The engine duplicates the socket and reads the actual interface name and MTU. The host owns the original descriptor and route journal. With PF enabled and the host's `anchor "org.corduit/*"` evaluated on outbound traffic, `corduit_apple_utun_uid_guard` blocks selected client UIDs from opening new off-utun TCP and UDP flows. Exclude the engine UID. Clear the guard, restore routes, disable TUN, and close the original descriptor. A cleanup failure retains the anchor for retry. iOS requires a privileged image providing utun and `/sbin/pfctl`. [Host ABI](../include/corduit_vpn.h) · [PF policy](../src/runtime/apple_pf.rs)

## Android and HarmonyOS 3/4

### VPN service

For devices with the Android compatibility runtime, merge the service manifest, Java source and JNI keep rules. Package `libcorduit.so` for the device ABI. The host requires API 26+ and the platform VPN authorization returned by `VpnService.prepare`. Save the private UTF-8 `filesDir/corduit.yaml` atomically before launching the foreground service. Use an explicit intent with `CorduitVpnService.ACTION_STOP` for shutdown. The service retains the descriptor and `protect(fd)` receiver until the worker exits. Check the system VPN indicator and interface removal during restart. [Service](../platform/android/src/main/java/com/blueokanna/corduit/CorduitVpnService.java) · [Manifest](../platform/android/src/main/AndroidManifest.xml)

### Native TUN and UID policy

On a privileged system, configure `tun.enable: false` and `tun.auto-route: false`. Start the engine and call `start_rooted_android_tun` with a dedicated IPv6 interface prefix. `attach_tun_uid_policy` requires a writable cgroup v2 directory, a free mark bit, a private table and rule priority. The cgroup link marks new TCP and UDP sockets for selected UIDs. The owner UID stays on physical egress. `detach_tun_uid_policy` suspends new marks. `disable_tun_mode` removes both policy routes and releases the native device. [UID policy](../src/netstack/ebpf/routes.rs)

### Netfilter policy

For Netfilter capture, configure two TPROXY inbounds bound to `127.0.0.1` and `::1` with `udp: true`. Run the helper in the same network namespace after the engine starts. Pass the engine PID, engine UID, one distinct client UID and the two listener ports. Reserve routing priority 9950, table 31481 and mark bit `0x40000000`. Netfilter needs `owner`, `MARK` and `TPROXY` for both families. Terminate the foreground helper and verify its exit before stopping the listeners. Its rollback removes the owned jumps, chains, rules and routes. [Policy helper](../platform/android/tproxy.sh) · [Isolated Android test](../tests/linux_tun/android_tproxy.rs)

The client UID owns the originating socket. Port 19500 receives IPv4, and 19501 receives IPv6. To capture another UID, stop the helper, check that it has restored the policy and restart it with the new UID. [Module permissions](../platform/android/src/main/AndroidManifest.xml)

```sh
sh /data/local/tmp/tproxy.sh "$ENGINE_PID" "$ENGINE_UID" "$CLIENT_UID" 19500 19501
```

## HarmonyOS NEXT

### VPN extension integration

The supplied VPN extension uses the API 22+ `protectProcessNet()` exemption. Build `libcorduit.so` for the selected OHOS ABI and pass its absolute path as `CORDUIT_LIBRARY` to CMake. Package the engine and `libcorduit_vpn.so` together. Register the type package, merge the extension declaration into the module and place the extension in `ets/vpn`. The containing app writes `corduit.yaml` to private files and invokes the VPN controller following user authorization. Match the host MTU of 1400. The extension creates a dual-stack descriptor, protects its process and starts the engine. A session ID prevents stale teardown callbacks from stopping a new engine. Hosts using `protect(fd)` must register a synchronous callback before opening the packet path. [ArkTS](../platform/ohos/CorduitVpnExtension.ets) · [N-API](../platform/ohos/bridge.c) · [Controller](../platform/ohos/VpnControl.ets) · [Module](../platform/ohos/module.fragment.json5)

### Native TUN service

On a system image granting native TUN configuration, use `start_system_ohos_tun` and the same UID policy lifecycle as rooted Android. The kernel must expose `/dev/tun` or `/dev/net/tun`, netlink and the required cgroup operations. The extension and native paths use exclusive device ownership. [Mobile TUN lifecycle](../src/runtime/unix_tun.rs)
