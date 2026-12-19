import Foundation
import WinSDK
import Dispatch

typealias CFDictionary = [String: Any]
typealias CFTypeRef = AnyObject
let kSecClass = "class", kSecClassGenericPassword = "generic", kSecValuePersistentRef = "reference", kSecUseDataProtectionKeychain = "protection", kSecReturnData = "returnData", errSecSuccess = 0
func SecItemCopyMatching(_ query: CFDictionary, _ data: inout CFTypeRef?) -> Int {
    data = Data("profile \"hello\"\n".utf8) as NSData
    return query[kSecValuePersistentRef] as? Data == Data([1]) ? 0 : 1
}
struct IPv4Address {
    let rawValue: Data
    init?(_ text: String) {
        var bytes = [UInt8](repeating: 0, count: 4)
        guard inet_pton(Int32(AF_INET), text, &bytes) == 1 else { return nil }
        rawValue = Data(bytes)
    }
}
struct IPv6Address {
    let rawValue: Data
    init?(_ text: String) {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard inet_pton(Int32(AF_INET6), text, &bytes) == 1 else { return nil }
        rawValue = Data(bytes)
    }
}
class NEVPNProtocol { var serverAddress: String?; var passwordReference: Data? }
class NETunnelProviderProtocol: NEVPNProtocol { var providerBundleIdentifier: String?; var providerConfiguration: [String:Any]? }
class NEIPv4Route {
    let destinationAddress: String, subnetMask: String
    init(destinationAddress: String, subnetMask: String) { self.destinationAddress = destinationAddress; self.subnetMask = subnetMask }
    static func `default`() -> NEIPv4Route { NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0") }
}
class NEIPv6Route {
    let destinationAddress: String, networkPrefixLength: NSNumber
    init(destinationAddress: String, networkPrefixLength: NSNumber) { self.destinationAddress = destinationAddress; self.networkPrefixLength = networkPrefixLength }
    static func `default`() -> NEIPv6Route { NEIPv6Route(destinationAddress: "::", networkPrefixLength: 0) }
}
class NEIPv4Settings {
    var includedRoutes: [NEIPv4Route]?, excludedRoutes: [NEIPv4Route]?
    init(addresses:[String], subnetMasks:[String]) {}
}
class NEIPv6Settings {
    var includedRoutes: [NEIPv6Route]?, excludedRoutes: [NEIPv6Route]?
    init(addresses:[String], networkPrefixLengths:[NSNumber]) {}
}
class NEDNSSettings { var matchDomains: [String]?; init(servers:[String]) {} }
class NETunnelNetworkSettings {}
class NEPacketTunnelNetworkSettings: NETunnelNetworkSettings {
    var ipv4Settings: NEIPv4Settings?, ipv6Settings: NEIPv6Settings?, dnsSettings: NEDNSSettings?, mtu: NSNumber?
    init(tunnelRemoteAddress: String) {}
}
enum NEProviderStopReason { case userInitiated }
class NEPacketTunnelFlow {
    typealias Read = @Sendable ([Data], [NSNumber]) -> Void
    var reads = [Read]()
    var writes = [[Data]]()
    var failWrites = false
    func readPackets(completionHandler: @escaping Read) { reads.append(completionHandler) }
    func writePackets(_ packets: [Data], withProtocols families: [NSNumber]) -> Bool {
        precondition(packets.count == families.count)
        for (data, family) in zip(packets, families) { precondition(family.intValue == (data.first == 0x45 ? Int(AF_INET) : Int(AF_INET6))) }
        writes.append(packets)
        return !failWrites
    }
}
class NEPacketTunnelProvider {
    typealias Completion = @Sendable (Error?) -> Void
    var protocolConfiguration = NEVPNProtocol()
    let packetFlow = NEPacketTunnelFlow()
    var installed = [Completion]()
    var cleared = [Completion]()
    let installedEvent = DispatchSemaphore(value: 0)
    let clearedEvent = DispatchSemaphore(value: 0)
    let cancelledEvent = DispatchSemaphore(value: 0)
    func setTunnelNetworkSettings(_ settings: NETunnelNetworkSettings?, completionHandler: Completion?) {
        if settings != nil { installed.append(completionHandler!); installedEvent.signal() }
        else { cleared.append(completionHandler!); clearedEvent.signal() }
    }
    func startTunnel(options: [String: NSObject]?, completionHandler: @escaping Completion) {}
    func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {}
    func cancelTunnelWithError(_ error: Error?) { cancelledEvent.signal() }
}
import Foundation

/// Calls are synchronous and belong on the extension's lifecycle queue.
enum CorduitCore {
    enum Failure: Error { case start, openFlow, readFlow, writeFlow }

    private static let initialized: Void = corduit_init()

    static func start(profile: String) throws {
        let arguments = try JSONEncoder().encode(["yaml_config": profile])
        _ = initialized
        let response = String(decoding: arguments, as: UTF8.self).withCString {
            corduit_call("start_proxy_from_yaml", $0)
        }
        defer { corduit_string_free(response.data) }
        // The dispatcher can fail after installing the engine. Never include
        // its profile-dependent error text in VPN diagnostics.
        guard response.code == 0 else {
            stop()
            throw Failure.start
        }
    }

    static func stop() {
        let response = corduit_call("stop_proxy", nil)
        defer { corduit_string_free(response.data) }
        if response.code != 0 { NSLog("Corduit engine shutdown failed") }
    }
}
import Foundation

/// Non-secret settings shared by the containing app and its packet tunnel extension.
struct CorduitTunnelConfiguration: Codable, Sendable {
    let remoteAddress: String
    let dnsServers: [String]
    var excludedRoutes: [String] = []
    var ipv4Address = "198.18.0.1"
    var ipv6Address = "fd00:198:18::1"
    var mtu: UInt16 = 1400
    var mode: Int32 = 0

    func makeProtocol(providerBundleIdentifier: String, profileReference: Data) throws -> NETunnelProviderProtocol {
        guard !providerBundleIdentifier.isEmpty, !profileReference.isEmpty else { throw Failure.invalidProfile }
        _ = try networkSettings()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = providerBundleIdentifier
        configuration.serverAddress = remoteAddress
        configuration.passwordReference = profileReference
        configuration.providerConfiguration = ["corduit": try PropertyListEncoder().encode(self)]
        return configuration
    }

    static func decode(_ configuration: NETunnelProviderProtocol) throws -> Self {
        guard let data = configuration.providerConfiguration?["corduit"] as? Data else {
            throw Failure.invalidProfile
        }
        let result = try PropertyListDecoder().decode(Self.self, from: data)
        guard result.remoteAddress == configuration.serverAddress else { throw Failure.invalidProfile }
        return result
    }

    enum Failure: Error {
        case invalidProfile, invalidAddress, invalidRoute, excludedDNS, invalidModeOrMTU
    }

    func networkSettings() throws -> NEPacketTunnelNetworkSettings {
        guard (0...3).contains(mode), mtu >= 1280 else { throw Failure.invalidModeOrMTU }
        let v4 = try Self.unicast(ipv4Address)
        let v6 = try Self.unicast(ipv6Address)
        let remote = try Self.unicast(remoteAddress)
        let servers = try dnsServers.map(Self.unicast)
        guard v4.count == 4, v6.count == 16, remote != v4, remote != v6,
              !servers.isEmpty, !servers.contains(v4), !servers.contains(v6) else {
            throw Failure.invalidAddress
        }

        var bypass4 = [NEIPv4Route]()
        var bypass6 = [NEIPv6Route]()
        var seen = Set<Data>()
        for route in [remoteAddress] + excludedRoutes {
            let parts = route.split(separator: "/", omittingEmptySubsequences: false)
            guard let first = parts.first, !first.isEmpty else { throw Failure.invalidRoute }
            let destination = String(first)
            let bytes = try Self.address(destination)
            let width = bytes.count * 8
            guard parts.count <= 2, let prefix = parts.count == 1 ? width : Int(parts[1]),
                  (1...width).contains(prefix) else { throw Failure.invalidRoute }
            guard seen.insert(bytes + [UInt8(prefix)]).inserted else { continue }
            let mask = (0..<bytes.count).map { index in
                let hostBits = min(8, max(0, 8 * (index + 1) - prefix))
                return UInt8.max << hostBits
            }
            guard Self.masked(bytes, mask) == bytes else { throw Failure.invalidRoute }
            guard !servers.contains(where: { $0.count == bytes.count && Self.masked($0, mask) == bytes }) else {
                throw Failure.excludedDNS
            }
            if width == 32 {
                bypass4.append(NEIPv4Route(destinationAddress: destination,
                                           subnetMask: mask.map(String.init).joined(separator: ".")))
            } else {
                bypass6.append(NEIPv6Route(destinationAddress: destination,
                                           networkPrefixLength: NSNumber(value: prefix)))
            }
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        let ipv4 = NEIPv4Settings(addresses: [ipv4Address], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [.default()]
        ipv4.excludedRoutes = bypass4
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: [ipv6Address], networkPrefixLengths: [128])
        ipv6.includedRoutes = [.default()]
        ipv6.excludedRoutes = bypass6
        settings.ipv6Settings = ipv6
        let dns = NEDNSSettings(servers: dnsServers)
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    private static func address(_ text: String) throws -> Data {
        guard !text.contains("%"), !text.utf8.contains(0),
              let bytes = IPv4Address(text)?.rawValue ?? IPv6Address(text)?.rawValue else {
            throw Failure.invalidAddress
        }
        return bytes
    }

    private static func unicast(_ text: String) throws -> Data {
        let bytes = try address(text)
        if bytes.count == 4 {
            guard (1...223).contains(bytes[0]), bytes[0] != 127 else { throw Failure.invalidAddress }
        } else if bytes[0] == 0xff || bytes.prefix(15).allSatisfy({ $0 == 0 }) && bytes[15] <= 1 {
            throw Failure.invalidAddress
        }
        return bytes
    }

    private static func masked(_ address: Data, _ mask: [UInt8]) -> Data {
        Data(zip(address, mask).map { $0 & $1 })
    }
}
import Dispatch
import Foundation

/// One immutable Rust session per pump. Only `reader` touches the scratch buffer.
/// The lifecycle queue serializes submissions, writes, rearming and shutdown.
final class PacketPump: @unchecked Sendable {
    private let queue: DispatchQueue
    private let reader = DispatchQueue(label: "Corduit.packet-reader", qos: .userInitiated)
    private let flow: NEPacketTunnelFlow
    private let id: UInt64
    private let mtu: Int
    private let failed: (CorduitCore.Failure) -> Void
    private var buffer = [UInt8](repeating: 0, count: Int(CORDUIT_PACKET_FLOW_BUFFER_SIZE))
    private var stopped = false
    private var dropped = 0

    init(queue: DispatchQueue, flow: NEPacketTunnelFlow, config: CorduitTunnelConfiguration,
         failed: @escaping (CorduitCore.Failure) -> Void) throws {
        self.queue = queue
        self.flow = flow
        self.failed = failed
        mtu = Int(config.mtu)
        id = corduit_packet_flow_start(config.mode, config.mtu)
        guard id != 0 else { throw CorduitCore.Failure.openFlow }
    }

    func start() {
        readInput()
        readReplies()
    }

    func stop() {
        stopped = true
        if corduit_packet_flow_stop(id) != 0 { NSLog("Corduit packet flow already closed or stop failed") }
        // Reader only ever posts asynchronously back to queue.
        reader.sync {}
        if dropped != 0 { NSLog("Corduit dropped %ld input packets", dropped) }
    }

    private static func family(_ packet: Data) -> NSNumber? {
        guard let first = packet.first else { return nil }
        switch first >> 4 {
        case 4: return NSNumber(value: AF_INET)
        case 6: return NSNumber(value: AF_INET6)
        default: return nil
        }
    }

    private func readInput() {
        flow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let batch = zip(packets, protocols).prefix(128).compactMap { packet, family -> Data? in
                guard packet.count <= self.mtu, Self.family(packet) == family else { return nil }
                return packet
            }
            let discarded = packets.count - batch.count
            self.queue.async { [weak self] in
                guard let self, !self.stopped else { return }
                self.dropped += discarded
                self.submit(batch[...], retries: 2)
            }
        }
    }

    private func submit(_ batch: ArraySlice<Data>, retries: Int) {
        for index in batch.indices {
            let result = batch[index].withUnsafeBytes { bytes in
                corduit_packet_flow_submit(id, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
            if result == 0 {
                // Pause NE reads while the core drains. Retry the unsent suffix in order.
                let pending = batch[index...]
                queue.asyncAfter(deadline: .now() + .milliseconds(2)) { [weak self] in
                    guard let self, !self.stopped else { return }
                    if retries > 0 {
                        self.submit(pending, retries: retries - 1)
                    } else {
                        self.dropped += pending.count
                        self.readInput()
                    }
                }
                return
            }
            // Invalid packets are local drops. The reader detects a dead session.
            if result < 0 { dropped += 1 }
        }
        readInput()
    }

    private func readReplies() {
        reader.async { [self] in
            let batch = readBatch()
            queue.async { [weak self] in
                guard let self, !self.stopped else { return }
                guard let batch else { return self.failed(.readFlow) }
                if !batch.isEmpty {
                    let families = batch.compactMap(Self.family)
                    guard families.count == batch.count,
                          self.flow.writePackets(batch, withProtocols: families) else {
                        return self.failed(.writeFlow)
                    }
                }
                // No second batch may queue behind a slow NE writer.
                self.readReplies()
            }
        }
    }

    private func readBatch() -> [Data]? {
        var packets = [Data]()
        var size = 0
        while packets.count < 32 && size < 64 * 1024 {
            let count = buffer.withUnsafeMutableBufferPointer { bytes in
                corduit_packet_flow_read(id, bytes.baseAddress, bytes.count, packets.isEmpty ? 250 : 0)
            }
            if count < 0 { return nil }
            if count == 0 { break }
            packets.append(Data(buffer.prefix(Int(count))))
            size += Int(count)
        }
        return packets
    }
}
import Dispatch
import Foundation

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    // Corduit has one process-wide engine, even if NE creates multiple providers.
    private static let host = TunnelHost()

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping @Sendable (Error?) -> Void) {
        Self.host.queue.async { Self.host.start(self, completionHandler) }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping @Sendable () -> Void) {
        Self.host.queue.async { Self.host.stop(self, completionHandler) }
    }
}

/// All mutable session state is confined to `queue`. Asynchronous NE callbacks
/// must match both the owning session object and its pending operation.
private final class TunnelHost: @unchecked Sendable {
    typealias Start = @Sendable (Error?) -> Void
    typealias Stop = @Sendable () -> Void
    enum Failure: Error { case busy, profileUnavailable, cancelled, settingsTimeout }

    private final class Session: @unchecked Sendable {
        enum Phase { case applying, running, clearing }
        let provider: PacketTunnelProvider
        let config: CorduitTunnelConfiguration
        var phase = Phase.applying
        var start: Start?
        var stops = [Stop]()
        var pump: PacketPump?

        init(_ provider: PacketTunnelProvider, _ config: CorduitTunnelConfiguration, _ start: @escaping Start) {
            self.provider = provider
            self.config = config
            self.start = start
        }
    }

    let queue = DispatchQueue(label: "Corduit.tunnel", qos: .userInitiated)
    private var active: Session?

    func start(_ provider: PacketTunnelProvider, _ completion: @escaping Start) {
        guard active == nil else { return completion(Failure.busy) }
        do {
            guard let proto = provider.protocolConfiguration as? NETunnelProviderProtocol,
                  let reference = proto.passwordReference else { throw Failure.profileUnavailable }
            let config = try CorduitTunnelConfiguration.decode(proto)
            let settings = try config.networkSettings()
            try CorduitCore.start(profile: Self.profile(reference))
            let session = Session(provider, config, completion)
            active = session
            provider.setTunnelNetworkSettings(settings) { [weak session] error in
                self.queue.async { [weak session] in
                    guard let session else { return }
                    self.applied(session, error)
                }
            }
            queue.asyncAfter(deadline: .now() + .seconds(10)) { [weak session] in
                guard let session else { return }
                self.applied(session, Failure.settingsTimeout)
            }
        } catch {
            completion(error)
        }
    }

    private func applied(_ session: Session, _ error: Error?) {
        guard active === session, session.phase == .applying else { return }
        if !session.stops.isEmpty { return shutdown(session, Failure.cancelled) }
        if let error { return shutdown(session, error) }
        do {
            let pump = try PacketPump(queue: queue, flow: session.provider.packetFlow, config: session.config) {
                [weak session] failure in
                guard let session, self.active === session, session.phase == .running else { return }
                self.shutdown(session, failure)
            }
            session.pump = pump
            session.phase = .running
            pump.start()
            let completion = session.start
            session.start = nil
            completion?(nil)
        } catch {
            shutdown(session, error)
        }
    }

    func stop(_ provider: PacketTunnelProvider, _ completion: @escaping Stop) {
        guard let session = active, session.provider === provider else { return completion() }
        session.stops.append(completion)
        // Let an outstanding settings request settle before clearing it. Its
        // completion will see the queued stop and never open a packet flow.
        if session.phase == .running { shutdown(session, nil) }
    }

    private func shutdown(_ session: Session, _ error: Error?) {
        session.phase = .clearing
        session.pump?.stop()
        session.pump = nil
        CorduitCore.stop()
        session.provider.setTunnelNetworkSettings(nil) { [weak session] clearError in
            self.queue.async { [weak session] in
                guard let session else { return }
                if clearError != nil { NSLog("Corduit could not clear tunnel settings") }
                self.finish(session, error)
            }
        }
        queue.asyncAfter(deadline: .now() + .seconds(3)) { [weak session] in
            guard let session else { return }
            self.finish(session, error ?? Failure.settingsTimeout)
        }
    }

    private func finish(_ session: Session, _ error: Error?) {
        guard active === session, session.phase == .clearing else { return }
        active = nil
        if let start = session.start {
            start(error ?? Failure.cancelled)
        } else if let error, session.stops.isEmpty {
            session.provider.cancelTunnelWithError(error)
        }
        for stop in session.stops { stop() }
    }

    private static func profile(_ reference: Data) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecValuePersistentRef as String: reference,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnData as String: true
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, (1...16 * 1024 * 1024).contains(data.count),
              let text = String(data: data, encoding: .utf8) else { throw Failure.profileUnavailable }
        return text
    }
}
extension DispatchSemaphore {
    func check(_ line: Int = #line) { precondition(wait(timeout: .now() + 3) == .success, "timeout at \(line)") }
}
@main struct Smoke {
    static func main() throws {
        let config = CorduitTunnelConfiguration(remoteAddress: "192.0.2.5", dnsServers: ["192.0.2.1", "2001:db8:1::1"], excludedRoutes:["198.51.100.0/24", "2001:db8:2::/48"], mtu:1310, mode:3)
        let settings = try config.networkSettings()
        precondition(settings.ipv4Settings?.excludedRoutes?.map { $0.subnetMask } == ["255.255.255.255", "255.255.255.0"])
        precondition(settings.ipv6Settings?.excludedRoutes?.first?.networkPrefixLength == 48)
        precondition(settings.dnsSettings?.matchDomains == [""] && settings.mtu == 1310)
        for invalid in ["", "localhost", "::/0", "1.1.1.1/24", "192.0.2.0/24", "2001:db8::/32", "1::/129", "1::/", "::1/1/2"] {
            var bad = config; bad.excludedRoutes = [invalid]; precondition((try? bad.networkSettings()) == nil, "accepted \(invalid)")
        }
        let p = PacketTunnelProvider()
        let other = PacketTunnelProvider()
        let proto = try config.makeProtocol(providerBundleIdentifier:"org.example.tunnel", profileReference: Data([1]))
        p.protocolConfiguration = proto
        let started = DispatchSemaphore(value:0), stopped = DispatchSemaphore(value:0), busy = DispatchSemaphore(value:0)
        let fail: NEPacketTunnelProvider.Completion = { error in precondition(error != nil); started.signal() }
        let success: NEPacketTunnelProvider.Completion = { error in precondition(error == nil); started.signal() }
        let stop: @Sendable () -> Void = { stopped.signal() }
        mock_set(2,1); p.startTunnel(options:nil, completionHandler:fail); started.check()
        precondition(mock_get(3)==1 && mock_get(4)==2)
        mock_set(2,0); p.startTunnel(options:nil, completionHandler:fail); p.installedEvent.check()
        other.startTunnel(options:nil) { error in precondition(error != nil); busy.signal() }; busy.check()
        p.stopTunnel(with:.userInitiated,completionHandler:stop); p.stopTunnel(with:.userInitiated,completionHandler:stop)
        p.installed.last!(nil); p.clearedEvent.check(); p.cleared.last!(nil); started.check(); stopped.check(); stopped.check()
        precondition(mock_get(6)==0 && mock_get(3)==2)
        mock_set(5,1); p.startTunnel(options:nil,completionHandler:fail); p.installedEvent.check(); p.installed.last!(nil); p.clearedEvent.check(); p.cleared.last!(nil); started.check()
        precondition(mock_get(3)==3); mock_set(5,0)
        p.startTunnel(options:nil,completionHandler:fail); p.installedEvent.check(); p.installed.last!(CorduitCore.Failure.start); p.clearedEvent.check(); p.cleared.last!(nil); started.check()
        precondition(mock_get(3)==4)
        mock_set(11,2); p.startTunnel(options:nil,completionHandler:success); p.installedEvent.check(); p.installed.last!(nil); started.check()
        let ipv4 = Data([0x45]), ipv6 = Data([0x60]), v4 = NSNumber(value: AF_INET), v6 = NSNumber(value: AF_INET6)
        mock_set(8,1); p.packetFlow.reads.last!([ipv4,ipv6],[v4,v6]); Thread.sleep(forTimeInterval:0.1)
        precondition(mock_get(7)==3 && mock_get(9)==0)
        precondition(p.packetFlow.writes.first?.map { $0.first } == [0x45,0x60])
        mock_set(8,0); p.packetFlow.reads.last!([ipv4,ipv6,ipv4,Data(),ipv4],[v4,v6,v6,v4]); Thread.sleep(forTimeInterval:0.1)
        precondition(mock_get(9)==2)
        let stale = p.packetFlow.reads.last!
        p.stopTunnel(with:.userInitiated,completionHandler:stop); p.clearedEvent.check(); p.cleared.last!(nil); stopped.check()
        p.startTunnel(options:nil,completionHandler:success); p.installedEvent.check(); p.installed.last!(nil); started.check()
        stale([ipv4],[v4]); p.installed.first!(nil); p.cleared.first!(nil); other.stopTunnel(with:.userInitiated, completionHandler:stop); stopped.check()
        precondition(mock_get(9)==2 && mock_get(12)==1 && mock_get(3)==5)
        p.packetFlow.failWrites = true; mock_set(11,2); p.clearedEvent.check(); p.cleared.last!(nil); p.cancelledEvent.check()
        precondition(mock_get(12)==2 && mock_get(3)==6)
        p.startTunnel(options:nil,completionHandler:success); p.installedEvent.check(); p.installed.last!(nil); started.check()
        mock_set(10,1); p.clearedEvent.check(); p.cleared.last!(nil); p.cancelledEvent.check()
        precondition(mock_get(12)==3 && mock_get(3)==7 && mock_get(4)==14)
        print("Passed Swift lifecycle, dual-stack, route, FFI, backpressure and stale-callback smoke checks")
    }
}
