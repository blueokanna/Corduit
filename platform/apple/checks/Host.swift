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
