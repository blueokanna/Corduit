import Foundation
import Network
import NetworkExtension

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
