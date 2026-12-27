import Foundation
#if os(macOS)
import NetworkExtension
#endif

@main
struct AppScopeTest {
    typealias App = CorduitAppScope.Application

    static func rejected(_ action: () throws -> Void) {
        do {
            try action()
            preconditionFailure("unexpectedly accepted application scope")
        } catch {}
    }

    static func main() throws {
        try CorduitAppScope.verify(nil, perApp: false, installed: [], requiresSignature: false)
        let first = App(signingIdentifier: "org.example.Reader")
        let second = App(signingIdentifier: "org.example.Editor")
        let managed = CorduitAppScope(applications: [first, second], managedProfileID: UUID())
        let bytes = try PropertyListEncoder().encode(managed)
        let loaded = try PropertyListDecoder().decode(CorduitAppScope.self, from: bytes)
        precondition(loaded.managedProfileID == managed.managedProfileID)
        try CorduitAppScope.verify(loaded, perApp: true, installed: [second, first], requiresSignature: false)
        rejected { try CorduitAppScope.verify(nil, perApp: true, installed: [], requiresSignature: false) }
        rejected { try CorduitAppScope.verify(nil, perApp: false, installed: [first], requiresSignature: false) }
        rejected { try CorduitAppScope.verify(managed, perApp: false, installed: [], requiresSignature: false) }
        for rules in [[], [first], [second, second], [first, second, first],
                      [first, App(signingIdentifier: "org.example.editor")]] {
            rejected { try CorduitAppScope.verify(managed, perApp: true, installed: rules, requiresSignature: false) }
        }
        for id in ["", "*", "org.*", "a b", "a\u{0}b", "a\nb"] {
            let bad = CorduitAppScope(applications: [App(signingIdentifier: id)])
            rejected { try bad.validate(requiresSignature: false) }
        }
        for rules in [[], [first, first]] {
            rejected { try CorduitAppScope(applications: rules).validate(requiresSignature: false) }
        }
        let rule = App(signingIdentifier: first.signingIdentifier,
                       designatedRequirement: "identifier \"org.example.Reader\" and anchor apple generic")
        let mac = CorduitAppScope(applications: [rule])
        try CorduitAppScope.verify(mac, perApp: true, installed: [rule], requiresSignature: true)
        rejected { try mac.validate(requiresSignature: false) }
        rejected { try managed.validate(requiresSignature: true) }
        var different = rule
        different.designatedRequirement = "anchor apple"
        rejected { try CorduitAppScope.verify(mac, perApp: true, installed: [different], requiresSignature: true) }
        for text in ["", "  ", "anchor apple\u{0}"] {
            different.designatedRequirement = text
            rejected { try CorduitAppScope(applications: [different]).validate(requiresSignature: true) }
        }

        #if os(macOS)
        var config = CorduitTunnelConfiguration(remoteAddress: "192.0.2.1", dnsServers: ["2001:db8::1"])
        let bundle = "org.example.PacketTunnel"
        let reference = Data([1, 2, 3])
        let full = try config.makeProtocol(providerBundleIdentifier: bundle, profileReference: reference)
        let decoded = try CorduitTunnelConfiguration.decode(full)
        precondition(decoded.perApp == nil)
        let routes = try decoded.networkSettings()
        let v4 = routes.ipv4Settings?.excludedRoutes ?? []
        let v6 = routes.ipv6Settings?.excludedRoutes ?? []
        precondition(v4.contains { $0.destinationAddress == "192.168.0.0" && $0.destinationSubnetMask == "255.255.0.0" })
        precondition(v4.contains { $0.destinationAddress == "224.0.0.0" && $0.destinationSubnetMask == "224.0.0.0" })
        precondition(v4.contains { $0.destinationAddress == "100.64.0.0" && $0.destinationSubnetMask == "255.192.0.0" })
        precondition(v6.contains { $0.destinationAddress == "fc00::" && $0.destinationNetworkPrefixLength.intValue == 7 })
        try decoded.verifyRouting(.destinationIP, rules: nil)
        config.perApp = mac
        let proto = try config.makeProtocol(providerBundleIdentifier: bundle, profileReference: reference)
        let checked = try CorduitTunnelConfiguration.decode(proto)
        let installed = NEAppRule(signingIdentifier: rule.signingIdentifier,
                                  designatedRequirement: rule.designatedRequirement!)
        try checked.verifyRouting(.sourceApplication, rules: [installed])
        rejected { try checked.verifyRouting(.destinationIP, rules: nil) }
        rejected { try checked.verifyRouting(.sourceApplication, rules: []) }
        config.excludedRoutes = ["2001:db8::/64"]
        rejected { _ = try config.networkSettings() }
        config.excludedRoutes = ["::ffff:192.0.2.2"]
        rejected { _ = try config.networkSettings() }
        #endif
    }
}
