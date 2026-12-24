#if os(macOS)
import Foundation
import NetworkExtension
import Security

extension CorduitTunnelConfiguration {
    /// Containing app only. The caller chooses a saved configuration, obtains
    /// user consent and saves preferences after all identities have validated.
    @MainActor
    func perAppManager(updating existing: NETunnelProviderManager? = nil,
                       providerBundleIdentifier: String,
                       profileReference: Data) throws -> NETunnelProviderManager {
        guard let perApp else { throw CorduitAppScope.Failure.wrongScope }
        let proto = try makeProtocol(providerBundleIdentifier: providerBundleIdentifier,
                                     profileReference: profileReference)
        let rules = try perApp.applications.map { app -> NEAppRule in
            var compiled: SecRequirement?
            guard let requirement = app.designatedRequirement,
                  SecRequirementCreateWithString(requirement as CFString, [], &compiled) == errSecSuccess,
                  compiled != nil else { throw CorduitAppScope.Failure.invalidApplication }
            return NEAppRule(signingIdentifier: app.signingIdentifier, designatedRequirement: requirement)
        }
        if let existing {
            guard existing.routingMethod == .sourceApplication,
                  existing.connection.status == .disconnected,
                  let saved = existing.protocolConfiguration as? NETunnelProviderProtocol,
                  saved.providerBundleIdentifier == providerBundleIdentifier else {
                throw CorduitAppScope.Failure.wrongScope
            }
        }
        let manager = existing ?? NETunnelProviderManager.forPerAppVPN()
        manager.protocolConfiguration = proto
        manager.appRules = rules
        return manager
    }
}
#endif
