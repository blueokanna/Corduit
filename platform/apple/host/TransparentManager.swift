#if os(macOS)
import Foundation
import NetworkExtension

/// Containing application only. Load saved managers before selecting the one
/// to update. Callers save preferences, obtain consent and start the connection.
@MainActor
enum CorduitTransparentProxy {
    enum Failure: Error { case invalidProvider, activeOrForeignConfiguration }

    static func manager(updating saved: NETransparentProxyManager? = nil,
                        providerBundleIdentifier: String,
                        profileReference: Data) throws -> NETransparentProxyManager {
        guard !profileReference.isEmpty, !providerBundleIdentifier.isEmpty,
              providerBundleIdentifier == providerBundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        else { throw Failure.invalidProvider }
        if let saved {
            guard saved.connection.status == .disconnected,
                  let proto = saved.protocolConfiguration as? NETunnelProviderProtocol,
                  proto.providerBundleIdentifier == providerBundleIdentifier else {
                throw Failure.activeOrForeignConfiguration
            }
        }
        let manager = saved ?? NETransparentProxyManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerBundleIdentifier
        proto.passwordReference = profileReference
        proto.serverAddress = "127.0.0.1"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Corduit Transparent Proxy"
        manager.isEnabled = true
        return manager
    }
}
#endif
