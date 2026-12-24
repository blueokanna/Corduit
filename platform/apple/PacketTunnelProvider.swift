import Dispatch
import Foundation
import NetworkExtension
import Security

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
            guard let proto = provider.protocolConfiguration as? NETunnelProviderProtocol else {
                throw Failure.profileUnavailable
            }
            let config = try CorduitTunnelConfiguration.decode(proto)
            try config.verifyRouting(provider.routingMethod, rules: provider.appRules)
            let settings = try config.networkSettings()
            try CorduitCore.start(profile: Self.profile(proto.passwordReference, config.perApp?.managedProfileID))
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

    private static func profile(_ reference: Data?, _ managedID: UUID?) throws -> Data {
        var query: [String: Any]
        if let managedID {
            guard reference == nil else { throw Failure.profileUnavailable }
            query = try CorduitTunnelConfiguration.managedProfileQuery(managedID)
        } else {
            guard let reference, !reference.isEmpty else { throw Failure.profileUnavailable }
            query = [
                kSecClass as String: kSecClassGenericPassword,
                kSecValuePersistentRef as String: reference,
                kSecUseDataProtectionKeychain as String: true
            ]
        }
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, !data.isEmpty else { throw Failure.profileUnavailable }
        return data
    }
}
