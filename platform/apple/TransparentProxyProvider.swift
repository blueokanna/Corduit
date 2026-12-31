#if os(macOS)
import Foundation
@preconcurrency import NetworkExtension
import Network

/// A separate transparent-proxy system extension owns its own Corduit engine.
/// The framework exempts provider-originated connections from its own rules.
final class TransparentProxyProvider: NETransparentProxyProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: "Corduit.transparent", qos: .userInitiated)
    private var endpoint: LocalProxy?
    private var sessions: [ObjectIdentifier: ProxySession] = [:]
    private var starting: (@Sendable (Error?) -> Void)?
    private var generation = 0

    enum Failure: Error { case config, protocolError, stopped, capacity, timeout }

    override func startProxy(options: [String: Any]? = nil,
                             completionHandler: @escaping @Sendable (Error?) -> Void) {
        queue.async {
            guard self.endpoint == nil, self.starting == nil,
                  let proto = self.protocolConfiguration as? NETunnelProviderProtocol else {
                return completionHandler(Failure.config)
            }
            do {
                try CorduitCore.start(profile: TunnelHost.profile(proto.passwordReference, nil))
            } catch {
                return completionHandler(error)
            }
            self.generation &+= 1
            let stamp = self.generation
            self.starting = completionHandler
            do {
                let proxy = try LocalProxy()
                let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
                settings.includedNetworkRules = [NENetworkRule(remoteNetwork: nil, remotePrefix: 0,
                    localNetwork: nil, localPrefix: 0, protocol: .any, direction: .outbound)]
                settings.excludedNetworkRules = [("127.0.0.0", 8), ("::1", 128)].map { host, width in
                    NENetworkRule(destinationNetwork: NWHostEndpoint(hostname: host, port: "0"),
                                  prefix: width, protocol: .any)
                }
                self.setTunnelNetworkSettings(settings) { error in
                    self.queue.async { self.complete(stamp, proxy, error) }
                }
                self.queue.asyncAfter(deadline: .now() + 10) { self.complete(stamp, proxy, Failure.timeout) }
            } catch {
                self.shutdown(error)
            }
        }
    }

    private func complete(_ stamp: Int, _ proxy: LocalProxy, _ error: Error?) {
        guard stamp == generation, let start = starting else { return }
        if let error { return shutdown(error) }
        starting = nil
        endpoint = proxy
        start(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        queue.async {
            self.shutdown(Failure.stopped)
            completionHandler()
        }
    }

    private func shutdown(_ error: Error) {
        let start = starting
        guard start != nil || endpoint != nil else { return }
        starting = nil
        endpoint = nil
        let flows = sessions.values
        sessions.removeAll()
        for session in flows { session.stop(error) }
        CorduitCore.stop()
        start?(error)
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard flow is NEAppProxyTCPFlow || flow is NEAppProxyUDPFlow else { return false }
        // Never return false for an admitted flow on resource or dial failure.
        // NETransparentProxyProvider would send it directly to its destination.
        queue.async {
            guard let endpoint = self.endpoint, self.sessions.count < 256 else {
                flow.closeReadWithError(Failure.capacity)
                flow.closeWriteWithError(Failure.capacity)
                return
            }
            let key = ObjectIdentifier(flow)
            let session = ProxySession(flow, endpoint, self.queue) { [weak self] in
                self?.sessions.removeValue(forKey: key)
            }
            self.sessions[key] = session
            session.start()
        }
        return true
    }
}

private typealias Failure = TransparentProxyProvider.Failure

private struct LocalProxy: Sendable {
    let host: Network.NWEndpoint.Host
    let port: Network.NWEndpoint.Port
    let authentication: Data?

    init() throws {
        var record = [UInt8](repeating: 0, count: 532)
        defer { record.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        let length = Int(corduit_transparent_endpoint(&record, record.count))
        guard length >= 10, length <= record.count, record[0] == 1,
              let port = Network.NWEndpoint.Port(rawValue: UInt16(record[2]) << 8 | UInt16(record[3])),
              port.rawValue > 0 else { throw Failure.config }
        self.port = port
        let index: Int
        if record[1] == 4, record[4] == 127, let ip = IPv4Address(Data(record[4..<8])) {
            host = .ipv4(ip)
            index = 8
        } else if record[1] == 6, length >= 22,
                  let ip = IPv6Address(Data(record[4..<20])), ip == .loopback {
            host = .ipv6(ip)
            index = 20
        } else { throw Failure.config }
        let password = index + 1 + Int(record[index])
        guard password < length, password + 1 + Int(record[password]) == length,
              (record[index] == 0) == (record[password] == 0) else { throw Failure.config }
        authentication = record[index] == 0 ? nil : Data([1] + record[index..<length])
    }
}

/// All state and I/O completions run on the provider's serial queue. Each
/// direction permits one outstanding read and one bounded write, with TCP FIN
/// delivered independently. UDP uses Corduit's framed SOCKS5 UoT v1 inbound.
private final class ProxySession: @unchecked Sendable {
    private let flow: NEAppProxyFlow
    private let proxy: LocalProxy
    private let channel: NWConnection
    private let queue: DispatchQueue
    private let remove: () -> Void
    private var closed = false
    private var connected = false
    private var ready = false
    private var readClosed = false
    private var writeClosed = false

    init(_ flow: NEAppProxyFlow, _ endpoint: LocalProxy, _ queue: DispatchQueue, _ remove: @escaping () -> Void) {
        self.flow = flow
        self.queue = queue
        self.proxy = endpoint
        self.remove = remove
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        channel = NWConnection(host: endpoint.host, port: endpoint.port, using: NWParameters(tls: nil, tcp: tcp))
    }

    func start() {
        channel.stateUpdateHandler = { [weak self] state in
            guard let self, !self.closed else { return }
            switch state {
            case .ready where !self.connected:
                self.connected = true
                self.negotiate()
            case .failed(let error): self.stop(error)
            case .cancelled: self.stop(Failure.stopped)
            default: break
            }
        }
        channel.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 15) { [weak self] in
            if let self, !self.ready { self.stop(Failure.timeout) }
        }
    }

    func stop(_ error: Error?) {
        guard !closed else { return }
        closed = true
        channel.stateUpdateHandler = nil
        channel.cancel()
        if !readClosed { flow.closeReadWithError(error) }
        if !writeClosed { flow.closeWriteWithError(error) }
        remove()
    }

    private func send(_ data: Data, then next: @escaping @Sendable () -> Void) {
        channel.send(content: data, completion: .contentProcessed { [weak self] error in
            guard let self, !self.closed else { return }
            if let error { return self.stop(error) }
            next()
        })
    }

    private func exact(_ count: Int, then next: @escaping @Sendable (Data) -> Void) {
        channel.receive(minimumIncompleteLength: count, maximumLength: count) { [weak self] bytes, _, _, error in
            guard let self, !self.closed else { return }
            guard let bytes, bytes.count == count else { return self.stop(error ?? Failure.protocolError) }
            next(bytes)
        }
    }

    private func negotiate() {
        let method: UInt8 = proxy.authentication == nil ? 0 : 2
        send(Data([5, 1, method])) {
            self.exact(2) { response in
                guard response == Data([5, method]) else { return self.stop(Failure.protocolError) }
                guard let auth = self.proxy.authentication else { return self.request() }
                self.send(auth) {
                    self.exact(2) { result in
                        guard result == Data([1, 0]) else { return self.stop(Failure.protocolError) }
                        self.request()
                    }
                }
            }
        }
    }

    private func request() {
        let destination: Data
        if let tcp = flow as? NEAppProxyTCPFlow {
            guard let remote = tcp.remoteEndpoint as? NWHostEndpoint,
                  let address = Self.encode(remote, datagram: false) else { return stop(Failure.config) }
            destination = address
        } else {
            let host = Array("sp.udp-over-tcp.arpa".utf8)
            destination = Data([3, UInt8(host.count)] + host + [0, 0])
        }
        send(Data([5, 1, 0]) + destination) {
            self.exact(4) { header in
                guard header.prefix(3) == Data([5, 0, 0]) else { return self.stop(Failure.protocolError) }
                self.address(header[3], datagram: false) { _ in self.open() }
            }
        }
    }

    private static func encode(_ endpoint: NWHostEndpoint, datagram: Bool) -> Data? {
        guard let port = UInt16(endpoint.port), port > 0 else { return nil }
        let host = endpoint.hostname
        var result = Data()
        if let ip = IPv4Address(host) {
            result.append(datagram ? 0 : 1)
            result.append(ip.rawValue)
        } else if let ip = IPv6Address(host) {
            guard ip.interface == nil else { return nil }
            result.append(datagram ? 1 : 4)
            result.append(ip.rawValue)
        } else {
            let bytes = Array(host.utf8)
            guard (1...255).contains(bytes.count), !host.contains(":"), !bytes.contains(0) else { return nil }
            result.append(datagram ? 2 : 3)
            result.append(UInt8(bytes.count))
            result.append(contentsOf: bytes)
        }
        result.append(UInt8(port >> 8))
        result.append(UInt8(truncatingIfNeeded: port))
        return result
    }

    private func address(_ type: UInt8, datagram: Bool, then next: @escaping @Sendable (NWHostEndpoint) -> Void) {
        let body: @Sendable (Int) -> Void = { size in
            self.exact(size + 2) { bytes in
                let octets = bytes.prefix(size)
                let port = UInt16(bytes[size]) << 8 | UInt16(bytes[size + 1])
                let name: String?
                switch (datagram, type) {
                case (true, 0), (false, 1): name = IPv4Address(octets).map { "\($0)" }
                case (true, 1), (false, 4): name = IPv6Address(octets).map { "\($0)" }
                default: name = String(data: octets, encoding: .utf8)
                }
                guard let name, !name.isEmpty, !datagram || port != 0 else { return self.stop(Failure.protocolError) }
                next(NWHostEndpoint(hostname: name, port: String(port)))
            }
        }
        switch (datagram, type) {
        case (true, 0), (false, 1): body(4)
        case (true, 1), (false, 4): body(16)
        case (true, 2), (false, 3): exact(1) { body(Int($0[0])) }
        default: stop(Failure.protocolError)
        }
    }

    private func open() {
        flow.open(withLocalEndpoint: nil) { error in
            self.queue.async {
                guard !self.closed else { return }
                if let error { return self.stop(error) }
                self.ready = true
                if let tcp = self.flow as? NEAppProxyTCPFlow {
                    self.upload(tcp)
                    self.download(tcp)
                } else if let udp = self.flow as? NEAppProxyUDPFlow {
                    self.submit(udp)
                    self.receive(udp)
                }
            }
        }
    }

    private func upload(_ tcp: NEAppProxyTCPFlow) {
        tcp.readData { data, error in
            self.queue.async {
                guard !self.closed else { return }
                if let error { return self.stop(error) }
                guard let data, !data.isEmpty else {
                    self.channel.send(content: nil, contentContext: .finalMessage, isComplete: true,
                        completion: .contentProcessed { error in
                            if let error { return self.stop(error) }
                            self.readClosed = true
                            tcp.closeReadWithError(nil)
                            if self.writeClosed { self.stop(nil) }
                        })
                    return
                }
                self.send(data) { self.upload(tcp) }
            }
        }
    }

    private func download(_ tcp: NEAppProxyTCPFlow) {
        channel.receive(minimumIncompleteLength: 1, maximumLength: 32768) { data, _, eof, error in
            guard !self.closed else { return }
            if let error { return self.stop(error) }
            let finished: @Sendable (Error?) -> Void = { failure in
                self.queue.async {
                    guard !self.closed else { return }
                    if let failure { return self.stop(failure) }
                    if eof {
                        self.writeClosed = true
                        tcp.closeWriteWithError(nil)
                        if self.readClosed { self.stop(nil) }
                    } else { self.download(tcp) }
                }
            }
            if let data, !data.isEmpty { tcp.write(data, withCompletionHandler: finished) }
            else { finished(nil) }
        }
    }

    private func submit(_ udp: NEAppProxyUDPFlow) {
        udp.readDatagrams { packets, peers, error in
            guard let packets, let peers, !packets.isEmpty, packets.count == peers.count else {
                return self.queue.async { self.stop(error) }
            }
            var batch = Data()
            for (packet, peer) in zip(packets, peers) {
                guard packet.count <= 65507, let endpoint = peer as? NWHostEndpoint,
                      let address = Self.encode(endpoint, datagram: true),
                      batch.count + address.count + 2 + packet.count <= 1024 * 1024 else {
                    return self.queue.async { self.stop(Failure.capacity) }
                }
                batch.append(address)
                batch.append(UInt8(packet.count >> 8))
                batch.append(UInt8(truncatingIfNeeded: packet.count))
                batch.append(packet)
            }
            let payload = batch
            self.queue.async {
                guard !self.closed else { return }
                self.send(payload) { self.submit(udp) }
            }
        }
    }

    private func receive(_ udp: NEAppProxyUDPFlow) {
        exact(1) { tag in
            self.address(tag[0], datagram: true) { peer in
                self.exact(2) { length in
                    let size = Int(length[0]) << 8 | Int(length[1])
                    let deliver: @Sendable (Data) -> Void = { data in
                        udp.writeDatagrams([data], sentBy: [peer]) { error in
                            self.queue.async {
                                guard !self.closed else { return }
                                if let error { return self.stop(error) }
                                self.receive(udp)
                            }
                        }
                    }
                    if size == 0 { deliver(Data()) } else { self.exact(size, then: deliver) }
                }
            }
        }
    }
}
#endif
