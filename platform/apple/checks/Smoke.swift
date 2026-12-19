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
