//! Platform-neutral TUN packet processing runtime.

mod dns;

use self::dns::DnsDispatch;
use crate::netstack::error::{NetStackError, Result};
use crate::netstack::packet_queue::PacketSender;
use crate::netstack::solidtcp::packet::ParsedPacket;
use crate::netstack::solidtcp::stack::PacketInput;
use crate::netstack::solidtcp::{ClientDnsSettings, SolidStack, StackBuilder, StackStats};
use bytes::BytesMut;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use std::{net::Ipv4Addr, net::SocketAddr};
use tracing::info;

/// Traffic counters exposed to platform bridges.
#[derive(Debug, Clone, Default)]
pub struct TunTrafficStats {
    pub packets_received: u64,
    pub packets_sent: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub tcp_connections: usize,
    pub udp_sessions: usize,
    pub dns_queries: u64,
}

/// Owns the userspace TCP/IP stack that translates TUN packets to the local
/// SOCKS inbound. Platform code only owns the TUN descriptor and lifecycle.
///
/// Keep one processor for the lifetime of the interface. Feed IP packets to
/// [`Self::process_packet`] and drain the bounded output queue on the device
/// writer. A full queue can drop packets.
///
/// ```rust
/// use corduit::netstack::{DEFAULT_TUN_MTU, Result, TunPacketProcessor, packet_queue};
/// use std::net::SocketAddr;
///
/// fn open(proxy: SocketAddr) -> Result<(TunPacketProcessor, packet_queue::PacketReceiver)> {
///     let (tx, rx) = packet_queue::channel(128);
///     let processor = TunPacketProcessor::try_new_with_dns_and_auth(
///         proxy, DEFAULT_TUN_MTU, tx, Default::default(), None,
///     )?;
///     Ok((processor, rx))
/// }
///
/// let (processor, replies) = open(([127, 0, 0, 1], 17890).into())?;
/// assert!(processor.is_running());
/// processor.stop();
/// drop(replies);
/// # Ok::<(), corduit::netstack::NetStackError>(())
/// ```
pub struct TunPacketProcessor {
    stack: Arc<SolidStack>,
    running: AtomicBool,
    dns: DnsDispatch,
    cleanup: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl TunPacketProcessor {
    pub fn new(proxy_port: u16, mtu: u16, tun_tx: impl Into<PacketSender>) -> Self {
        Self::new_with_proxy_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, proxy_port)),
            mtu,
            tun_tx,
        )
    }

    pub fn new_with_proxy_addr(
        proxy_addr: SocketAddr,
        mtu: u16,
        tun_tx: impl Into<PacketSender>,
    ) -> Self {
        Self::new_with_dns(proxy_addr, mtu, tun_tx, ClientDnsSettings::default())
    }

    /// Build a processor whose intercepted DNS follows the profile.
    ///
    /// The settings decide whether a query gets a fake address, a real answer,
    /// or is forwarded. Without them the responder applies its own default,
    /// which is how every `A` query ended up faked no matter what the profile
    /// asked for.
    pub fn new_with_dns(
        proxy_addr: SocketAddr,
        mtu: u16,
        tun_tx: impl Into<PacketSender>,
        dns: ClientDnsSettings,
    ) -> Self {
        Self::new_with_dns_and_auth(proxy_addr, mtu, tun_tx, dns, None)
    }

    /// As [`Self::new_with_dns`], with credentials for the local SOCKS5
    /// inbound when the profile configures `general.authentication`.
    pub fn new_with_dns_and_auth(
        proxy_addr: SocketAddr,
        mtu: u16,
        tun_tx: impl Into<PacketSender>,
        dns: ClientDnsSettings,
        credentials: Option<(String, String)>,
    ) -> Self {
        Self::try_new_with_dns_and_auth(proxy_addr, mtu, tun_tx, dns, credentials)
            .expect("failed to start TUN packet processor")
    }

    /// Propagate worker creation failures to the owner of the TUN device.
    pub fn try_new_with_dns_and_auth(
        proxy_addr: SocketAddr,
        mtu: u16,
        tun_tx: impl Into<PacketSender>,
        dns: ClientDnsSettings,
        credentials: Option<(String, String)>,
    ) -> Result<Self> {
        Self::try_new_with_dns_filter(proxy_addr, mtu, tun_tx, dns, credentials, None, None)
    }

    pub(crate) fn try_new_with_dns_filter(
        proxy_addr: SocketAddr,
        mtu: u16,
        tun_tx: impl Into<PacketSender>,
        dns: ClientDnsSettings,
        credentials: Option<(String, String)>,
        filter: Option<crate::tun_config::FakeIpMatcher>,
        adapter_broadcast: Option<Ipv4Addr>,
    ) -> Result<Self> {
        let mut builder = StackBuilder::new()
            .proxy_addr(proxy_addr)
            .mtu(usize::from(mtu))
            .adapter_broadcast(adapter_broadcast)
            .client_dns(dns)
            .dns_rule_filter(filter);
        if let Some((username, password)) = credentials {
            builder = builder.proxy_auth(username, password);
        }
        let mut stack = builder
            .try_build()
            .map_err(|error| NetStackError::InvalidConfig(error.to_string()))?;
        stack.set_tun_tx(tun_tx);
        stack.start();

        let stack = Arc::new(stack);
        let cleanup_stack = Arc::clone(&stack);
        let cleanup = std::thread::Builder::new()
            .name("tun-cleanup".into())
            .spawn(move || {
                cleanup_stack.run_cleanup();
            })?;

        info!(%proxy_addr, mtu, "TUN packet processor started");
        Ok(Self {
            cleanup: Mutex::new(Some(cleanup)),
            stack,
            running: AtomicBool::new(true),
            dns: DnsDispatch::default(),
        })
    }

    pub fn process_packet(&self, packet: &[u8]) -> Result<()> {
        self.dispatch(packet)
    }

    pub fn process_owned(&self, packet: BytesMut) -> Result<()> {
        self.dispatch(&packet)
    }

    fn dispatch(&self, packet: &[u8]) -> Result<()> {
        if !self.is_running() {
            return Err(NetStackError::NotRunning);
        }
        if packet.is_empty() {
            return Err(NetStackError::InvalidPacket("empty TUN packet".to_string()));
        }

        match self.stack.decode_ingress(packet) {
            Ok(PacketInput::Original(parsed)) => self.dispatch_decoded(packet, parsed),
            Ok(PacketInput::Reassembled(bytes, parsed)) => self.dispatch_decoded(&bytes, parsed),
            Ok(PacketInput::Buffered) => Ok(()),
            Err(error) => self
                .stack
                .process_decoded(packet, Err(error))
                .map_err(|error| NetStackError::InvalidPacket(error.to_string())),
        }
    }

    fn dispatch_decoded(&self, packet: &[u8], parsed: ParsedPacket) -> Result<()> {
        if self.stack.intercepts_udp_dns(&parsed) {
            let arrived = Instant::now();
            if let Some(query) = self
                .stack
                .classify_udp_dns(&parsed, packet)
                .map_err(|error| NetStackError::InvalidPacket(error.to_string()))?
            {
                self.dns.submit(&self.stack, query, arrived);
            }
            return Ok(());
        }
        self.stack
            .process_decoded(packet, Ok(parsed))
            .map_err(|error| NetStackError::InvalidPacket(error.to_string()))
    }

    pub fn connection_count(&self) -> usize {
        self.stack.connection_count()
    }

    pub fn stats(&self) -> &Arc<StackStats> {
        self.stack.stats()
    }

    pub fn traffic_stats(&self) -> TunTrafficStats {
        let snapshot = self.stack.stats().snapshot();
        TunTrafficStats {
            packets_received: snapshot.packets_received,
            packets_sent: snapshot.packets_sent,
            bytes_received: snapshot.bytes_received,
            bytes_sent: snapshot.bytes_sent,
            tcp_connections: self.stack.tcp_manager().connection_count(),
            udp_sessions: self.stack.udp_manager().session_count(),
            dns_queries: snapshot.dns_queries,
        }
    }

    pub fn get_traffic_stats(&self) -> TunTrafficStats {
        self.traffic_stats()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        if self.running.swap(false, Ordering::AcqRel) {
            self.dns.stop();
            self.stack.stop();
            if let Some(cleanup) = self.cleanup.lock().take() {
                cleanup.thread().unpark();
                if cleanup.join().is_err() {
                    tracing::error!("TUN cleanup worker panicked");
                }
            }
            info!(
                packets = self.stats().packets_received.load(Ordering::Relaxed),
                "TUN packet processor stopped"
            );
        }
    }

    pub fn reset(&self) {
        self.stack.clear_fragments();
        self.stack.fake_ip_pool().clear();
        self.stack.nat_table().clear();
        self.stack.tcp_manager().cleanup();
        self.stack.udp_manager().cleanup();
    }

    pub fn reset_fake_ip_pool(&self) {
        self.stack.fake_ip_pool().clear();
    }
}

impl Drop for TunPacketProcessor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::solidtcp::packet::{build_ipv4_udp, parse_packet};
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn tun_discovery_cannot_reenter_dns_or_allocate_udp_associations() {
        use crate::netstack::solidtcp::packet::build_ipv6_udp;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (tx, rx) = mpsc::channel::<BytesMut>();
        let broadcast = Ipv4Addr::new(192, 0, 2, 127);
        let processor = TunPacketProcessor::try_new_with_dns_filter(
            listener.local_addr().unwrap(),
            1500,
            tx,
            ClientDnsSettings::default(),
            None,
            None,
            Some(broadcast),
        )
        .unwrap();
        let client = Ipv4Addr::new(192, 0, 2, 1);
        let query = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\0\x04node\x04test\0\0\x01\0\x01";
        let mut count = 0;
        for (dst, port) in [
            (Ipv4Addr::new(224, 0, 0, 251), 5353),
            (Ipv4Addr::new(239, 255, 255, 250), 1900),
            (Ipv4Addr::BROADCAST, 137),
            (broadcast, 137),
            (Ipv4Addr::new(198, 18, 255, 255), 53),
            (Ipv4Addr::UNSPECIFIED, 53),
        ] {
            for source in 40000..40256 {
                processor
                    .process_packet(&build_ipv4_udp(client, dst, source, port, query))
                    .unwrap();
                count += 1;
            }
        }
        for dst in [
            "ff02::fb",
            "ff05::1:3",
            "::ffff:224.0.0.251",
            "::ffff:192.0.2.127",
        ] {
            let packet =
                build_ipv6_udp(Ipv6Addr::LOCALHOST, dst.parse().unwrap(), 40000, 53, query);
            processor.process_packet(&packet).unwrap();
            count += 1;
        }
        let stale = build_ipv4_udp(client, Ipv4Addr::new(198, 18, 0, 20), 40000, 443, query);
        processor.process_packet(&stale).unwrap();
        let stats = processor.stats().snapshot();
        assert_eq!(stats.udp_packets, count + 1);
        assert_eq!(stats.packets_dropped, count + 1);
        assert_eq!(stats.udp_non_unicast_drops, count);
        assert_eq!(stats.udp_lease_drops, 1);
        assert_eq!(stats.udp_relay_admission_drops, 0);
        assert_eq!(stats.udp_relay_opened, 0);
        assert_eq!(stats.dns_queries, 0);
        assert!(rx.try_recv().is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        processor.stats().reset();
        let stats = processor.stats().snapshot();
        assert_eq!((stats.udp_non_unicast_drops, stats.udp_lease_drops), (0, 0));
    }

    #[test]
    fn vpn_dispatch_and_stack_agree_on_custom_dns_destinations() {
        use crate::netstack::solidtcp::packet::build_ipv6_udp;
        let query = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\0\x04node\x04test\0\0\x01\0\x01";
        let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let client = Ipv4Addr::new(198, 18, 0, 1);
        let reserved = Ipv4Addr::new(198, 18, 0, 2);
        let standard = build_ipv4_udp(client, reserved, 50000, 53, query);
        assert!(ClientDnsSettings::default().intercepts_udp((reserved, 53).into()));
        for (mode, selector) in [
            ("disabled", "any:53"),
            ("auto", "any:5353"),
            ("hijack", "tcp://any:53"),
            ("native", "192.0.2.9:53"),
        ] {
            let dns = ClientDnsSettings::default()
                .with_interception(mode, &[selector.into()])
                .unwrap();
            assert!(!dns.intercepts_udp((reserved, 53).into()));
            let (tx, rx) = mpsc::channel::<BytesMut>();
            let processor = TunPacketProcessor::new_with_dns(proxy, 1500, tx, dns);
            processor.process_packet(&standard).unwrap();
            assert_eq!(processor.dns.occupancy(), (0, 0));
            assert_eq!(processor.traffic_stats().dns_queries, 0);
            assert_eq!(processor.stack.fake_ip_pool().size(), 0);
            assert!(rx.try_recv().is_err());
        }

        let dns = ClientDnsSettings::default()
            .with_interception("hijack", &["udp://[2001:db8::2]:5353".into()])
            .unwrap();
        let server: Ipv6Addr = "2001:db8::2".parse().unwrap();
        assert!(dns.intercepts_udp((server, 5353).into()));
        assert!(!dns.intercepts_udp((server, 53).into()));
        let (tx, rx) = mpsc::channel::<BytesMut>();
        let processor = TunPacketProcessor::new_with_dns(proxy, 1500, tx, dns);
        let packet = build_ipv6_udp(Ipv6Addr::LOCALHOST, server, 50000, 5353, query);
        processor
            .process_owned(BytesMut::from(&packet[..]))
            .unwrap();
        let bytes = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let reply = parse_packet(&bytes).unwrap();
        assert_eq!(reply.src_socket(), Some((server, 5353).into()));
        assert_eq!(
            reply.dst_socket(),
            Some((Ipv6Addr::LOCALHOST, 50000).into())
        );
        let answer = recurse_x::Message::parse(&bytes[reply.payload_offset + 8..]).unwrap();
        assert_eq!(answer.id, 0x1234);
        assert!(!answer.flags.ad);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(processor.traffic_stats().dns_queries, 1);
        assert_eq!(processor.stack.fake_ip_pool().size(), 1);
        assert_eq!(processor.dns.occupancy(), (0, 0));
    }

    #[test]
    fn ipv6_fragments_reach_the_normal_dns_dispatch_once() {
        use crate::netstack::solidtcp::packet::build_ipv6_udp;

        let (tx, rx) = mpsc::channel::<BytesMut>();
        let processor = TunPacketProcessor::new(7890, 1500, tx);
        let server: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let query = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\0\x04node\x04test\0\0\x01\0\x01";
        let packet = build_ipv6_udp(Ipv6Addr::LOCALHOST, server, 50000, 53, query);
        let fragment = |offset: usize, last: bool| {
            let mut bytes = packet[..40].to_vec();
            bytes[6] = 44;
            let flags = (offset as u16 | u16::from(!last)).to_be_bytes();
            bytes.extend_from_slice(&[17, 0, flags[0], flags[1], 0, 0, 0, 1]);
            let end = if last { packet.len() } else { 56 };
            bytes.extend_from_slice(&packet[40 + offset..end]);
            let len = (bytes.len() - 40) as u16;
            bytes[4..6].copy_from_slice(&len.to_be_bytes());
            bytes
        };
        let last = fragment(16, true);
        let first = fragment(0, false);
        processor.process_owned(BytesMut::from(&last[..])).unwrap();
        assert_eq!(processor.dns.occupancy(), (0, 0));
        processor.process_packet(&first).unwrap();

        let reply = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let parsed = parse_packet(&reply).unwrap();
        let message = recurse_x::Message::parse(&reply[parsed.payload_offset + 8..]).unwrap();
        assert_eq!(parsed.src_socket(), Some((server, 53).into()));
        assert_eq!(message.id, 0x1234);
        assert_eq!(message.answers.len(), 1);
        let stats = processor.traffic_stats();
        assert_eq!(stats.dns_queries, 1);
        assert_eq!(stats.packets_received, 2);
        assert_eq!(stats.bytes_received, (first.len() + last.len()) as u64);
        assert_eq!(processor.stats().snapshot().parse_errors, 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn stop_joins_cleanup() {
        let (tx, _rx) = mpsc::channel::<BytesMut>();
        let processor = TunPacketProcessor::new(7890, 1400, tx);
        processor.process_packet(&[0x45]).unwrap();
        assert_eq!(processor.traffic_stats().packets_received, 1);
        processor.stop();
        assert!(processor.cleanup.lock().is_none());
        processor.stop();
    }

    #[test]
    fn processor_rejects_packets_after_stop() {
        let (tx, _rx) = mpsc::channel::<BytesMut>();
        let processor = TunPacketProcessor::new(7890, 1500, tx);
        processor.stop();
        assert!(matches!(
            processor.process_packet(&[0x45]),
            Err(NetStackError::NotRunning)
        ));
    }

    #[test]
    fn processor_rejects_empty_packets() {
        let (tx, _rx) = mpsc::channel::<BytesMut>();
        let processor = TunPacketProcessor::new(7890, 1500, tx);
        assert!(matches!(
            processor.process_packet(&[]),
            Err(NetStackError::InvalidPacket(_))
        ));
    }

    #[test]
    fn processor_preserves_ipv6_proxy_endpoint() {
        let (tx, _rx) = mpsc::channel::<BytesMut>();
        let proxy_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7890);
        let processor = TunPacketProcessor::new_with_proxy_addr(proxy_addr, 1500, tx);

        assert_eq!(processor.stack.proxy_addr(), proxy_addr);
        processor.stop();
    }
}
