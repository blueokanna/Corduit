//! Platform-neutral TUN packet processing runtime.

use crate::netstack::error::{NetStackError, Result};
use crate::netstack::packet_queue::PacketSender;
use crate::netstack::solidtcp::packet::ParsedPacket;
use crate::netstack::solidtcp::stack::PacketInput;
use crate::netstack::solidtcp::{ClientDnsSettings, SolidStack, StackBuilder, StackStats};
use bytes::{Bytes, BytesMut};
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{net::Ipv4Addr, net::SocketAddr};
use tracing::{info, warn};

const DNS_WORKERS: usize = 4;
const DNS_QUEUE_CAPACITY: usize = 64;
const DNS_IDLE: Duration = Duration::from_secs(3);

type Resolve = dyn Fn(&[u8], ParsedPacket) + Send + Sync;

struct DnsDispatch(Arc<DnsPool>);

struct DnsPool {
    queue: Mutex<DnsQueue>,
    ready: Condvar,
    idle_timeout: Duration,
}

struct DnsQueue {
    pending: VecDeque<(BytesMut, ParsedPacket)>,
    work: Option<Arc<Resolve>>,
    workers: usize,
    idle: usize,
}

impl DnsDispatch {
    fn new(work: impl Fn(&[u8], ParsedPacket) + Send + Sync + 'static) -> Self {
        Self(Arc::new(DnsPool {
            queue: Mutex::new(DnsQueue {
                pending: VecDeque::new(),
                work: Some(Arc::new(work)),
                workers: 0,
                idle: 0,
            }),
            ready: Condvar::new(),
            idle_timeout: DNS_IDLE,
        }))
    }

    fn submit(&self, packet: BytesMut, parsed: ParsedPacket) -> Result<bool> {
        let mut queue = self.0.queue.lock();
        let work = queue.work.as_ref().ok_or(NetStackError::NotRunning)?;
        if queue.pending.len() >= DNS_QUEUE_CAPACITY {
            return Ok(false);
        }
        if queue.idle <= queue.pending.len() && queue.workers < DNS_WORKERS {
            let pool = Arc::clone(&self.0);
            let work = Arc::clone(work);
            match std::thread::Builder::new()
                .name("tun-dns".into())
                .spawn(move || pool.run(work))
            {
                Ok(_) => {
                    queue.workers += 1;
                    queue.idle += 1;
                }
                Err(error) if queue.workers == 0 => return Err(error.into()),
                Err(error) => warn!(%error, "Could not expand the TUN DNS worker pool"),
            }
        }
        queue.pending.push_back((packet, parsed));
        self.0.ready.notify_one();
        Ok(true)
    }

    fn stop(&self) {
        let mut queue = self.0.queue.lock();
        queue.work.take();
        queue.pending = VecDeque::new();
        self.0.ready.notify_all();
    }
}

impl DnsPool {
    fn run(&self, work: Arc<Resolve>) {
        let mut queue = self.queue.lock();
        loop {
            self.ready.wait_while_for(
                &mut queue,
                |q| q.pending.is_empty() && q.work.is_some(),
                self.idle_timeout,
            );
            queue.idle -= 1;
            let Some((packet, parsed)) = queue.pending.pop_front() else {
                queue.workers -= 1;
                if queue.workers == 0 {
                    queue.pending = VecDeque::new();
                }
                return;
            };
            drop(queue);
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&packet, parsed)))
                .is_err()
            {
                tracing::error!("TUN DNS resolver panicked");
            }
            drop(packet);
            queue = self.queue.lock();
            queue.idle += 1;
        }
    }
}

impl Drop for DnsDispatch {
    fn drop(&mut self) {
        self.stop();
    }
}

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
        Self::try_new_with_dns_filter(proxy_addr, mtu, tun_tx, dns, credentials, None)
    }

    pub(crate) fn try_new_with_dns_filter(
        proxy_addr: SocketAddr,
        mtu: u16,
        tun_tx: impl Into<PacketSender>,
        dns: ClientDnsSettings,
        credentials: Option<(String, String)>,
        filter: Option<crate::tun_config::FakeIpMatcher>,
    ) -> Result<Self> {
        let mut builder = StackBuilder::new()
            .proxy_addr(proxy_addr)
            .mtu(usize::from(mtu))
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
        let dns_stack = Arc::clone(&stack);
        let dns = DnsDispatch::new(move |packet, parsed| {
            if let Err(error) = dns_stack.process_decoded(packet, Ok(parsed)) {
                warn!("DNS packet processing failed: {error}");
            }
        });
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
            dns,
        })
    }

    pub fn process_packet(&self, packet: &[u8]) -> Result<()> {
        self.dispatch(packet)
    }

    pub fn process_owned(&self, packet: BytesMut) -> Result<()> {
        self.dispatch(packet)
    }

    fn dispatch<P>(&self, input: P) -> Result<()>
    where
        P: AsRef<[u8]> + Into<BytesMut>,
    {
        let packet = input.as_ref();
        if !self.is_running() {
            return Err(NetStackError::NotRunning);
        }
        if packet.is_empty() {
            return Err(NetStackError::InvalidPacket("empty TUN packet".to_string()));
        }

        match self.stack.decode_ingress(packet) {
            Ok(PacketInput::Original(parsed)) => self.dispatch_decoded(input, parsed),
            Ok(PacketInput::Reassembled(bytes, parsed)) => {
                self.dispatch_decoded(Bytes::from(bytes), parsed)
            }
            Ok(PacketInput::Buffered) => Ok(()),
            Err(error) => self
                .stack
                .process_decoded(packet, Err(error))
                .map_err(|error| NetStackError::InvalidPacket(error.to_string())),
        }
    }

    fn dispatch_decoded<P: AsRef<[u8]> + Into<BytesMut>>(
        &self,
        packet: P,
        parsed: ParsedPacket,
    ) -> Result<()> {
        if self.stack.intercepts_udp_dns(&parsed) {
            if !self.dns.submit(packet.into(), parsed)? {
                self.stack.stats().record_dropped();
            }
            return Ok(());
        }
        self.stack
            .process_decoded(packet.as_ref(), Ok(parsed))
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
    use crate::netstack::solidtcp::packet::parse_packet;
    use crate::netstack::solidtcp::packet::{
        TcpFlags, TransportInfo, build_ipv4_tcp, build_ipv4_udp,
    };
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::mpsc;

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
            assert_eq!(processor.dns.0.queue.lock().workers, 0);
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
        assert!(processor.dns.0.queue.lock().workers > 0);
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
        assert_eq!(processor.dns.0.queue.lock().workers, 0);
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
    fn dns_workers_retire_and_restart_after_idle() {
        let (tx, rx) = mpsc::channel();
        let mut dispatch = DnsDispatch::new(move |packet, _| tx.send(packet[0]).unwrap());
        Arc::get_mut(&mut dispatch.0).unwrap().idle_timeout = Duration::from_millis(20);
        let packet = build_ipv4_udp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            40000,
            53,
            &[0; 12],
        );
        assert_eq!(dispatch.0.queue.lock().workers, 0);
        for _ in 0..2 {
            assert!(
                dispatch
                    .submit(BytesMut::from(&packet[..]), parse_packet(&packet).unwrap())
                    .unwrap()
            );
            assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), packet[0]);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while dispatch.0.queue.lock().workers != 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "DNS worker failed to retire"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn slow_dns_does_not_block_tcp_packets() {
        let (tx, replies) = mpsc::channel::<BytesMut>();
        let mut processor = TunPacketProcessor::new(7890, 1500, tx);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        processor.dns = DnsDispatch::new(move |_, _| {
            started_tx.send(()).unwrap();
            let _ = release_rx.lock().recv_timeout(Duration::from_secs(5));
        });

        let client = Ipv4Addr::new(198, 18, 0, 1);
        let dns = build_ipv4_udp(client, Ipv4Addr::new(198, 18, 0, 2), 50000, 53, &[0; 12]);
        processor.process_packet(&dns).unwrap();
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let syn = build_ipv4_tcp(
            client,
            Ipv4Addr::new(198, 18, 0, 29),
            40000,
            443,
            1000,
            0,
            TcpFlags::syn_only(),
            64240,
            &[],
            Some(1460),
        );
        processor.process_packet(&syn).unwrap();
        let response = replies.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(parse_packet(&response).unwrap().transport,
            TransportInfo::Tcp(tcp) if tcp.flags.syn && tcp.flags.ack));
        let response = replies.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(parse_packet(&response).unwrap().transport,
            TransportInfo::Tcp(tcp) if tcp.flags.rst));
        processor.stop();
        drop(release_tx);
    }

    #[test]
    fn dns_queue_is_bounded_and_stop_discards_pending_queries() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let dispatch = DnsDispatch::new(move |_, _| {
            started_tx.send(()).unwrap();
            let _ = release_rx.lock().recv_timeout(Duration::from_secs(5));
        });
        let packet = build_ipv4_udp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            40000,
            53,
            &[0; 12],
        );
        let submit =
            || dispatch.submit(BytesMut::from(&packet[..]), parse_packet(&packet).unwrap());
        for _ in 0..DNS_WORKERS {
            assert!(submit().unwrap());
        }
        for _ in 0..DNS_WORKERS {
            started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        }
        for _ in 0..DNS_QUEUE_CAPACITY {
            assert!(submit().unwrap());
        }
        assert!(!submit().unwrap());
        dispatch.stop();
        assert!(dispatch.0.queue.lock().pending.is_empty());
        assert!(matches!(submit(), Err(NetStackError::NotRunning)));
        drop(release_tx);
        assert!(matches!(
            started_rx.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn owned_dns_preserves_storage_and_stop_joins_cleanup() {
        let (tx, _rx) = mpsc::channel::<BytesMut>();
        let mut processor = TunPacketProcessor::new(7890, 1400, tx);
        let (seen, observe) = mpsc::channel();
        processor.dns = DnsDispatch::new(move |packet, parsed| {
            seen.send((packet.as_ptr() as usize, parsed.is_dns()))
                .unwrap();
        });
        let packet = build_ipv4_udp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            40000,
            53,
            &[0; 12],
        );
        let input = BytesMut::from(&packet[..]);
        let address = input.as_ptr() as usize;
        processor.process_owned(input).unwrap();
        assert_eq!(
            observe.recv_timeout(Duration::from_secs(2)).unwrap(),
            (address, true)
        );
        processor.process_packet(&[0x45]).unwrap();
        assert_eq!(processor.traffic_stats().packets_received, 2);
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
