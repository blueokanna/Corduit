//! In-process TCP and UDP endpoints for authenticated IP tunnels.
use super::{TargetAddr, UdpReplySink};
use crate::common::CancellationToken;
use crate::common::stream::{SharedStream, StreamHandle, SyncStream};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::udp_sessions::SessionSink;
use crate::engine::random;
use courierust::courierust_net::outbound::generation;
use parking_lot::{Condvar, Mutex};
use smoltcp::iface::{
    Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet,
};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration as NetDuration, Instant as Timestamp};
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(super) mod dns;
#[cfg(feature = "tailscale")]
pub(super) mod inbound;
mod tcp_recovery;
use tcp_recovery::{SendSequences, TcpFlow};
#[cfg(all(test, feature = "wireguard"))]
mod wireguard_tests;

const MAX_FLOWS: usize = 256;
const TCP_BUFFER: usize = 32 * 1024;
const UDP_IDLE: Duration = Duration::from_secs(60);
pub(super) const MAX_BURST: usize = 32;
const UDP_QUEUE_PACKETS: usize = 4;
const UDP_QUEUE_BYTES: usize = 65536;
const WIREGUARD_HEADROOM: usize = 32;

pub(super) use crate::engine::config::chain_options::valid_ipv4;

/// IPv4-only tunnels must skip AAAA answers even when they come first.
pub(super) fn ipv4_destination(target: &TargetAddr, deadline: Instant) -> Result<SocketAddr> {
    let valid = |addr: &SocketAddr| {
        addr.port() != 0 && matches!(addr.ip(), IpAddr::V4(ip) if valid_ipv4(ip))
    };
    match target {
        TargetAddr::Ip(addr) => Some(*addr).filter(valid),
        TargetAddr::Domain(host, port) => {
            crate::common::socket::resolve_destination(host, *port, remaining(deadline)?)?
                .into_iter()
                .find(valid)
        }
    }
    .ok_or_else(|| Error::protocol("IP tunnel target requires a unicast IPv4 address"))
}

// Even if every incoming packet targets the same UDP socket, its empty
// receive queue can hold a complete batch of full-size datagrams.
pub(super) fn receive_batch(mtu: usize) -> usize {
    UDP_QUEUE_PACKETS.min(UDP_QUEUE_BYTES / mtu)
}

struct InterfacePort<I> {
    mtu: usize,
    input: I,
    output: Vec<Vec<u8>>,
}

struct Incoming(Vec<u8>);
struct Outgoing<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // Allow up to fifteen bytes of WireGuard padding after IP framing.
        let mut bytes = Vec::with_capacity(len.next_multiple_of(16) + WIREGUARD_HEADROOM);
        bytes.resize(len, 0);
        let result = f(&mut bytes);
        // Defer the burst allocation so timer-only polls need no packet slots.
        if self.0.capacity() == 0 {
            self.0.reserve_exact(MAX_BURST);
        }
        self.0.push(bytes);
        result
    }
}
impl<I: Iterator<Item = Vec<u8>>> Device for InterfacePort<I> {
    type RxToken<'a>
        = Incoming
    where
        Self: 'a;
    type TxToken<'a>
        = Outgoing<'a>
    where
        Self: 'a;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(MAX_BURST);
        caps
    }
    fn receive(&mut self, _: Timestamp) -> Option<(Incoming, Outgoing<'_>)> {
        Some((Incoming(self.input.next()?), Outgoing(&mut self.output)))
    }
    fn transmit(&mut self, _: Timestamp) -> Option<Outgoing<'_>> {
        (self.output.len() < MAX_BURST).then_some(Outgoing(&mut self.output))
    }
}

struct Association {
    remote: SocketAddr,
    local: IpAddr,
    handle: SocketHandle,
    port: u16,
    sink: SessionSink,
    active: Instant,
}

enum Submission {
    Sent,
    Missing,
    Full,
}

pub(super) struct Reply(Arc<UdpReplySink>, TargetAddr, Vec<u8>);
impl Reply {
    pub(super) fn deliver(self) {
        self.0.deliver(&self.1, &self.2);
    }
}

pub(super) struct Stack {
    local: IpAddr,
    ipv6: Option<Ipv6Addr>,
    #[cfg(feature = "sstp")]
    ipv6_link_local: Option<Ipv6Addr>,
    mtu: usize,
    started: Instant,
    interface: Interface,
    sockets: SocketSet<'static>,
    ports: HashSet<u16>,
    next: u16,
    udp: HashMap<(usize, TargetAddr), Association>,
    sequences: SendSequences,
    closing: Vec<(TcpFlow, Instant)>,
    #[cfg(test)]
    echo: Option<SocketHandle>,
}

impl Stack {
    #[cfg(test)]
    pub(super) fn test_sockets(&mut self) -> &mut SocketSet<'static> {
        &mut self.sockets
    }

    pub(super) fn new(local: IpAddr, mtu: usize) -> Self {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = random::u64();
        let mut dev = InterfacePort {
            mtu,
            input: std::iter::empty(),
            output: vec![],
        };
        let mut interface = Interface::new(config, &mut dev, Timestamp::from_millis(0));
        interface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(local.into(), 0))
                .expect("single tunnel address");
        });
        Self {
            local,
            ipv6: None,
            #[cfg(feature = "sstp")]
            ipv6_link_local: None,
            mtu,
            started: Instant::now(),
            interface,
            sockets: SocketSet::new(Vec::new()),
            ports: HashSet::new(),
            next: random::u16() | 0xc000,
            udp: HashMap::new(),
            sequences: SendSequences::default(),
            closing: vec![],
            #[cfg(test)]
            echo: None,
        }
    }

    pub(super) fn idle(&self) -> bool {
        self.ports.is_empty()
    }

    pub(super) fn next_poll(&mut self) -> Duration {
        // Recheck the network generation, key age and detached associations
        // even when no transport or application event arrives.
        let sweep = Duration::from_secs(1);
        let stamp = Timestamp::from_millis(self.started.elapsed().as_millis() as i64);
        self.interface
            .poll_delay(stamp, &self.sockets)
            .map(Duration::from)
            .unwrap_or(sweep)
            .clamp(Duration::from_millis(1), sweep)
    }

    // Active streams and synchronous queries own their handles until the
    // woken callers return. Detached sockets have no other owner.
    pub(super) fn discard_detached(&mut self) {
        for (_, association) in self.udp.drain() {
            self.sockets.remove(association.handle);
            self.ports.remove(&association.port);
        }
        for (flow, _) in self.closing.drain(..) {
            self.sequences.remove(flow);
            self.sockets.remove(flow.handle);
            self.ports.remove(&flow.local.port);
        }
    }

    fn reserve(&mut self) -> Result<u16> {
        if self.ports.len() >= MAX_FLOWS {
            return Err(Error::network("IP tunnel flow limit reached"));
        }
        loop {
            let port = self.next;
            self.next = self.next.wrapping_add(1) | 0xc000;
            if self.ports.insert(port) {
                return Ok(port);
            }
        }
    }

    fn local_for(&self, remote: SocketAddr) -> Result<IpAddr> {
        #[cfg(feature = "sstp")]
        if matches!(remote.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
            && let Some(link_local) = self.ipv6_link_local
        {
            return Ok(link_local.into());
        }
        match (self.local, remote.ip()) {
            (local @ IpAddr::V4(_), IpAddr::V4(_)) | (local @ IpAddr::V6(_), IpAddr::V6(_)) => {
                Ok(local)
            }
            (IpAddr::V4(_), IpAddr::V6(_)) if let Some(ip) = self.ipv6 => Ok(ip.into()),
            _ => Err(Error::protocol(
                "IP tunnel has no address in the target family",
            )),
        }
    }

    fn open_udp(&mut self, local: IpAddr) -> Result<(SocketHandle, u16)> {
        let port = self.reserve()?;
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; 8],
                vec![0; (self.mtu * UDP_QUEUE_PACKETS).min(UDP_QUEUE_BYTES)],
            )
        };
        let mut socket = udp::Socket::new(buffer(), buffer());
        if socket.bind(SocketAddr::new(local, port)).is_err() {
            self.ports.remove(&port);
            return Err(Error::network("IP tunnel UDP bind failed"));
        }
        Ok((self.sockets.add(socket), port))
    }

    fn send_udp(&mut self, handle: SocketHandle, remote: SocketAddr, data: &[u8]) -> Result<()> {
        if self.try_send_udp(handle, remote, data)? {
            Ok(())
        } else {
            Err(Error::network("IP tunnel UDP queue full"))
        }
    }

    fn try_send_udp(
        &mut self,
        handle: SocketHandle,
        remote: SocketAddr,
        data: &[u8],
    ) -> Result<bool> {
        if data.len() > self.mtu - if remote.is_ipv4() { 28 } else { 48 } {
            return Err(Error::protocol("IP tunnel UDP datagram exceeds inner MTU"));
        }
        match self
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(data, remote)
        {
            Ok(()) => Ok(true),
            Err(udp::SendError::BufferFull) => Ok(false),
            Err(udp::SendError::Unaddressable) => {
                Err(Error::network("Invalid IP tunnel UDP endpoint"))
            }
        }
    }

    /// smoltcp validates IP and transport lengths, checksums, local address
    /// and port. A bound UDP socket still needs the remote tuple checked.
    fn receive_udp(
        socket: &mut udp::Socket<'_>,
        local: IpAddr,
        remote: SocketAddr,
    ) -> Option<Vec<u8>> {
        while let Ok((bytes, meta)) = socket.recv() {
            if meta.endpoint == remote.into() && meta.local_address == Some(local.into()) {
                return Some(bytes.to_vec());
            }
        }
        None
    }

    pub(super) fn poll(
        &mut self,
        input: impl IntoIterator<Item = Vec<u8>>,
    ) -> (Vec<Vec<u8>>, Vec<Reply>, bool) {
        let now = Instant::now();
        let stamp = Timestamp::from_millis(now.duration_since(self.started).as_millis() as i64);
        let mut dev = InterfacePort {
            mtu: self.mtu,
            input: input.into_iter(),
            output: Vec::new(),
        };
        let mut changed = false;
        let mut replies = Vec::new();
        // A single relay turn can exceed an association's receive queue.
        // Drain it in place while retaining a single TCP egress boundary.
        if !self.udp.is_empty() {
            let batch = receive_batch(self.mtu).max(1);
            'batches: while dev.input.size_hint().1.is_none_or(|n| n > batch) {
                for _ in 0..batch {
                    match self
                        .interface
                        .poll_ingress_single(stamp, &mut dev, &mut self.sockets)
                    {
                        PollIngressSingleResult::None => break 'batches,
                        PollIngressSingleResult::PacketProcessed => (),
                        PollIngressSingleResult::SocketStateChanged => changed = true,
                    }
                }
                self.collect_replies(now, &mut replies);
            }
        }
        changed |= self.interface.poll(stamp, &mut dev, &mut self.sockets)
            == PollResult::SocketStateChanged;
        #[cfg(test)]
        if let Some(handle) = self.echo {
            let mut echoed = Vec::new();
            {
                let socket = self.sockets.get_mut::<udp::Socket>(handle);
                while let Ok((bytes, meta)) = socket.recv() {
                    echoed.push((bytes.to_vec(), meta.endpoint));
                }
            }
            if !echoed.is_empty() {
                let socket = self.sockets.get_mut::<udp::Socket>(handle);
                for (bytes, endpoint) in echoed {
                    let _ = socket.send_slice(&bytes, endpoint);
                }
                let mut dev2 = InterfacePort {
                    mtu: self.mtu,
                    input: std::iter::empty(),
                    output: Vec::new(),
                };
                if self.interface.poll(stamp, &mut dev2, &mut self.sockets)
                    == PollResult::SocketStateChanged
                {
                    changed = true;
                }
                dev.output.extend(dev2.output);
            }
        }
        self.collect_replies(now, &mut replies);
        self.sequences.update(&mut dev.output);
        self.closing.retain(|&(flow, deadline)| {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            if socket.state() == tcp::State::Closed || now >= deadline {
                self.sequences.remove(flow);
                self.sockets.remove(flow.handle);
                self.ports.remove(&flow.local.port);
                return false;
            }
            true
        });
        (dev.output, replies, changed)
    }

    fn collect_replies(&mut self, now: Instant, replies: &mut Vec<Reply>) {
        self.udp.retain(|(_, target), flow| {
            if !flow.sink.active() || now.duration_since(flow.active) >= UDP_IDLE {
                self.sockets.remove(flow.handle);
                self.ports.remove(&flow.port);
                return false;
            }
            let socket = self.sockets.get_mut::<udp::Socket>(flow.handle);
            while let Some(bytes) = Self::receive_udp(socket, flow.local, flow.remote) {
                if let Some(sink) = flow.sink.upgrade() {
                    flow.active = now;
                    let source = sink
                        .reply_source(target, &TargetAddr::Ip(flow.remote))
                        .clone();
                    replies.push(Reply(sink, source, bytes));
                }
            }
            true
        });
    }
}

pub(super) struct IpLink {
    pub(super) stack: Mutex<Stack>,
    pub(super) changed: Condvar,
    pub(super) wake: crate::common::driver_wake::DriverWake,
    network: u64,
    stopped: AtomicBool,
}

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("IP tunnel timed out"))
}

impl IpLink {
    pub(super) fn new(local: IpAddr, mtu: usize, network: u64) -> Self {
        Self::with_stack(Stack::new(local, mtu), network)
    }

    pub(super) fn dual_stack(
        local: Ipv4Addr,
        ipv6: Ipv6Addr,
        mtu: usize,
        network: u64,
    ) -> Result<Self> {
        let mut stack = Stack::new(local.into(), mtu);
        stack.interface.update_ip_addrs(|addrs| {
            if addrs.push(IpCidr::new(ipv6.into(), 0)).is_ok() {
                stack.ipv6 = Some(ipv6);
            }
        });
        if stack.ipv6.is_none() {
            return Err(Error::config(
                "IP stack has no capacity for the assigned IPv6 address",
            ));
        }
        Ok(Self::with_stack(stack, network))
    }

    #[cfg(feature = "sstp")]
    pub(super) fn with_ppp_ipv6(
        ipv4: Ipv4Addr,
        ipv6: Option<Ipv6Addr>,
        link_local: Ipv6Addr,
        mtu: usize,
        network: u64,
    ) -> Result<Self> {
        let link = Self::dual_stack(ipv4, ipv6.unwrap_or(link_local), mtu, network)?;
        if ipv6.is_some() {
            let mut stack = link.stack.lock();
            let mut added = false;
            stack.interface.update_ip_addrs(|addrs| {
                added = addrs.push(IpCidr::new(link_local.into(), 64)).is_ok();
            });
            if !added {
                return Err(Error::config(
                    "IP stack has no capacity for the PPP link-local address",
                ));
            }
            stack.ipv6_link_local = Some(link_local);
        }
        Ok(link)
    }

    fn with_stack(stack: Stack, network: u64) -> Self {
        Self {
            stack: Mutex::new(stack),
            changed: Condvar::new(),
            wake: crate::common::driver_wake::DriverWake::new(),
            network,
            stopped: AtomicBool::new(false),
        }
    }

    pub(super) fn has_ipv6(&self) -> bool {
        let stack = self.stack.lock();
        stack.local.is_ipv6() || stack.ipv6.is_some()
    }

    fn notify(&self) {
        self.wake.notify();
    }

    pub(super) fn active(&self) -> bool {
        !self.stopped.load(Ordering::Acquire) && self.on_current_network()
    }

    pub(super) fn on_current_network(&self) -> bool {
        self.network == generation()
    }

    /// Bind a UDP echo service on the tunnel address for in-process tests.
    #[cfg(test)]
    pub(super) fn enable_udp_echo(&self, port: u16) -> Result<()> {
        let mut stack = self.stack.lock();
        let local = stack.local;
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; 8],
                vec![0; (stack.mtu * UDP_QUEUE_PACKETS).min(UDP_QUEUE_BYTES)],
            )
        };
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket
            .bind(SocketAddr::new(local, port))
            .map_err(|_| Error::network("IP tunnel UDP echo bind failed"))?;
        let handle = stack.sockets.add(socket);
        stack.ports.insert(port);
        stack.echo = Some(handle);
        Ok(())
    }

    pub(super) fn stop(&self) {
        let mut stack = self.stack.lock();
        self.stopped.store(true, Ordering::Release);
        stack.discard_detached();
        self.notify();
        self.changed.notify_all();
    }

    /// Reuse a live association without resolving its domain again. Check
    /// the pinned address under the same lock as the actual enqueue.
    pub(super) fn submit_existing(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        check: impl FnOnce(SocketAddr) -> Result<()>,
    ) -> Result<bool> {
        let key = (Arc::as_ptr(sink) as usize, target.clone());
        let mut stack = self.stack.lock();
        match self.reuse_udp(&mut stack, &key, data, check)? {
            Submission::Sent => Ok(true),
            Submission::Missing => Ok(false),
            Submission::Full => Err(Error::network("IP tunnel UDP queue full")),
        }
    }

    /// The packet loop may only enqueue on a live mapping. A contended
    /// driver lock leaves the datagram untouched for the worker path.
    pub(super) fn try_submit_existing(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        let Some(mut stack) = self.stack.try_lock() else {
            return Ok(false);
        };
        let key = (Arc::as_ptr(sink) as usize, target.clone());
        Ok(matches!(
            self.reuse_udp(&mut stack, &key, data, |_| Ok(()))?,
            Submission::Sent
        ))
    }

    fn reuse_udp(
        &self,
        stack: &mut Stack,
        key: &(usize, TargetAddr),
        data: &[u8],
        check: impl FnOnce(SocketAddr) -> Result<()>,
    ) -> Result<Submission> {
        if !self.active() {
            return Err(Error::network("IP tunnel disconnected"));
        }
        let Some(flow) = stack.udp.get(key) else {
            return Ok(Submission::Missing);
        };
        let (handle, remote, port) = (flow.handle, flow.remote, flow.port);
        if flow.active.elapsed() >= UDP_IDLE || !flow.sink.active() {
            stack.udp.remove(key);
            stack.sockets.remove(handle);
            stack.ports.remove(&port);
            return Ok(Submission::Missing);
        }
        check(remote)?;
        if !stack.try_send_udp(handle, remote, data)? {
            return Ok(Submission::Full);
        }
        stack.udp.get_mut(key).unwrap().active = Instant::now();
        self.notify();
        Ok(Submission::Sent)
    }

    fn submit_queued(
        &self,
        stack: &mut parking_lot::MutexGuard<'_, Stack>,
        key: &(usize, TargetAddr),
        data: &[u8],
    ) -> Result<bool> {
        let mut deadline = None;
        loop {
            match self.reuse_udp(stack, key, data, |_| Ok(()))? {
                Submission::Sent => return Ok(true),
                Submission::Missing => return Ok(false),
                Submission::Full => {
                    // Only a worker waits. The stack has not accepted this
                    // datagram yet. Revalidate the mapping after every wake.
                    let end = *deadline
                        .get_or_insert_with(|| Instant::now() + Duration::from_millis(100));
                    self.notify();
                    self.changed.wait_for(stack, remaining(end)?);
                }
            }
        }
    }

    pub(super) fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        resolve: impl FnOnce() -> Result<SocketAddr>,
    ) -> Result<()> {
        let key = (Arc::as_ptr(sink) as usize, target.clone());
        if self.submit_queued(&mut self.stack.lock(), &key, data)? {
            return Ok(());
        }
        let remote = resolve()?;
        let mut stack = self.stack.lock();
        // Another caller may have published a mapping during DNS resolution.
        if self.submit_queued(&mut stack, &key, data)? {
            return Ok(());
        }
        let local = stack.local_for(remote)?;
        let (handle, port) = stack.open_udp(local)?;
        if let Err(err) = stack.send_udp(handle, remote, data) {
            stack.sockets.remove(handle);
            stack.ports.remove(&port);
            return Err(err);
        }
        stack.udp.insert(
            key,
            Association {
                handle,
                port,
                remote,
                local,
                sink: SessionSink::new(sink),
                active: Instant::now(),
            },
        );
        self.notify();
        self.changed.notify_all();
        Ok(())
    }

    pub(super) fn exchange(&self, remote: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.exchange_until(remote, data, Instant::now() + Duration::from_secs(30), None)
    }

    pub(super) fn exchange_until(
        &self,
        remote: SocketAddr,
        data: &[u8],
        deadline: Instant,
        token: Option<&CancellationToken>,
    ) -> Result<Vec<u8>> {
        let mut stack = self.stack.lock();
        remaining(deadline)?;
        let local = stack.local_for(remote)?;
        let (handle, port) = stack.open_udp(local)?;
        let result = (|| {
            stack.send_udp(handle, remote, data)?;
            self.notify();
            self.changed.notify_all();
            while self.active() && !token.is_some_and(CancellationToken::is_cancelled) {
                if let Some(reply) =
                    Stack::receive_udp(stack.sockets.get_mut(handle), local, remote)
                {
                    return Ok(reply);
                }
                let wait = remaining(deadline)?;
                self.changed.wait_for(
                    &mut stack,
                    if token.is_some() {
                        wait.min(Duration::from_millis(100))
                    } else {
                        wait
                    },
                );
            }
            Err(Error::network("IP tunnel disconnected"))
        })();
        stack.sockets.remove(handle);
        stack.ports.remove(&port);
        result
    }

    pub(super) fn tcp(
        self: &Arc<Self>,
        remote: SocketAddr,
        deadline: Instant,
        token: &CancellationToken,
        io_deadline: Option<Instant>,
    ) -> Result<Channel> {
        let mut stack = self.stack.lock();
        let address = stack.local_for(remote)?;
        let port = stack.reserve()?;
        let local = SocketAddr::new(address, port);
        let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_congestion_control(tcp::CongestionControl::Reno);
        socket.set_timeout(Some(NetDuration::from_secs(60)));
        if socket
            .connect(stack.interface.context(), remote, local)
            .is_err()
        {
            stack.ports.remove(&port);
            return Err(Error::network("IP tunnel TCP connect failed"));
        }
        let handle = stack.sockets.add(socket);
        self.notify();
        self.changed.notify_all();
        let result = loop {
            if !self.active() || token.is_cancelled() {
                break Err(Error::network("IP tunnel TCP cancelled"));
            }
            match stack.sockets.get::<tcp::Socket>(handle).state() {
                tcp::State::Established | tcp::State::CloseWait => break Ok(()),
                tcp::State::SynSent | tcp::State::SynReceived => (),
                _ => break Err(Error::network("IP tunnel TCP connection refused")),
            }
            let Ok(left) = remaining(deadline) else {
                break Err(Error::network("IP tunnel TCP connect timed out"));
            };
            self.changed
                .wait_for(&mut stack, left.min(Duration::from_millis(100)));
        };
        if let Err(e) = result {
            stack.sockets.remove(handle);
            stack.ports.remove(&port);
            return Err(e);
        }
        let flow = Flow {
            link: self.clone(),
            tcp: stack
                .sequences
                .register(handle, local.into(), remote.into()),
            io_deadline,
            reading: AtomicBool::new(true),
        };
        Ok(Channel {
            flow: Arc::new(flow),
            remote,
            read_timeout: Cell::new(None),
            write_timeout: Cell::new(None),
        })
    }
}

struct Flow {
    link: Arc<IpLink>,
    tcp: TcpFlow,
    io_deadline: Option<Instant>,
    reading: AtomicBool,
}
impl Drop for Flow {
    fn drop(&mut self) {
        let mut stack = self.link.stack.lock();
        if !self.link.active() {
            stack.sequences.remove(self.tcp);
            stack.sockets.remove(self.tcp.handle);
            stack.ports.remove(&self.tcp.local.port);
            return;
        }
        stack
            .sockets
            .get_mut::<tcp::Socket>(self.tcp.handle)
            .close();
        // Leave queued bytes and FIN with the driver until acknowledged.
        stack
            .closing
            .push((self.tcp, Instant::now() + Duration::from_secs(60)));
        self.link.notify();
    }
}
impl Flow {
    fn deadline(&self, timeout: Option<Duration>) -> Option<Instant> {
        match timeout.and_then(|duration| Instant::now().checked_add(duration)) {
            Some(end) => Some(self.io_deadline.map_or(end, |limit| limit.min(end))),
            None => self.io_deadline,
        }
    }

    fn receive(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        let mut stack = self.link.stack.lock();
        while self.link.active() {
            if buf.is_empty() || !self.reading.load(Ordering::Acquire) {
                return Ok(0);
            }
            match stack
                .sockets
                .get_mut::<tcp::Socket>(self.tcp.handle)
                .recv_slice(buf)
            {
                Ok(0) => {
                    if let Some(deadline) = deadline {
                        let left = deadline
                            .checked_duration_since(Instant::now())
                            .ok_or(io::ErrorKind::TimedOut)?;
                        self.link.changed.wait_for(&mut stack, left);
                    } else {
                        self.link.changed.wait(&mut stack);
                    }
                }
                Ok(n) => {
                    // Draining the receive window may make an ACK due.
                    self.link.notify();
                    return Ok(n);
                }
                Err(tcp::RecvError::Finished) => return Ok(0),
                Err(_) => return Err(io::ErrorKind::ConnectionReset.into()),
            }
        }
        Err(io::ErrorKind::NotConnected.into())
    }

    fn send(&self, buf: &[u8], deadline: Option<Instant>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut stack = self.link.stack.lock();
        let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
        while self.link.active() {
            match stack
                .sockets
                .get_mut::<tcp::Socket>(self.tcp.handle)
                .send_slice(buf)
            {
                Ok(0) => {
                    let left = deadline
                        .checked_duration_since(Instant::now())
                        .ok_or(io::ErrorKind::TimedOut)?;
                    self.link.changed.wait_for(&mut stack, left);
                }
                Ok(n) => {
                    self.link.notify();
                    return Ok(n);
                }
                Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
        Err(io::ErrorKind::NotConnected.into())
    }
}

impl StreamHandle for Flow {
    fn read_shared(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.receive(buf, self.io_deadline)
    }

    fn write_shared(&self, buf: &[u8]) -> io::Result<usize> {
        self.send(buf, self.io_deadline)
    }

    fn shutdown_shared(&self, how: Shutdown) -> io::Result<()> {
        let mut stack = self.link.stack.lock();
        let socket = stack.sockets.get_mut::<tcp::Socket>(self.tcp.handle);
        if how != Shutdown::Write {
            self.reading.store(false, Ordering::Release);
        }
        match how {
            Shutdown::Both => socket.abort(),
            Shutdown::Write => socket.close(),
            Shutdown::Read => (),
        }
        self.link.notify();
        self.link.changed.notify_all();
        Ok(())
    }
}

// Temporary handshake timeouts belong to the single owner. Once cleared, both
// relay directions share the flow without additional locking or allocation.
pub(super) struct Channel {
    flow: Arc<Flow>,
    remote: SocketAddr,
    read_timeout: Cell<Option<Duration>>,
    write_timeout: Cell<Option<Duration>>,
}
impl Channel {
    pub(super) fn cancel_on(&self, token: &CancellationToken) {
        let flow = Arc::downgrade(&self.flow);
        token.on_cancel(move || {
            if let Some(flow) = flow.upgrade() {
                let _ = flow.shutdown_shared(Shutdown::Both);
            }
        });
    }
}
impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.flow
            .receive(buf, self.flow.deadline(self.read_timeout.get()))
    }
}
impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.flow
            .send(buf, self.flow.deadline(self.write_timeout.get()))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl SyncStream for Channel {
    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }

    fn shared_handle(&self) -> Option<SharedStream> {
        (self.read_timeout.get().is_none() && self.write_timeout.get().is_none())
            .then(|| SharedStream::from_arc(self.flow.clone()))
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout.set(timeout);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeout.set(timeout);
        Ok(())
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.flow.shutdown_shared(how)
    }
}
