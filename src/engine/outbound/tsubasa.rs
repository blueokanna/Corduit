//! Tsubasa IP mode. One IP stack and authenticated UDP session per active node.
mod key_exchange;
mod packets;
mod paths;

use super::ip_stack::{self, IpLink};
use super::{OutboundProxy, RelayEntry, TargetAddr, TcpDialer, TcpHop, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::{queued, transient};
use crate::common::socket::{
    DialContext, recv_bounded_udp, resolve_destination, transport::begin_dial, udp_bind_for,
};
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::config::vpn_options::tsubasa::Options;
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::tsubasa::{Initiation, Session, derive};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SETUP: Duration = Duration::from_secs(10);
const SLICE: Duration = Duration::from_millis(100);
const POLL: Duration = Duration::from_millis(10);

pub(super) struct Outbound {
    tag: String,
    options: Options,
    key: OnceLock<Zeroizing<[u8; 32]>>,
    link: Mutex<Option<Arc<IpLink>>>,
    shutdown: Mutex<CancellationToken>,
}

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("Tsubasa setup timed out"))
}

fn timestamp() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::network("Tsubasa requires a synchronized clock"))
}

fn check(cancel: &CancellationToken, network: u64) -> Result<()> {
    if cancel.is_cancelled() || network != generation() {
        return Err(Error::network("Tsubasa setup cancelled"));
    }
    Ok(())
}

impl Outbound {
    pub(super) fn new(config: &OutboundConfig) -> Result<Self> {
        Ok(Self {
            tag: config.tag.clone(),
            options: Options::parse(config)?,
            key: OnceLock::new(),
            link: Mutex::new(None),
            shutdown: Mutex::default(),
        })
    }

    fn destination(&self, target: &TargetAddr, end: Instant) -> Result<SocketAddr> {
        match target {
            TargetAddr::Ip(addr) => Some(*addr).filter(|a| self.options.accepts(*a)),
            TargetAddr::Domain(name, port) => resolve_destination(name, *port, remaining(end)?)?
                .into_iter()
                .find(|a| self.options.accepts(*a)),
        }
        .ok_or_else(|| Error::network("No compatible Tsubasa destination"))
    }

    fn connected(&self, end: Instant, cancel: &CancellationToken) -> Result<Arc<IpLink>> {
        let network = begin_dial();
        let shutdown = self.shutdown.lock().clone();
        let mut slot = loop {
            check(cancel, network)?;
            check(&shutdown, network)?;
            if let Some(lock) = self.link.try_lock_for(remaining(end)?.min(SLICE)) {
                break lock;
            }
        };
        check(cancel, network)?;
        check(&shutdown, network)?;
        if let Some(link) = slot.as_ref().filter(|link| link.active()) {
            return Ok(link.clone());
        }
        if let Some(link) = slot.take() {
            link.stop();
        }
        // Only the setup owner registers callbacks. Cancelling a waiting dial
        // must never stop a shared link or another caller's handshake.
        let pending = CancellationToken::new();
        let stop = pending.clone();
        let _caller = cancel.on_cancel_scoped(move || stop.cancel());
        let stop = pending.clone();
        let _shutdown = shutdown.on_cancel_scoped(move || stop.cancel());
        let cancel = &pending;
        // Argon2id needs 64 MiB. Derive only on first use, serializing this
        // allocation across nodes, including concurrent group health checks.
        if self.key.get().is_none() {
            static DERIVING: Mutex<()> = Mutex::new(());
            let _guard = loop {
                check(cancel, network)?;
                if let Some(guard) = DERIVING.try_lock_for(remaining(end)?.min(SLICE)) {
                    break guard;
                }
            };
            let key = derive(self.options.password.as_bytes(), || {
                !cancel.is_cancelled() && network == generation() && Instant::now() < end
            });
            check(cancel, network)?;
            remaining(end)?;
            let _ = self
                .key
                .set(key.ok_or_else(|| Error::protocol("Tsubasa key derivation failed"))?);
        }
        check(cancel, network)?;
        let endpoints = DialContext::current().resolve_host_with_cancel(
            &self.options.server,
            self.options.port,
            remaining(end)?,
            Some(cancel),
        )?;
        let mut error = Error::network("No reachable Tsubasa endpoint");
        for (i, &endpoint) in endpoints.iter().enumerate() {
            check(cancel, network)?;
            let share = remaining(end)? / (endpoints.len() - i) as u32;
            let deadline = Instant::now() + share.min(Duration::from_secs(5));
            let (socket, session) = match self.handshake(endpoint, deadline, cancel, network) {
                Ok(result) => result,
                Err(e) => {
                    error = e;
                    continue;
                }
            };
            check(cancel, network)?;
            remaining(end)?;
            let opts = &self.options;
            let link = Arc::new(match (opts.local, opts.secondary) {
                (IpAddr::V4(v4), Some(v6)) => IpLink::dual_stack(v4, v6, opts.mtu, network)?,
                (local, _) => IpLink::new(local, opts.mtu, network),
            });
            let worker = link.clone();
            let paths = paths::Paths::open(socket, endpoint, opts.paths)?;
            check(cancel, network)?;
            remaining(end)?;
            let driver = packets::Driver::new(session, paths, opts);
            std::thread::Builder::new()
                .name("corduit-tsubasa".into())
                .spawn(move || {
                    struct Stop(Arc<IpLink>);
                    impl Drop for Stop {
                        fn drop(&mut self) {
                            self.0.stop();
                        }
                    }
                    let guard = Stop(worker);
                    if let Err(e) = drive(&guard.0, driver) {
                        tracing::debug!(%e, "Tsubasa driver stopped");
                    }
                })?;
            *slot = Some(link.clone());
            return Ok(link);
        }
        Err(error)
    }

    fn handshake(
        &self,
        addr: SocketAddr,
        end: Instant,
        cancel: &CancellationToken,
        network: u64,
    ) -> Result<(UdpSocket, Session)> {
        let key = self
            .key
            .get()
            .ok_or_else(|| Error::protocol("Missing Tsubasa key"))?;
        let socket = path_socket(addr)?;
        socket.set_write_timeout(Some(remaining(end)?.min(SLICE)))?;
        let mut retry = Duration::from_millis(250);
        let mut flights = Vec::with_capacity(5);
        // Handshake padding is independent of the data path MTU. The reply
        // authenticates through the end of the UDP datagram, so a truncated
        // receive would turn a valid extended response into a timeout. This
        // buffer only lives during setup, outside the driver's receive loop.
        let mut response = vec![0; u16::MAX as usize];
        loop {
            check(cancel, network)?;
            let until = Instant::now() + retry.min(remaining(end)?);
            let mut entropy = Zeroizing::new([0; 45]);
            getrandom::fill(&mut entropy[..])
                .map_err(|_| Error::protocol("Tsubasa entropy unavailable"))?;
            let (flight, packet) =
                Initiation::start(key, timestamp()?, &entropy, self.options.post_quantum)
                    .ok_or_else(|| Error::protocol("Tsubasa initiation failed"))?;
            flights.push(flight);
            socket.send(&packet)?;
            retry *= 2;
            while Instant::now() < until {
                check(cancel, network)?;
                socket.set_read_timeout(Some(
                    SLICE
                        .min(until.saturating_duration_since(Instant::now()))
                        .max(Duration::from_micros(1)),
                ))?;
                match socket.recv(&mut response) {
                    Ok(n) => {
                        let now = timestamp()?;
                        if let Some(mut handshake) = flights
                            .iter()
                            .rev()
                            .find_map(|f| f.finish(key, now, &response[..n]))
                        {
                            if let Some(chain) = handshake.chain.take() {
                                key_exchange::upgrade(
                                    &socket,
                                    &mut handshake.session,
                                    &chain,
                                    &mut response,
                                    end,
                                    cancel,
                                    network,
                                )?;
                            }
                            socket.set_read_timeout(Some(POLL))?;
                            socket.set_write_timeout(Some(POLL))?;
                            return Ok((socket, handshake.session));
                        }
                    }
                    Err(e) if transient(&e) => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
}

fn path_socket(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = udp_bind_for(([0; 4], 0).into(), SLICE, Some(addr.ip()))?;
    if addr.is_ipv4() {
        crate::common::socket::udp_dont_fragment_v4(&socket)?;
    }
    socket.connect(addr)?;
    Ok(socket)
}

fn drive(link: &IpLink, mut driver: packets::Driver) -> Result<()> {
    let mut incoming = Vec::with_capacity(4);
    // Allow full-MTU packets sent before the peer receives our size limit.
    // Larger datagrams must never reach the decoder as a truncated prefix.
    let mut buffer = [0; 2048 + 1];
    let mut path_poll = paths::Poll::default();
    'active: while link.active() {
        let (outgoing, replies, delay) = {
            let mut stack = link.stack.lock();
            let (packets, replies, changed) = stack.poll(incoming.drain(..));
            if changed {
                link.changed.notify_all();
            }
            let delay = if packets.len() >= ip_stack::MAX_BURST {
                Duration::ZERO
            } else {
                link.wake
                    .arm(stack.next_poll().min(driver.next_poll()), POLL)
            };
            (packets, replies, delay)
        };
        let start = Instant::now();
        if !link.active() {
            break;
        }
        driver.maintain()?;
        for packet in outgoing {
            if !link.active() {
                break 'active;
            }
            driver.transmit(&packet)?;
        }
        for reply in replies {
            if link.active() {
                reply.deliver();
            }
        }
        if !link.active() {
            continue;
        }
        let ready = driver.paths.wait(
            &link.wake,
            &mut path_poll,
            delay.saturating_sub(start.elapsed()),
        )?;
        let batch = ip_stack::receive_batch(driver.mtu) / ready.count_ones().max(1) as usize;
        for path in 0..driver.paths.len() {
            if ready & (1 << path) == 0 {
                continue;
            }
            for i in 0..batch.max(1) {
                let socket = &driver.paths[path].socket;
                if !link.active() || (driver.paths.len() == 1 && i != 0 && !queued(socket)?) {
                    break;
                }
                match recv_bounded_udp(socket, &mut buffer, false) {
                    Ok(Some(packet)) => {
                        if let Some(data) = driver.receive(path, packet)? {
                            incoming.push(data);
                        }
                    }
                    Ok(None) => continue,
                    Err(e) if transient(&e) => break,
                    Err(e) if driver.paths.len() > 1 && paths::unreachable(&e) => {
                        driver.paths[path].heard = None;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    if link.on_current_network() {
        driver.close()?;
    }
    Ok(())
}

impl Drop for Outbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl RelayEntry for Outbound {
    fn returns_ip_channel(&self) -> bool {
        true
    }
    fn accepts_next_hop(&self, next: &TargetAddr) -> bool {
        matches!(next, TargetAddr::Ip(addr) if self.options.accepts(*addr))
    }
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        let end = end.min(Instant::now() + SETUP);
        let remote =
            crate::common::socket::with_dial_cancel(cancel, || self.destination(target, end))?;
        let link = self.connected(end, cancel)?;
        let channel = link.tcp(remote, end, cancel, None)?;
        channel.cancel_on(cancel);
        Ok(Box::new(channel))
    }
}

impl OutboundProxy for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.options.server.clone(), self.options.port))
    }
    fn tcp_hop(&self) -> Option<TcpHop<'_>> {
        Some(TcpHop::Entry(self))
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
    fn connect(&self) -> Result<()> {
        self.connected(Instant::now() + SETUP, &CancellationToken::new())
            .map(drop)
    }
    fn disconnect(&self) -> Result<()> {
        let mut shutdown = self.shutdown.lock();
        shutdown.cancel();
        if let Some(link) = self.link.lock().take() {
            link.stop();
        }
        *shutdown = CancellationToken::new();
        Ok(())
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        true
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + SETUP;
        self.connected(end, &CancellationToken::new())?
            .exchange(self.destination(target, end)?, data)
    }
    fn try_udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        let Some(link) = self
            .link
            .try_lock()
            .and_then(|v| v.clone())
            .filter(|l| l.active())
        else {
            return Ok(false);
        };
        link.try_submit_existing(target, data, sink)
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let end = Instant::now() + SETUP;
        self.connected(end, &CancellationToken::new())?
            .submit(target, data, sink, || self.destination(target, end))
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let end = Instant::now() + probe.remaining()?;
        let token = CancellationToken::new();
        let link = self.connected(end, &token)?;
        let addr = self.destination(&TargetAddr::from(&probe), end)?;
        probe.finish_stream(Box::new(link.tcp(addr, end, &token, Some(end))?))
    }
    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }
    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
    ) -> Result<()> {
        let end = Instant::now() + SETUP;
        let token = cancellation_for(connection.as_ref());
        let link = self.connected(end, &token)?;
        let remote = self.destination(&target, end)?;
        let stream = link.tcp(remote, end, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(remote.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_silent_endpoint_releases_setup_on_timeout_cancel_and_disconnect() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_read_timeout(Some(SETUP)).unwrap();
        let config = nextjson::from_str(&format!(
            r#"{{"type":"tsubasa","tag":"vpn","server":"127.0.0.1","port":{},"ip":"10.9.1.2","password":"test"}}"#,
            silent.local_addr().unwrap().port()
        )).unwrap();
        let outbound = Outbound::new(&config).unwrap();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            outbound
                .connected(Instant::now() + SETUP, &cancelled)
                .is_err()
        );
        assert!(outbound.key.get().is_none());
        outbound.key.set(Zeroizing::new([3; 32])).unwrap();
        for disconnect in [false, true] {
            let token = CancellationToken::new();
            std::thread::scope(|scope| {
                let attempt = scope.spawn(|| outbound.connected(Instant::now() + SETUP, &token));
                let mut buf = [0; 512];
                let (n, src) = silent.recv_from(&mut buf).unwrap();
                assert!((128..=280).contains(&n));
                silent.send_to(&buf[..n], src).unwrap();
                let start = Instant::now();
                if disconnect {
                    outbound.disconnect().unwrap();
                } else {
                    token.cancel();
                }
                assert!(attempt.join().unwrap().is_err());
                assert!(start.elapsed() < Duration::from_secs(2));
            });
            assert_eq!(token.pending_hooks(), 0);
            assert!(outbound.link.lock().is_none());
        }
        let start = Instant::now();
        assert!(
            outbound
                .connected(start + SLICE, &CancellationToken::new())
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(outbound.link.lock().is_none());
    }
}
