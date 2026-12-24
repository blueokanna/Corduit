//! Native OpenVPN 2.6 client for IPv4 or dual-stack TUN servers using TLS 1.2/1.3,
//! key method 2, NCP AES-GCM and P_DATA_V2. Both outer transports carry
//! TCP and UDP through Corduit's user-mode stack. No OS interface is opened.
//!
//! `proto` is `tcp` (default) or `udp`. `sni` defaults to `server`. `ca-cert`
//! replaces system roots. Supply `client-cert` and `client-key` (PEM text or
//! paths, like `ca-cert`) for TLS 1.3, `username` and `password`, or both pairs.
//! `mtu` caps the inner packet size (576..=1500, default 1400). An assigned
//! IPv6 address requires an MTU of at least 1280. Control packets can
//! use `tls-auth` or `tls-crypt` v1 with an OpenVPN static key. Compression,
//! fragmentation, tls-crypt-v2 and mandatory TLS-EKM are unsupported.
//! Rekey ends the link. The next flow performs a fresh authenticated setup.

#![cfg(feature = "ip-tunnel")]

mod config;
mod control;
mod data;
mod negotiate;
mod protection;
mod replay;
#[cfg(test)]
mod tests;
mod transport;

use self::config::Options;
use self::data::PING;
use self::negotiate::Session;
use super::ip_stack::{IpLink, MAX_BURST, ipv4_destination, valid_ipv4 as valid_ip};
use super::{OutboundProxy, RelayEntry, TargetAddr, TcpDialer, TcpHop, UdpReplySink};
use crate::common::CancellationToken;
use crate::common::socket::{resolve_destination, resolve_host};
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
#[cfg(test)]
use crate::engine::config::OutboundType;
use crate::engine::config::chain_options::{connect_ip_unicast, openvpn_hop};
use crate::engine::error::{Error, Result};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SETUP: Duration = Duration::from_secs(25);
const KEY_LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Clone)]
struct Setup {
    deadline: Instant,
    network: u64,
    cancel: CancellationToken,
}

impl Setup {
    fn check(&self) -> Result<()> {
        if self.cancel.is_cancelled() || self.network != generation() {
            return Err(Error::network("OpenVPN connection cancelled"));
        }
        remaining(self.deadline).map(drop)
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("OpenVPN setup timed out"))
}

fn destination(target: &TargetAddr, deadline: Instant, link: &IpLink) -> Result<SocketAddr> {
    if !link.has_ipv6() {
        return ipv4_destination(target, deadline);
    }
    let valid = |address: &SocketAddr| {
        address.port() != 0
            && match address.ip() {
                IpAddr::V4(ip) => valid_ip(ip),
                ip => connect_ip_unicast(ip),
            }
    };
    match target {
        TargetAddr::Ip(address) => Some(*address).filter(valid),
        TargetAddr::Domain(host, port) => resolve_destination(host, *port, remaining(deadline)?)?
            .into_iter()
            .find(valid),
    }
    .ok_or_else(|| {
        Error::protocol("OpenVPN target requires a unicast address in a negotiated family")
    })
}

/// Authenticated, shared OpenVPN tunnel for this outbound's flows.
pub struct OpenVpnOutbound {
    tag: String,
    options: Options,
    link: Mutex<Option<Arc<IpLink>>>,
}

impl OpenVpnOutbound {
    /// Parse the profile and validate trust material without connecting.
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let options = Options::parse(&config)?;
        Ok(Self {
            tag: config.tag,
            options,
            link: Mutex::new(None),
        })
    }

    fn connected(&self, deadline: Instant, cancel: &CancellationToken) -> Result<Arc<IpLink>> {
        let mut setup = Setup {
            deadline,
            network: crate::common::socket::transport::begin_dial(),
            cancel: cancel.clone(),
        };
        let mut current = loop {
            setup.check()?;
            if let Some(guard) = self
                .link
                .try_lock_for(remaining(deadline)?.min(Duration::from_millis(100)))
            {
                break guard;
            }
        };
        if let Some(link) = current.as_ref().filter(|link| link.active()) {
            return Ok(link.clone());
        }
        if let Some(link) = current.take() {
            link.stop();
        }
        let endpoints = resolve_host(
            &self.options.server,
            self.options.port,
            remaining(deadline)?,
        )?;
        let mut failure = Error::network("OpenVPN endpoint unavailable");
        for (index, endpoint) in endpoints.iter().enumerate() {
            setup.deadline =
                Instant::now() + remaining(deadline)? / (endpoints.len() - index) as u32;
            setup.check()?;
            let session = match Session::connect(&self.options, *endpoint, setup.clone()) {
                Ok(session) => session,
                Err(e) if e.denied() => return Err(e),
                Err(e) => {
                    failure = e;
                    continue;
                }
            };
            setup.check()?;
            let link = Arc::new(match session.ipv6 {
                Some(ip) => IpLink::dual_stack(session.local, ip, session.mtu, setup.network)?,
                None => IpLink::new(session.local.into(), session.mtu, setup.network),
            });
            let worker = link.clone();
            std::thread::Builder::new()
                .name("corduit-openvpn".into())
                .stack_size(crate::common::stream::RELAY_THREAD_STACK)
                .spawn(move || {
                    struct Stop(Arc<IpLink>);
                    impl Drop for Stop {
                        fn drop(&mut self) {
                            self.0.stop();
                        }
                    }
                    let guard = Stop(worker);
                    if let Err(err) = drive(&guard.0, session) {
                        tracing::debug!(%err, "OpenVPN driver stopped");
                    }
                })?;
            *current = Some(link.clone());
            return Ok(link);
        }
        Err(failure)
    }
}

fn drive(link: &IpLink, mut session: Session) -> Result<()> {
    let started = Instant::now();
    let mut last_in = started;
    let mut last_out = started;
    let mut incoming = None;
    while link.active() {
        if started.elapsed() >= KEY_LIFETIME
            || session
                .restart
                .is_some_and(|timeout| last_in.elapsed() >= timeout)
        {
            return Err(Error::network("OpenVPN session expired"));
        }
        if session.control_messages()? {
            last_in = Instant::now();
        }
        let (outgoing, replies, delay) = {
            let mut stack = link.stack.lock();
            if !link.active() {
                break;
            }
            let (packets, replies, changed) = stack.poll(incoming.take());
            if changed {
                link.changed.notify_all();
            }
            let delay = if packets.len() >= MAX_BURST {
                Duration::ZERO
            } else {
                session.channel.arm(
                    link,
                    stack
                        .next_poll()
                        .min(session.ping.saturating_sub(last_out.elapsed())),
                )
            };
            (packets, replies, delay)
        };
        let polled = Instant::now();
        for packet in outgoing {
            if !link.active() {
                return Ok(());
            }
            session.channel.send_data(&session.data.seal(&packet)?)?;
            last_out = Instant::now();
        }
        for reply in replies {
            reply.deliver();
        }
        if last_out.elapsed() >= session.ping {
            session.channel.send_data(&session.data.seal(PING)?)?;
            last_out = Instant::now();
        }
        if let Some(packet) = session
            .channel
            .poll(link, delay.saturating_sub(polled.elapsed()))?
            && let Some(plain) = session.data.open(packet)
        {
            last_in = Instant::now();
            if session.accepts_packet(&plain) {
                incoming = Some(plain);
            }
        }
    }
    Ok(())
}

impl Drop for OpenVpnOutbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl RelayEntry for OpenVpnOutbound {
    fn returns_ip_channel(&self) -> bool {
        true
    }

    fn accepts_next_hop(&self, next: &TargetAddr) -> bool {
        openvpn_hop(next)
    }

    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        let deadline = end.min(Instant::now() + SETUP);
        remaining(deadline)?;
        let link = self.connected(deadline, cancel)?;
        let remote = destination(target, deadline, &link)?;
        let channel = link.tcp(remote, deadline, cancel, None)?;
        channel.cancel_on(cancel);
        Ok(Box::new(channel))
    }
}

impl OutboundProxy for OpenVpnOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.options.server.clone(), self.options.port))
    }
    fn connect(&self) -> Result<()> {
        self.connected(Instant::now() + SETUP, &CancellationToken::new())
            .map(drop)
    }
    fn disconnect(&self) -> Result<()> {
        if let Some(link) = self.link.lock().take() {
            link.stop();
        }
        Ok(())
    }
    fn tcp_hop(&self) -> Option<TcpHop<'_>> {
        Some(TcpHop::Entry(self))
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let deadline = Instant::now() + SETUP;
        let link = self.connected(deadline, &CancellationToken::new())?;
        link.exchange(destination(target, deadline, &link)?, data)
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let link = self.connected(deadline, &CancellationToken::new())?;
        link.submit(target, data, sink, || destination(target, deadline, &link))
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let deadline = Instant::now() + probe.remaining()?;
        let target = TargetAddr::from(&probe);
        let cancel = CancellationToken::new();
        let link = self.connected(deadline, &cancel)?;
        let remote = destination(&target, deadline, &link)?;
        let stream = link.tcp(remote, deadline, &cancel, Some(deadline))?;
        probe.finish_stream(Box::new(stream))
    }
}
