//! OpenSSH point-to-point IP forwarding, backed by the user-space UDP stack.

use super::super::ip_stack::{IpLink, MAX_BURST, receive_batch};
use super::{CancellationToken, Channel, SshOutbound, TargetAddr, left};
use crate::common::driver_wake::transient;
use crate::common::socket::resolve_destination;
use crate::common::stream::StreamHandle;
use crate::engine::config::chain_options::{connect_ip_unicast, valid_ipv4};
use crate::engine::config::ssh_options::TunnelOptions;
use crate::engine::error::{Error, Result};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io;
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IPV4: u32 = 2;
const IPV6: u32 = 24;

pub(super) struct Client {
    options: TunnelOptions,
    running: Mutex<Option<Running>>,
}

struct Running {
    link: Arc<IpLink>,
    channel: Channel,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.link.stop();
        let _ = self.channel.shutdown_shared(Shutdown::Both);
    }
}

impl Client {
    pub(super) fn new(options: TunnelOptions) -> Self {
        Self {
            options,
            running: Mutex::new(None),
        }
    }

    pub(super) fn destination(&self, target: &TargetAddr, end: Instant) -> Result<SocketAddr> {
        let valid = |addr: &SocketAddr| match addr {
            SocketAddr::V4(addr) => {
                self.options.ipv4.is_some() && addr.port() != 0 && valid_ipv4(*addr.ip())
            }
            SocketAddr::V6(addr) => {
                self.options.ipv6.is_some()
                    && addr.port() != 0
                    && addr.scope_id() == 0
                    && connect_ip_unicast((*addr.ip()).into())
            }
        };
        match target {
            TargetAddr::Ip(addr) => Some(*addr).filter(valid),
            TargetAddr::Domain(host, port) => resolve_destination(host, *port, left(end)?)?
                .into_iter()
                .find(valid),
        }
        .ok_or_else(|| {
            Error::protocol("SSH UDP target requires a unicast address in a configured family")
        })
    }

    pub(super) fn link(&self, outbound: &SshOutbound, end: Instant) -> Result<Arc<IpLink>> {
        let mut running = self
            .running
            .try_lock_for(left(end)?)
            .ok_or_else(|| Error::network("SSH UDP tunnel setup timed out"))?;
        if let Some(tunnel) = running.as_ref().filter(|tunnel| tunnel.link.active()) {
            return Ok(tunnel.link.clone());
        }
        drop(running.take());
        let network = crate::common::socket::transport::begin_dial();
        let (socket, transport) = outbound.login(&CancellationToken::new(), end)?;
        let mtu = self.options.mtu;
        let channel = Channel::open_tunnel(socket, transport, self.options.unit, mtu, end)?;
        if network != generation() {
            return Err(Error::network(
                "Network changed during SSH UDP tunnel setup",
            ));
        }
        let link = Arc::new(match (self.options.ipv4, self.options.ipv6) {
            (Some(v4), Some(v6)) => IpLink::dual_stack(v4, v6, mtu, network)?,
            (Some(v4), None) => IpLink::new(v4.into(), mtu, network),
            (None, Some(v6)) => IpLink::new(v6.into(), mtu, network),
            (None, None) => return Err(Error::config("SSH UDP tunnel has no local address")),
        });
        let worker = Running {
            link: link.clone(),
            channel: channel.clone(),
        };
        std::thread::Builder::new()
            .name("corduit-ssh-tunnel".into())
            .spawn(move || {
                if let Err(error) = worker.drive(mtu) {
                    tracing::debug!(%error, "SSH UDP tunnel driver stopped");
                }
            })?;
        *running = Some(Running {
            link: link.clone(),
            channel,
        });
        Ok(link)
    }

    pub(super) fn disconnect(&self) {
        self.running.lock().take();
    }
}

impl Running {
    fn drive(&self, mtu: usize) -> io::Result<()> {
        let batch = receive_batch(mtu);
        let mut input = Vec::with_capacity(batch);
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        let queue_limit = MAX_BURST * 8;
        let fallback = Duration::from_millis(10);
        #[cfg(any(unix, windows))]
        let source = self.channel.poll_source();
        while self.link.active() {
            self.channel.drain_tunnel(&mut input, batch)?;
            let full = input.len() == batch;
            let packets = input.drain(..).filter_map(|mut frame| {
                let header = u32::from_be_bytes(frame[..4].try_into().unwrap());
                let packet = &frame[4..];
                if packet.len() > mtu
                    || !matches!(
                        (header, packet.first().map(|b| b >> 4)),
                        (IPV4, Some(4)) | (IPV6, Some(6))
                    )
                {
                    return None;
                }
                frame.drain(..4);
                Some(frame)
            });
            let (out, replies, delay) = {
                let mut stack = self.link.stack.lock();
                let (out, replies, changed) = stack.poll(packets);
                if changed {
                    self.link.changed.notify_all();
                }
                let delay = if full || !out.is_empty() {
                    Duration::ZERO
                } else {
                    let delay = stack.next_poll().min(Duration::from_millis(100));
                    self.link.wake.arm(delay, fallback)
                };
                (out, replies, delay)
            };
            pending.extend(out.into_iter().take(queue_limit - pending.len()));
            let mut sent = false;
            while let Some(packet) = pending.front() {
                let family = if packet[0] >> 4 == 4 { IPV4 } else { IPV6 };
                if !self.channel.try_send_tunnel(family, packet)? {
                    break;
                }
                pending.pop_front();
                sent = true;
            }
            for reply in replies {
                reply.deliver();
            }
            if !self.link.active() {
                break;
            }
            #[cfg(not(any(unix, windows)))]
            if full || sent {
                continue;
            }
            #[cfg(any(unix, windows))]
            if !self
                .link
                .wake
                .stream_readable(&source, if sent { Duration::ZERO } else { delay })?
            {
                continue;
            }
            // A readable TCP socket can hold just part of an SSH packet.
            match self
                .channel
                .receive_tunnel(fallback.min(delay.max(Duration::from_millis(1))))
            {
                Ok(()) => (),
                Err(err) if transient(&err) => (),
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}
