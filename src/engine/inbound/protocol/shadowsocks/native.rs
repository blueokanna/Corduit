//! Authenticate session IDs before sharding. Legacy datagrams are still
//! sharded by socket address and authenticated by the worker.
use super::super::{ProtocolInbound, wire};
use super::{Method, Service};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::datagrams::Client;
use crate::engine::inbound::{datagrams, session::Session};
use crate::engine::outbound::TargetAddr;
use crate::protocol::shadowsocks::{open_in_place, seal_to};
use parking_lot::Mutex;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

pub(in super::super) type Datagrams = datagrams::Datagrams<Native>;

pub(in super::super) struct Native {
    service: Arc<Service>,
    replies: Mutex<Option<UdpSocket>>,
}

impl Service {
    pub(in super::super) fn listen(
        self: &Arc<Self>,
        addr: SocketAddr,
        inbound: &ProtocolInbound,
    ) -> Result<Datagrams> {
        let socket = UdpSocket::bind(addr)?;
        let protocol = Native {
            service: self.clone(),
            replies: Mutex::new(Some(socket.try_clone()?)),
        };
        let session = Session {
            label: "SHADOWSOCKS",
            tag: inbound.config.tag.clone(),
            port: addr.port(),
            user: self.user.clone(),
            peer: addr,
            router: inbound.router.clone(),
            outbounds: inbound.outbounds.clone(),
        };
        Datagrams::start(socket, protocol, session, inbound.ready.clone())
    }
}

impl datagrams::Protocol for Native {
    type Metadata = Option<TargetAddr>;

    fn receive(
        &self,
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr, Self::Metadata)>> {
        let (n, peer) = socket.recv_from(buf)?;
        // One-byte domain, port and no payload form the shortest legal packet.
        let minimum = match &self.service.method {
            Method::Legacy { spec, .. } => spec.salt_len + spec.tag_len + 5,
            Method::Sip022 { .. } => 16 + 11 + 5 + 16,
        };
        Ok((n >= minimum).then_some((n, peer, None)))
    }

    fn prepare<'a>(
        &self,
        peer: SocketAddr,
        meta: &mut Self::Metadata,
        packet: &'a mut [u8],
    ) -> Result<(Client, &'a [u8])> {
        let Method::Sip022 { keys, replay } = &self.service.method else {
            return Ok((Client::Socket(peer), packet));
        };
        let (token, target, payload) = replay
            .udp
            .receive(keys, peer, packet, |addr| wire::destination(addr, false))?;
        *meta = Some(target);
        Ok((Client::Session(token), payload))
    }

    fn decode<'a>(
        &self,
        target: Self::Metadata,
        packet: &'a mut [u8],
    ) -> Result<(TargetAddr, &'a [u8])> {
        if let Some(target) = target {
            return Ok((target, packet));
        }
        let Method::Legacy {
            spec,
            password,
            salts,
        } = &self.service.method
        else {
            return Err(Error::protocol("Missing SIP022 destination"));
        };
        let (salt, addr, payload) = open_in_place(password, *spec, packet)?;
        salts.remember(salt)?;
        Ok((wire::destination(addr, false)?, payload))
    }

    fn respond(&self, client: Client, _: &TargetAddr, source: &TargetAddr, data: &[u8]) -> bool {
        if data.len() > source.udp_payload_limit() {
            return false;
        }
        let (peer, packet) = match (&self.service.method, client) {
            (
                Method::Legacy {
                    spec,
                    password,
                    salts,
                },
                Client::Socket(peer),
            ) => {
                let Ok(packet) = seal_to(password, *spec, source.into(), data) else {
                    return false;
                };
                if salts.remember(&packet[..spec.salt_len]).is_err() {
                    return false;
                }
                (peer, packet)
            }
            (Method::Sip022 { keys, replay }, Client::Session(token)) => {
                let Ok(response) = replay.udp.respond(keys, token, source.into(), data) else {
                    return false;
                };
                response
            }
            _ => return false,
        };
        if packet.len() > crate::common::datagram::payload_limit(peer.ip()) {
            return false;
        }
        self.replies.lock().as_ref().is_some_and(|socket| {
            socket
                .send_to(&packet, peer)
                .is_ok_and(|n| n == packet.len())
        })
    }

    fn shutdown(&self) {
        self.replies.lock().take();
    }
}
