//! Shadowsocks native UDP. Each connected socket is scoped to one
//! destination. One-shot and persistent requests share the same checks.
use super::{
    Arc, Duration, Error, Instant, Legacy, Method, Result, ShadowsocksOutbound, TargetAddr,
    UdpReplySink, sip022,
};
use crate::common::{datagram, socket};
use crate::engine::outbound::udp_sessions::{SessionSink, matches_source, validate};
use crate::protocol::shadowsocks::{open_in_place, seal_to};
use parking_lot::Mutex;
use std::io::ErrorKind;
use std::net::UdpSocket;

const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(500);
const IDLE: Duration = Duration::from_secs(120);

fn left(end: Instant) -> std::io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| ErrorKind::TimedOut.into())
}

pub(super) struct Session {
    socket: UdpSocket,
    codec: Codec,
    sink: SessionSink,
    target: TargetAddr,
    last: Mutex<Instant>,
}

enum Codec {
    Legacy(Legacy),
    Sip022(Box<sip022::Association>),
}

impl Codec {
    fn new(method: &Method) -> Result<Self> {
        Ok(match method {
            Method::Aead2017(legacy) => Self::Legacy(legacy.clone()),
            Method::Aead2022(keys) => {
                Self::Sip022(Box::new(sip022::Association::new(keys.clone())?))
            }
        })
    }

    fn packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Legacy(legacy) => {
                let packet = seal_to(&legacy.password, legacy.cipher, target.into(), data)?;
                legacy.salts.remember(&packet[..legacy.cipher.salt_len])?;
                Ok(packet)
            }
            Self::Sip022(session) => session.packet(target.into(), data),
        }
    }

    fn reply<'a>(&self, target: &TargetAddr, wire: &'a mut [u8]) -> Result<(TargetAddr, &'a [u8])> {
        let validate = |addr: crate::protocol::Address, len: usize| {
            let source = TargetAddr::from(addr);
            if !matches_source(target, &source) || len > source.udp_payload_limit() {
                return Err(Error::protocol(
                    "Unexpected Shadowsocks UDP reply source or size",
                ));
            }
            Ok(source)
        };
        match self {
            Self::Legacy(legacy) => {
                let (salt, addr, data) = open_in_place(&legacy.password, legacy.cipher, wire)?;
                let source = validate(addr, data.len())?;
                legacy.salts.remember(salt)?;
                Ok((source, data))
            }
            Self::Sip022(session) => session.reply(wire, validate),
        }
    }
}

impl ShadowsocksOutbound {
    fn open_socket(&self, end: Instant) -> Result<UdpSocket> {
        let addresses = socket::resolve_host(&self.server, self.port, left(end)?)?;
        let mut last = ErrorKind::NotFound.into();
        for peer in addresses {
            // Only retry setup. Never repeat a send on another address.
            let connect = || -> std::io::Result<_> {
                let socket = socket::udp_bind_for(([0; 4], 0).into(), POLL, Some(peer.ip()))?;
                socket.set_write_timeout(Some(left(end)?))?;
                socket.connect(peer)?;
                Ok(socket)
            };
            match connect() {
                Ok(socket) => return Ok(socket),
                Err(e) => last = e,
            }
        }
        Err(Error::network_io(
            "Cannot open Shadowsocks UDP socket",
            last,
        ))
    }

    fn check_datagram(&self, target: &TargetAddr, data: &[u8]) -> Result<()> {
        validate(target, data.len())?;
        match &self.method {
            Method::Aead2022(keys) => keys.check_size(target.into(), data.len()),
            Method::Aead2017(legacy) => {
                crate::protocol::shadowsocks::check_size(legacy.cipher, target.into(), data.len())
            }
        }
    }

    pub(super) fn submit_native(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        self.check_datagram(target, data)?;
        let session = self
            .udp_sessions
            .get_or_open(sink, target, "corduit-ss-udp", |sink| {
                Ok((
                    Session {
                        socket: self.open_socket(Instant::now() + TIMEOUT)?,
                        codec: Codec::new(&self.method)?,
                        sink,
                        target: target.clone(),
                        last: Mutex::new(Instant::now()),
                    },
                    Session::pump,
                ))
            })?;
        let packet = session.codec.packet(target, data)?;
        if !session.sink.active() {
            return Err(Error::network("Shadowsocks UDP association closed"));
        }
        datagram::send(&session.socket, &packet)?;
        *session.last.lock() = Instant::now();
        Ok(())
    }

    pub(super) fn exchange_native(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + TIMEOUT;
        self.check_datagram(target, data)?;
        let codec = Codec::new(&self.method)?;
        let packet = codec.packet(target, data)?;
        let socket = self.open_socket(end)?;
        datagram::send(&socket, &packet)?;
        loop {
            let mut packet = match datagram::recv(&socket, left(end)?) {
                Ok(packet) => packet,
                Err(e) if transient(e.kind()) => continue,
                Err(e) => return Err(e.into()),
            };
            if let Ok((_, payload)) = codec.reply(target, &mut packet) {
                return Ok(payload.to_vec());
            }
        }
    }
}

fn transient(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::TimedOut
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
    )
}

impl Session {
    fn pump(self: Arc<Self>) {
        while self.sink.active() && self.last.lock().elapsed() < IDLE {
            let mut packet = match datagram::recv(&self.socket, POLL) {
                Ok(packet) => packet,
                Err(e) if transient(e.kind()) => continue,
                Err(_) => break,
            };
            let Ok((source, payload)) = self.codec.reply(&self.target, &mut packet) else {
                continue;
            };
            let Some(sink) = self.sink.upgrade() else {
                break;
            };
            *self.last.lock() = Instant::now();
            sink.deliver(sink.reply_source(&self.target, &source), payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::outbound::OutboundProxy;
    use crate::protocol::{address::AddressRef, shadowsocks::seal_datagram};
    use std::sync::mpsc;

    #[test]
    fn both_udp_paths_ignore_foreign_sources_reflections_and_replays() {
        for (host, method) in [
            ("127.0.0.1:0", "aes-128-gcm"),
            ("[::1]:0", "chacha20-ietf-poly1305"),
        ] {
            let peer = UdpSocket::bind(host).unwrap();
            peer.set_read_timeout(Some(TIMEOUT)).unwrap();
            let (mut proxy, _unused) = super::super::tests::loopback_outbound(method);
            let server = peer.local_addr().unwrap();
            proxy.server = server.ip().to_string();
            proxy.port = server.port();
            let target = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
            let Method::Aead2017(legacy) = &proxy.method else {
                unreachable!()
            };
            let spec = legacy.cipher;
            let src = crate::protocol::Address::from(&target);
            let responder = std::thread::spawn(move || {
                let wrong = crate::protocol::Address::from(&TargetAddr::Ip(
                    "[2001:db8::2]:53".parse().unwrap(),
                ));
                let other = seal_datagram("test", spec, &wrong, b"wrong").unwrap();
                let first = seal_datagram("test", spec, &src, b"one").unwrap();
                let mut corrupted = first.clone();
                *corrupted.last_mut().unwrap() ^= 1;
                let mut buf = [0; 512];
                let (n, addr) = peer.recv_from(&mut buf).unwrap();
                for wire in [&buf[..n], &other, &corrupted, &first] {
                    peer.send_to(wire, addr).unwrap();
                }
                let (n, addr) = peer.recv_from(&mut buf).unwrap();
                let second = seal_datagram("test", spec, &src, b"two").unwrap();
                let third = seal_datagram("test", spec, &src, b"").unwrap();
                for wire in [&buf[..n], &first, &other, &second, &second, &third] {
                    peer.send_to(wire, addr).unwrap();
                }
            });
            assert_eq!(proxy.relay_udp(&target, b"request").unwrap(), b"one");
            let (tx, rx) = mpsc::channel();
            let sink = UdpReplySink::new(move |target, data| {
                tx.send((target.clone(), data.to_vec())).unwrap()
            });
            proxy.udp_submit(&target, b"send", &sink).unwrap();
            for expected in [&b"two"[..], b""] {
                assert_eq!(
                    rx.recv_timeout(TIMEOUT).unwrap(),
                    (target.clone(), expected.to_vec())
                );
            }
            responder.join().unwrap();
            drop(sink);
            let end = Instant::now() + Duration::from_secs(3);
            while proxy.udp_sessions.live() != 0 {
                assert!(Instant::now() < end, "silent UDP reader did not exit");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[test]
    fn native_udp_counts_wire_overhead_and_accepts_remote_resolution() {
        let (proxy, _) = super::super::tests::loopback_outbound("aes-256-gcm");
        let target = TargetAddr::Domain("remote.invalid".into(), 53);
        let max = 65_527 - 32 - 16 - AddressRef::from(&target).serialized_len();
        let codec = Codec::new(&proxy.method).unwrap();
        assert_eq!(codec.packet(&target, &vec![0; max]).unwrap().len(), 65_527);
        assert!(proxy.check_datagram(&target, &vec![0; max + 1]).is_err());
        assert!(codec.packet(&target, &vec![0; max + 1]).is_err());
        let ip = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
        let Method::Aead2017(legacy) = &proxy.method else {
            unreachable!()
        };
        let mut packet = seal_datagram("test", legacy.cipher, &(&ip).into(), b"ok").unwrap();
        assert_eq!(
            codec.reply(&target, &mut packet.clone()).unwrap(),
            (ip.clone(), b"ok".as_slice())
        );
        assert!(codec.reply(&ip, &mut packet).is_err());
    }
}
