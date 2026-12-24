//! sing-box UDP over TCP and the stream association shared with native Trojan UDP.
//! <https://sing-box.sagernet.org/en/docs/configuration/shared/udp-over-tcp/>

use super::stream_udp::{BUDGET, DatagramStream, IDLE, Reply, Sessions, remaining};
use super::udp_sessions::{matches_source, validate};
use super::{TargetAddr, UdpReplySink};
use crate::common::stream::handshake::Handshake;
use crate::common::stream::{BoxStream, RELAY_READ_POLL};
use crate::engine::config::OutboundConfig;
use crate::engine::config::proxy_options::UotVersion;
use crate::engine::error::{Error, Result};
use crate::protocol::address::AddressRef;
use crate::protocol::{Address, ProtocolError};
use bytes::BytesMut;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::time::Instant;

#[cfg(test)]
pub(super) mod interop;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    V1,
    V2,
    V2Addressed,
    LengthPrefixed,
    Trojan,
}

pub(super) struct Client {
    wire: Wire,
    sessions: Sessions<Tunnel>,
}

impl Client {
    pub(super) fn has_connect_request(&self) -> bool {
        self.wire == Wire::V2
    }

    pub(super) fn new(version: UotVersion) -> Self {
        Self::with_wire(match version {
            UotVersion::V1 => Wire::V1,
            UotVersion::V2 => Wire::V2,
        })
    }

    pub(super) fn from_config(
        config: &OutboundConfig,
        default_enabled: bool,
    ) -> Result<Option<Self>> {
        Ok(UotVersion::parse(config, default_enabled)?.map(Self::new))
    }

    /// The caller negotiates UDP with the actual target. Each subsequent
    /// datagram carries just a big-endian u16 length and its payload.
    pub(super) fn length_prefixed() -> Self {
        Self::with_wire(Wire::LengthPrefixed)
    }

    pub(super) fn trojan() -> Self {
        Self::with_wire(Wire::Trojan)
    }

    fn with_wire(wire: Wire) -> Self {
        Self {
            wire,
            sessions: Sessions::new(),
        }
    }

    pub(super) fn disconnect(&self) {
        self.sessions.disconnect();
    }

    pub(super) fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        dial: impl FnOnce(&TargetAddr, Instant) -> Result<BoxStream>,
    ) -> Result<()> {
        let end = Instant::now() + BUDGET;
        let wire = match self.wire {
            Wire::LengthPrefixed => {
                sink.check_unaddressed(target)?;
                self.wire
            }
            Wire::V2 if sink.prefers_ip_reply(target) => Wire::V2Addressed,
            _ => self.wire,
        };
        let packet = wire.packet(target, data)?;
        self.sessions
            .submit(target, &packet, sink, end, || wire.open(target, end, dial))
    }

    pub(super) fn exchange(
        &self,
        target: &TargetAddr,
        data: &[u8],
        dial: impl FnOnce(&TargetAddr, Instant) -> Result<BoxStream>,
    ) -> Result<Vec<u8>> {
        let end = Instant::now() + BUDGET;
        let packet = self.wire.packet(target, data)?;
        self.sessions.exchange(target, &packet, end, BUDGET, || {
            self.wire.open(target, end, dial)
        })
    }
}

#[cfg(test)]
pub(super) fn trojan_packet(target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
    Wire::Trojan.packet(target, data)
}

impl Wire {
    fn open(
        self,
        target: &TargetAddr,
        end: Instant,
        dial: impl FnOnce(&TargetAddr, Instant) -> Result<BoxStream>,
    ) -> Result<Tunnel> {
        let mut io = match self {
            Self::V1 => dial(&TargetAddr::Domain("sp.udp-over-tcp.arpa".into(), 0), end)?,
            Self::V2 | Self::V2Addressed => dial(
                &TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0),
                end,
            )?,
            Self::Trojan | Self::LengthPrefixed => dial(target, end)?,
        };
        io.set_read_timeout(Some(RELAY_READ_POLL))?;
        if matches!(self, Self::V2 | Self::V2Addressed) {
            // Both modes send an initial SOCKS address. In unconnected mode
            // each packet also carries a UoT address, including the reply IP.
            let mut request = vec![u8::from(self == Self::V2)];
            AddressRef::from(target)
                .write_to_vec(&mut request)
                .map_err(|e| Error::protocol(e.to_string()))?;
            Handshake { io: &mut *io, end }.write_all(&request)?;
        }
        Ok(Tunnel {
            io,
            wire: self,
            incoming: BytesMut::new(),
            frame_end: None,
            active: Instant::now(),
        })
    }

    fn packet(self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        validate(target, data.len())?;
        let addressed = matches!(self, Self::V1 | Self::V2Addressed | Self::Trojan);
        let address = AddressRef::from(target);
        let prefix = if addressed {
            address.serialized_len()
        } else {
            0
        };
        let header = if self == Self::Trojan { 4 } else { 2 };
        let mut packet = Vec::with_capacity(prefix + header + data.len());
        if addressed {
            address
                .write_to_vec(&mut packet)
                .map_err(|e| Error::protocol(e.to_string()))?;
        }
        if matches!(self, Self::V1 | Self::V2Addressed) {
            packet[0] = match address {
                AddressRef::Ipv4(..) => 0,
                AddressRef::Ipv6(..) => 1,
                AddressRef::Domain(..) => 2,
            };
        }
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        if self == Self::Trojan {
            packet.extend_from_slice(b"\r\n");
        }
        packet.extend_from_slice(data);
        Ok(packet)
    }

    // An incomplete frame remains byte-for-byte intact across read timeouts.
    fn decode(self, input: &mut BytesMut, target: &TargetAddr) -> Result<Option<Reply>> {
        loop {
            let (offset, source) = if matches!(self, Self::V2 | Self::LengthPrefixed) {
                (0, None)
            } else {
                let Some(&tag) = input.first() else {
                    return Ok(None);
                };
                if matches!(self, Self::V1 | Self::V2Addressed) {
                    input[0] = match tag {
                        0 => 1,
                        1 => 4,
                        2 => 3,
                        _ => return Err(Error::protocol("Unknown UoT address type")),
                    };
                }
                let parsed = Address::read_from(input);
                input[0] = tag;
                let (source, offset) = match parsed {
                    Ok(result) => result,
                    Err(ProtocolError::BufferTooSmall) => return Ok(None),
                    Err(e) => return Err(Error::protocol(e.to_string())),
                };
                let source = TargetAddr::from(source);
                validate(&source, 0)?;
                (offset, Some(source))
            };
            let header = offset + if self == Self::Trojan { 4 } else { 2 };
            if input.len() < header {
                return Ok(None);
            }
            let size = u16::from_be_bytes([input[offset], input[offset + 1]]) as usize;
            if size > source.as_ref().unwrap_or(target).udp_payload_limit() {
                return Err(Error::protocol("Oversized UDP stream reply"));
            }
            if self == Self::Trojan && &input[offset + 2..header] != b"\r\n" {
                return Err(Error::protocol("Invalid CRLF in Trojan UDP packet"));
            }
            if input.len() < header + size {
                return Ok(None);
            }
            let frame = input.split_to(header + size);
            if source
                .as_ref()
                .is_none_or(|addr| matches_source(target, addr))
            {
                return Ok(Some(Reply {
                    source,
                    payload: frame.freeze().slice(header..),
                }));
            }
        }
    }
}

struct Tunnel {
    io: BoxStream,
    wire: Wire,
    incoming: BytesMut,
    frame_end: Option<Instant>,
    active: Instant,
}

impl DatagramStream for Tunnel {
    fn last_activity(&self) -> Instant {
        self.active
    }

    fn send(&mut self, packet: &[u8], end: Instant) -> Result<()> {
        let mut writer = Handshake {
            io: &mut *self.io,
            end,
        };
        writer.write_all(packet)?;
        writer.flush()?;
        remaining(end)?;
        self.active = Instant::now();
        Ok(())
    }

    // Poll only once under the codec lock. A partial frame has an absolute
    // deadline independent of other sends and the association idle timeout.
    fn receive(&mut self, target: &TargetAddr, end: Instant) -> Result<Option<Reply>> {
        let end = end
            .min(self.active + IDLE)
            .min(self.frame_end.unwrap_or(end));
        let left = remaining(end)?;
        let mut packet = self.wire.decode(&mut self.incoming, target)?;
        if packet.is_none() {
            let mut chunk = [0; 8192];
            self.io.set_read_timeout(Some(left.min(RELAY_READ_POLL)))?;
            match self.io.read(&mut chunk) {
                Ok(0) => return Err(Error::network("UDP stream closed by peer")),
                Ok(n) => self.incoming.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
            remaining(end)?;
            packet = self.wire.decode(&mut self.incoming, target)?;
        }
        if packet.is_some() {
            self.active = Instant::now();
            self.frame_end = None;
        }
        if self.incoming.is_empty() {
            self.frame_end = None;
        } else {
            self.frame_end
                .get_or_insert_with(|| Instant::now() + BUDGET);
        }
        Ok(packet)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.io.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::socket::DialContext;
    use crate::engine::outbound::ReplyAddress;
    use parking_lot::Mutex;
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(3);

    fn pair() -> (BoxStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(WAIT)).unwrap();
        server.set_write_timeout(Some(WAIT)).unwrap();
        (Box::new(client), server)
    }

    #[test]
    fn v1_address_tags_and_trojan_frames_survive_every_split() {
        let domain = TargetAddr::Domain("abc".into(), 53);
        let v4 = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
        let v6 = TargetAddr::Ip("[::1]:53".parse().unwrap());
        for (wire, target, bytes) in [
            (Wire::V1, &domain, b"\x02\x03abc\x005\0\x02ok".as_slice()),
            (Wire::V1, &v4, b"\0\xc0\0\x02\x01\x005\0\x02ok"),
            (
                Wire::V1,
                &v6,
                b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x005\0\x02ok",
            ),
            (Wire::Trojan, &domain, b"\x03\x03abc\x005\0\x02\r\nok"),
            (
                Wire::Trojan,
                &v6,
                b"\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x005\0\x02\r\nok",
            ),
            (Wire::V2, &v6, b"\0\x02ok"),
        ] {
            assert_eq!(wire.packet(target, b"ok").unwrap(), bytes);
            for split in 0..bytes.len() {
                let mut input = BytesMut::from(&bytes[..split]);
                assert!(wire.decode(&mut input, target).unwrap().is_none());
                assert_eq!(&input[..], &bytes[..split]);
                input.extend_from_slice(&bytes[split..]);
                input.extend_from_slice(bytes);
                for _ in 0..2 {
                    assert_eq!(
                        wire.decode(&mut input, target)
                            .unwrap()
                            .unwrap()
                            .payload
                            .as_ref(),
                        b"ok"
                    );
                }
                assert!(input.is_empty());
            }
        }
    }

    #[test]
    fn invalid_destinations_and_oversized_frames_fail_before_dial_or_payload() {
        let v4 = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
        let v6 = TargetAddr::Ip("[::1]:53".parse().unwrap());
        let client = Client::new(UotVersion::V2);
        let sink = UdpReplySink::new(|_, _| panic!("unexpected reply"));
        for (target, limit) in [(&v4, 65_507), (&v6, 65_527)] {
            assert!(Wire::V2.packet(target, &vec![0; limit]).is_ok());
            let too_big = vec![0; limit + 1];
            assert!(
                client
                    .submit(target, &too_big, &sink, |_, _| unreachable!())
                    .is_err()
            );
            assert!(
                client
                    .exchange(target, &too_big, |_, _| unreachable!())
                    .is_err()
            );
            let mut incoming = BytesMut::from(&(too_big.len() as u16).to_be_bytes()[..]);
            assert!(Wire::V2.decode(&mut incoming, target).is_err());
        }
        for target in [
            TargetAddr::Domain(String::new(), 123),
            TargetAddr::Domain("a".repeat(256), 123),
            TargetAddr::Domain("name".into(), 0),
        ] {
            assert!(
                client
                    .submit(&target, b"x", &sink, |_, _| unreachable!())
                    .is_err()
            );
        }
        for (wire, invalid) in [
            (Wire::Trojan, b"\x01\xc0\0\x02\x01\x005\0\0\n\r".as_slice()),
            (Wire::Trojan, b"\x03\0\x005\0\0\r\n"),
            (Wire::V1, b"\x03"),
            (Wire::V1, b"\x02\x01\xff\x005"),
        ] {
            assert!(wire.decode(&mut BytesMut::from(invalid), &v4).is_err());
        }
        assert_eq!(client.sessions.live(), 0);
    }

    #[test]
    fn partial_frame_cannot_extend_its_deadline_and_truncated_eof_fails() {
        let target = TargetAddr::Ip("[::1]:53".parse().unwrap());
        let (io, mut peer) = pair();
        let end = Instant::now() + WAIT;
        let mut tunnel = Wire::LengthPrefixed
            .open(&target, end, |_, _| Ok(io))
            .unwrap();
        peer.write_all(&[0]).unwrap();
        assert!(tunnel.receive(&target, end).unwrap().is_none());
        assert!(tunnel.frame_end.is_some());
        tunnel.frame_end = Some(Instant::now());
        tunnel.send(b"\0\x01x", end).unwrap();
        peer.write_all(&[1, 42]).unwrap();
        assert!(tunnel.receive(&target, end).is_err());

        let (io, mut peer) = pair();
        peer.write_all(b"\0\x03ab").unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(
            Client::length_prefixed()
                .exchange(&target, b"x", |_, _| Ok(io))
                .is_err()
        );
    }

    #[test]
    fn addressed_replies_only_replace_domains_for_ip_only_consumers() {
        let target = TargetAddr::Domain("dns.invalid".into(), 53);
        let v4 = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
        let v6 = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
        let wrong = TargetAddr::Ip("192.0.2.1:54".parse().unwrap());
        for wire in [Wire::Trojan, Wire::V1] {
            for prefer_ip in [false, true] {
                let (tx, rx) = mpsc::channel();
                let sink = UdpReplySink::with_source_preference(
                    Default::default(),
                    if prefer_ip {
                        ReplyAddress::PreferIp
                    } else {
                        ReplyAddress::Original
                    },
                    move |addr, body| {
                        tx.send((addr.clone(), body.to_vec())).unwrap();
                    },
                );
                let client = Client::with_wire(wire);
                let (io, mut peer) = pair();
                client
                    .submit(&target, b"request", &sink, |_, _| Ok(io))
                    .unwrap();
                let mut replies = wire.packet(&wrong, b"wrong-port").unwrap();
                replies.extend(wire.packet(&v6, b"first").unwrap());
                replies.extend(wire.packet(&v4, b"").unwrap());
                replies.extend(wire.packet(&target, b"domain").unwrap());
                peer.write_all(&replies).unwrap();
                for (ip, data) in [(&v6, b"first".as_slice()), (&v4, b""), (&target, b"domain")] {
                    let (source, payload) = rx.recv_timeout(WAIT).unwrap();
                    assert_eq!(&source, if prefer_ip { ip } else { &target });
                    assert_eq!(payload, data);
                }
                client.disconnect();
            }
        }
    }

    #[test]
    fn v2_selects_addressed_mode_only_for_names_requiring_a_reply_ip() {
        let target = TargetAddr::Domain("dns.invalid".into(), 53);
        let remote = TargetAddr::Ip("[2001:db8::7]:53".parse().unwrap());
        let client = Client::new(UotVersion::V2);
        for (dst, require_ip, connected) in [
            (&target, true, false),
            (&target, false, true),
            (&remote, true, true),
        ] {
            let (tx, rx) = mpsc::channel();
            let sink = UdpReplySink::with_source_preference(
                Default::default(),
                if require_ip {
                    ReplyAddress::RequireIp
                } else {
                    ReplyAddress::Original
                },
                move |addr, data| {
                    tx.send((addr.clone(), data.to_vec())).unwrap();
                },
            );
            let (io, mut peer) = pair();
            client
                .submit(dst, b"one", &sink, |magic, _| {
                    assert_eq!(
                        magic,
                        &TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0)
                    );
                    Ok(io)
                })
                .unwrap();
            client
                .submit(dst, b"", &sink, |_, _| unreachable!())
                .unwrap();
            let wire = if connected { Wire::V2 } else { Wire::V1 };
            let mut expected = vec![u8::from(connected)];
            Address::from(dst).write_to_vec(&mut expected).unwrap();
            expected.extend(wire.packet(dst, b"one").unwrap());
            expected.extend(wire.packet(dst, b"").unwrap());
            let mut actual = vec![0; expected.len()];
            peer.read_exact(&mut actual).unwrap();
            assert_eq!(actual, expected);
            peer.write_all(&wire.packet(&remote, b"ok").unwrap())
                .unwrap();
            let (source, body) = rx.recv_timeout(WAIT).unwrap();
            assert_eq!(&source, if connected { dst } else { &remote });
            assert_eq!(body, b"ok");
        }
        let sink = UdpReplySink::with_source_preference(
            Default::default(),
            ReplyAddress::RequireIp,
            |_, _| unreachable!(),
        );
        assert!(
            Client::length_prefixed()
                .submit(&target, b"blocked", &sink, |_, _| unreachable!())
                .is_err()
        );
    }

    #[test]
    fn length_prefixed_streams_isolate_same_port_targets_and_retire_on_close() {
        let client = Client::length_prefixed();
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |target, reply| {
            tx.send((
                target.clone(),
                reply.to_vec(),
                DialContext::current().tcp_concurrent(),
            ))
            .unwrap();
        });
        let mut streams = Vec::new();
        for addr in ["[2001:db8::1]:443", "[2001:db8::2]:443"] {
            let target = TargetAddr::Ip(addr.parse().unwrap());
            let (io, mut peer) = pair();
            DialContext::new(None, true)
                .scope(|| {
                    client.submit(&target, b"a", &sink, |dst, end| {
                        assert_eq!(dst, &target);
                        assert!(end > Instant::now());
                        assert!(DialContext::current().tcp_concurrent());
                        Ok(io)
                    })
                })
                .unwrap();
            client
                .submit(&target, b"b", &sink, |_, _| unreachable!())
                .unwrap();
            let mut request = [0; 6];
            peer.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"\0\x01a\0\x01b");
            streams.push((target, peer));
        }
        for (target, peer) in streams.iter_mut().rev() {
            peer.write_all(b"\0\x01x\0\x01y").unwrap();
            for byte in b"xy" {
                assert_eq!(
                    rx.recv_timeout(WAIT).unwrap(),
                    (target.clone(), vec![*byte], true)
                );
            }
        }
        streams[0].1.shutdown(Shutdown::Write).unwrap();
        let end = Instant::now() + WAIT;
        while client.sessions.live() > 1 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(client.sessions.live(), 1);
        drop(sink);
        assert_eq!(streams[1].1.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn concurrent_first_submissions_share_one_dial_without_interleaving_frames() {
        let client = Client::length_prefixed();
        let target = TargetAddr::Ip("[::1]:53".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| unreachable!());
        let (io, mut peer) = pair();
        let io = Mutex::new(Some(io));
        let start = std::sync::Barrier::new(2);
        let send = |body: &[u8]| {
            start.wait();
            client
                .submit(&target, body, &sink, |_, _| {
                    Ok(io.lock().take().expect("duplicate dial"))
                })
                .unwrap();
        };
        std::thread::scope(|scope| {
            scope.spawn(|| send(b"aa"));
            scope.spawn(|| send(b"bb"));
        });
        let mut frames = [0; 8];
        peer.read_exact(&mut frames).unwrap();
        assert!(frames == *b"\0\x02aa\0\x02bb" || frames == *b"\0\x02bb\0\x02aa");
    }

    #[test]
    fn disconnect_during_setup_suppresses_the_datagram() {
        let client = Client::length_prefixed();
        let target = TargetAddr::Ip("[::1]:53".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| unreachable!());
        for one_shot in [true, false] {
            let (io, mut peer) = pair();
            let dial = |_: &TargetAddr, _: Instant| {
                client.disconnect();
                Ok(io)
            };
            if one_shot {
                assert!(client.exchange(&target, b"a", dial).is_err());
            } else {
                assert!(client.submit(&target, b"a", &sink, dial).is_err());
            }
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn disconnect_retires_the_reader_and_reopens_with_a_fresh_v2_header() {
        let client = Client::new(UotVersion::V2);
        let target = TargetAddr::Ip("[::1]:443".parse().unwrap());
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |_, body| tx.send(body.to_vec()).unwrap());
        for id in [1, 2] {
            let (io, mut peer) = pair();
            client
                .submit(&target, &[id], &sink, |magic, _| {
                    assert_eq!(
                        magic,
                        &TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0)
                    );
                    Ok(io)
                })
                .unwrap();
            let mut frame = [0; 23];
            peer.read_exact(&mut frame).unwrap();
            assert_eq!(frame[..2], [1, 4]);
            assert_eq!(frame[2..18], std::net::Ipv6Addr::LOCALHOST.octets());
            assert_eq!(frame[18..], [1, 187, 0, 1, id]);
            peer.write_all(&[0, 1, id]).unwrap();
            assert_eq!(rx.recv_timeout(WAIT).unwrap(), [id]);
            client.disconnect();
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
    }
}
