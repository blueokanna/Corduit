//! RFC 1928 datagrams. Each destination retains its authenticated TCP association.

use super::{Arc, Duration, Error, Result, Socks5Outbound, TargetAddr, UdpReplySink, Write};
use crate::common::{datagram, socket};
use crate::engine::outbound::udp_sessions::{SessionSink, matches_source, validate};
use crate::protocol::address::AddressRef;
use parking_lot::Mutex;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(500);
const IDLE: Duration = Duration::from_secs(90);

struct Association {
    control: TcpStream,
    socket: UdpSocket,
}

impl Association {
    fn open(proxy: &Socks5Outbound) -> Result<Self> {
        let mut control = socket::connect_host(&proxy.server, proxy.port, TIMEOUT)?;
        control.set_read_timeout(Some(TIMEOUT))?;
        control.set_write_timeout(Some(TIMEOUT))?;
        proxy.perform_handshake(&mut control)?;
        let peer = control.peer_addr()?;
        // The public client endpoint is not known in advance (NAT).
        if peer.is_ipv4() {
            control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
        } else {
            let mut request = [0; 22];
            request[..4].copy_from_slice(&[5, 3, 0, 4]);
            control.write_all(&request)?;
        }
        let bound = proxy.read_connect_response(&mut control)?;
        let port = bound.port();
        // Do not let a proxy redirect the client's UDP payload to another host.
        let same_host = match bound {
            TargetAddr::Ip(addr) => {
                addr.ip().is_unspecified() || addr.ip().to_canonical() == peer.ip().to_canonical()
            }
            TargetAddr::Domain(name, _) => {
                name.eq_ignore_ascii_case(&proxy.server)
                    || socket::resolve_host(&name, port, TIMEOUT)?
                        .iter()
                        .any(|a| a.ip().to_canonical() == peer.ip().to_canonical())
            }
        };
        if port == 0 || !same_host {
            return Err(Error::protocol(
                "SOCKS5 UDP relay must be on the control peer",
            ));
        }
        let socket = socket::udp_bind_for(([0; 4], 0).into(), POLL, Some(peer.ip()))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        socket.connect(SocketAddr::new(peer.ip(), port))?;
        control.set_nonblocking(true)?;
        Ok(Self { control, socket })
    }

    fn active(&self) -> bool {
        matches!(self.control.peek(&mut [0]), Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted))
    }

    fn send(&self, packet: &[u8]) -> Result<()> {
        if !self.active() {
            return Err(Error::network("SOCKS5 UDP association closed"));
        }
        datagram::send(&self.socket, packet)
    }

    fn receive(
        &self,
        target: &TargetAddr,
        timeout: Duration,
    ) -> Result<Option<(TargetAddr, datagram::Datagram, usize)>> {
        let packet = match datagram::recv(&self.socket, timeout) {
            Ok(packet) => packet,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let [0, 0, 0, kind, mut_bytes @ ..] = &*packet else {
            return Ok(None);
        };
        let mut bytes = mut_bytes;
        let Ok(source) = Socks5Outbound::read_address(*kind, &mut bytes) else {
            return Ok(None);
        };
        if !matches_source(target, &source) || bytes.len() > source.udp_payload_limit() {
            return Ok(None);
        }
        let offset = packet.len() - bytes.len();
        Ok(Some((source, packet, offset)))
    }
}

pub(super) struct Session {
    relay: Association,
    sink: SessionSink,
    target: TargetAddr,
    last: Mutex<Instant>,
}

impl Session {
    fn pump(self: Arc<Self>) {
        while self.sink.active() && self.relay.active() && self.last.lock().elapsed() < IDLE {
            let (source, packet, offset) = match self.relay.receive(&self.target, POLL) {
                Ok(Some(reply)) => reply,
                Ok(None) => continue,
                Err(_) => break,
            };
            // A datagram can wake the reader after the TCP association ended.
            if !self.relay.active() {
                break;
            }
            let Some(sink) = self.sink.upgrade() else {
                break;
            };
            *self.last.lock() = Instant::now();
            sink.deliver(sink.reply_source(&self.target, &source), &packet[offset..]);
        }
    }
}

impl Socks5Outbound {
    fn packet(target: &TargetAddr, data: &[u8]) -> Result<datagram::Frame> {
        validate(target, data.len())?;
        let address = AddressRef::from(target);
        let size = 3 + address.serialized_len() + data.len();
        if size > datagram::MAX_PAYLOAD {
            return Err(Error::protocol(
                "Invalid SOCKS5 UDP destination or datagram size",
            ));
        }
        let mut packet = datagram::Frame::with_capacity(size);
        packet.extend_from_slice(&[0; 3]);
        address
            .write_to_vec(&mut packet)
            .map_err(|_| Error::protocol("Invalid SOCKS5 UDP destination"))?;
        packet.extend_from_slice(data);
        Ok(packet)
    }

    pub(super) fn submit_udp(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        let sessions = self
            .sessions
            .as_ref()
            .ok_or_else(|| Error::config("SOCKS5 UDP disabled"))?;
        let packet = Self::packet(target, data)?;
        let session = sessions.get_or_open(sink, target, "corduit-socks5-udp", |sink| {
            Ok((
                Session {
                    relay: Association::open(self)?,
                    sink,
                    target: target.clone(),
                    last: Mutex::new(Instant::now()),
                },
                Session::pump,
            ))
        })?;
        if !session.sink.active() {
            return Err(Error::network("Stale SOCKS5 UDP association"));
        }
        session.relay.send(&packet)?;
        drop(packet);
        *session.last.lock() = Instant::now();
        Ok(())
    }

    pub(super) fn exchange_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if self.sessions.is_none() {
            return Err(Error::config("SOCKS5 UDP disabled"));
        }
        let packet = Self::packet(target, data)?;
        let relay = Association::open(self)?;
        relay.send(&packet)?;
        drop(packet);
        let start = Instant::now();
        while start.elapsed() < TIMEOUT && relay.active() {
            let remaining = TIMEOUT.saturating_sub(start.elapsed());
            if let Some((_, packet, offset)) = relay.receive(target, POLL.min(remaining))?
                && relay.active()
            {
                return Ok(packet[offset..].to_vec());
            }
        }
        Err(Error::network(
            "SOCKS5 UDP timeout or control channel closed",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::outbound::OutboundProxy;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn packet_size_depends_on_the_relay_family_after_framing() {
        let dst = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
        let max = 65_527 - 3 - 19;
        let packet = Socks5Outbound::packet(&dst, &vec![0; max]).unwrap();
        assert_eq!(packet.len(), 65_527);
        assert!(Socks5Outbound::packet(&dst, &vec![0; max + 1]).is_err());
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(peer.local_addr().unwrap()).unwrap();
        assert!(matches!(
            datagram::send(&socket, &packet),
            Err(Error::Protocol { .. })
        ));
    }

    #[test]
    fn same_port_ipv6_replies_stay_with_their_destination_and_control_channel() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        control.set_nonblocking(true).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.connect(sender.local_addr().unwrap()).unwrap();
        sender.connect(socket.local_addr().unwrap()).unwrap();
        let relay = Association { socket, control };
        let target = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
        let other = TargetAddr::Ip("[2001:db8::2]:53".parse().unwrap());
        sender
            .send(&Socks5Outbound::packet(&other, b"other").unwrap())
            .unwrap();
        assert!(relay.receive(&target, TIMEOUT).unwrap().is_none());
        sender
            .send(&Socks5Outbound::packet(&target, b"answer").unwrap())
            .unwrap();
        let (source, packet, offset) = relay.receive(&target, TIMEOUT).unwrap().unwrap();
        assert_eq!(source, target);
        assert_eq!(&packet[offset..], b"answer");
        sender
            .send(&Socks5Outbound::packet(&target, b"").unwrap())
            .unwrap();
        let (_, empty, start) = relay.receive(&target, TIMEOUT).unwrap().unwrap();
        assert_eq!(empty.len(), start);
        assert_eq!(&packet[offset..], b"answer");
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        while relay.active() && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(relay.send(b"late").is_err());
    }

    #[test]
    fn authenticated_udp_association_reuses_control_and_delivers_multiple_replies() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let worker = std::thread::spawn(move || {
            let (mut control, _) = server.accept().unwrap();
            control.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut greeting = [0; 3];
            control.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            control.write_all(&[5, 2]).unwrap();
            let mut auth = [0; 5];
            control.read_exact(&mut auth).unwrap();
            assert_eq!(auth, [1, 1, b'u', 1, b'p']);
            control.write_all(&[1, 0]).unwrap();
            let mut request = [0; 10];
            control.read_exact(&mut request).unwrap();
            assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_read_timeout(Some(TIMEOUT)).unwrap();
            let [hi, lo] = udp.local_addr().unwrap().port().to_be_bytes();
            control
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])
                .unwrap();
            let mut packet = [0; 128];
            for seq in [1, 2] {
                let (n, peer) = udp.recv_from(&mut packet).unwrap();
                assert_eq!(&packet[..n], &[0, 0, 0, 3, 3, b'd', b'n', b's', 0, 53, seq]);
                udp.send_to(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53, 99], peer)
                    .unwrap();
                udp.send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 54, 99], peer)
                    .unwrap();
                for reply in [seq, seq + 10] {
                    udp.send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 53, reply], peer)
                        .unwrap();
                }
            }
            assert_eq!(control.read(&mut greeting).unwrap(), 0);
        });
        let text = format!(
            "proxies: [{{name: upstream, type: socks5, server: 127.0.0.1, port: {port}, username: u, password: p, udp: true}}]\nrules: ['MATCH,upstream']"
        );
        let profile = crate::engine::Config::import_yaml(&text).unwrap();
        let config = profile
            .config
            .outbounds
            .into_iter()
            .find(|o| o.tag == "upstream")
            .unwrap();
        let proxy = Socks5Outbound::new(config).unwrap();
        let dst = TargetAddr::Domain("dns".into(), 53);
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = UdpReplySink::with_source_preference(
            Default::default(),
            crate::engine::outbound::ReplyAddress::RequireIp,
            move |source, bytes| {
                tx.send((source.clone(), bytes.to_vec())).unwrap();
            },
        );
        for seq in [1, 2] {
            proxy.udp_submit(&dst, &[seq], &sink).unwrap();
            for expected in [seq, seq + 10] {
                let (source, bytes) = rx.recv_timeout(TIMEOUT).unwrap();
                assert_eq!(source, TargetAddr::Ip("127.0.0.1:53".parse().unwrap()));
                assert_eq!(bytes, [expected]);
            }
        }
        drop(sink);
        worker.join().unwrap();
    }
}
