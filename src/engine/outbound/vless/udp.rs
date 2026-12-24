use super::{Error, Result, TargetAddr, VlessCommand, VlessFlow, VlessOutbound, VlessStream};
#[cfg(any(unix, windows))]
mod pool;
use crate::common::stream::SyncStream;
use crate::engine::outbound::UdpReplySink;
use crate::engine::outbound::packet_encoding::{Encoding, Frame};
use crate::engine::outbound::udp_sessions::{SessionSink, validate};
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(90);
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Association {
    stream: Mutex<State>,
    sink: SessionSink,
    target: TargetAddr,
    encoding: Encoding,
    #[cfg(any(unix, windows))]
    notification: pool::Notification,
}

struct State {
    io: VlessStream,
    last_active: Instant,
    closed: bool,
    send: Vec<u8>,
    first: bool,
}

impl VlessOutbound {
    fn check_datagram(&self, target: &TargetAddr, data: &[u8]) -> Result<()> {
        if !self.udp_enabled {
            return Err(Error::config("VLESS UDP is disabled"));
        }
        if self.flow == VlessFlow::XtlsRprxVision && target.port() == 443 {
            return Err(Error::protocol("VLESS Vision rejects UDP/443"));
        }
        validate(target, data.len())?;
        if self.udp_encoding.packet_overhead(target)? + data.len() > u16::MAX as usize {
            return Err(Error::protocol("VLESS UDP frame too large"));
        }
        Ok(())
    }

    fn open_datagram_stream(
        &self,
        transport: VlessStream,
        target: &TargetAddr,
    ) -> Result<VlessStream> {
        let command = if self.udp_encoding == Encoding::Xudp {
            VlessCommand::Mux
        } else {
            VlessCommand::Udp
        };
        self.handshake(transport, &self.udp_encoding.destination(target), command)
    }

    fn encode(
        &self,
        send: &mut Vec<u8>,
        target: &TargetAddr,
        data: &[u8],
        first: bool,
    ) -> Result<()> {
        self.udp_encoding.encode_stream(send, target, data, first)
    }

    pub(super) fn exchange_datagram(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.check_datagram(target, data)?;
        let mut packet = Vec::new();
        self.encode(&mut packet, target, data, true)?;
        let transport = self.connect_transport(FRAME_TIMEOUT)?;
        let mut stream = self.open_datagram_stream(transport, target)?;
        stream.write_all(&packet)?;
        stream.flush()?;
        Frame::new()
            .receive(
                &mut stream,
                self.udp_encoding,
                target,
                Instant::now() + FRAME_TIMEOUT,
            )
            .map_err(|e| Error::network(format!("Failed to receive VLESS UDP response: {e}")))
    }

    pub(super) fn submit_datagram(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        self.check_datagram(target, data)?;
        if self.udp_encoding == Encoding::Plain {
            sink.check_unaddressed(target)?;
        }
        let open = |sink| {
            let transport = self.connect_transport(FRAME_TIMEOUT)?;
            #[cfg(any(unix, windows))]
            let source = transport
                .poll_source()
                .ok_or_else(|| Error::network("VLESS transport has no polling socket"))?;
            let io = self.open_datagram_stream(transport, target)?;
            #[cfg(any(unix, windows))]
            io.set_read_timeout(Some(Duration::from_millis(2)))?;
            #[cfg(not(any(unix, windows)))]
            io.set_read_timeout(Some(crate::common::stream::RELAY_READ_POLL))?;
            let state = State {
                io,
                last_active: Instant::now(),
                closed: false,
                send: Vec::new(),
                first: true,
            };
            let session = Association {
                stream: Mutex::new(state),
                sink,
                target: target.clone(),
                encoding: self.udp_encoding,
                #[cfg(any(unix, windows))]
                notification: pool::Notification::default(),
            };
            #[cfg(any(unix, windows))]
            return Ok((session, source));
            #[cfg(not(any(unix, windows)))]
            Ok((session, Association::receive))
        };
        #[cfg(any(unix, windows))]
        let session = self
            .sessions
            .get_or_schedule(sink, target, open, pool::schedule)?;
        #[cfg(not(any(unix, windows)))]
        let session = self
            .sessions
            .get_or_open(sink, target, "corduit-vless-udp", open)?;
        let mut state = session.stream.lock();
        if state.closed || !session.sink.active() {
            return Err(Error::network("VLESS UDP association closed"));
        }
        let State {
            io, send, first, ..
        } = &mut *state;
        let result = self.encode(send, target, data, *first).and_then(|_| {
            io.write_all(send)?;
            io.flush()?;
            *first = false;
            Ok(())
        });
        state.closed = result.is_err();
        state.last_active = Instant::now();
        drop(state);
        // An HTTP/2 upload may already have consumed response frames while
        // waiting for credit, leaving no further socket readiness event.
        #[cfg(any(unix, windows))]
        session
            .notification
            .wake(result.is_err() || matches!(self.transport, super::Transport::Http2(_)));
        result
    }
}

enum Progress {
    More,
    Pending,
    Closed,
}

impl Frame {
    fn receive(
        mut self,
        reader: &mut dyn Read,
        encoding: Encoding,
        target: &TargetAddr,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        while Instant::now() < deadline {
            match self.advance(reader, encoding, target) {
                Ok(true) => return Ok(self.bytes),
                Ok(false) => (),
                Err(e) => {
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) {
                        return Err(e);
                    }
                }
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    fn step(
        &mut self,
        session: &Association,
        mut state: parking_lot::MutexGuard<'_, State>,
        readable: bool,
    ) -> Progress {
        if state.closed
            || !session.sink.active()
            || state.last_active.elapsed() >= IDLE
            || self.started.is_some_and(|t| t.elapsed() >= FRAME_TIMEOUT)
        {
            state.closed = true;
            return Progress::Closed;
        }
        if !readable {
            return Progress::Pending;
        }
        match self.advance(&mut state.io, session.encoding, &session.target) {
            Ok(false) => return Progress::More,
            Ok(true) => (),
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    || e.get_ref()
                        .is_some_and(|cause| cause.is::<crate::common::stream::ReadBudget>()) =>
            {
                return Progress::More;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                parking_lot::MutexGuard::unlock_fair(state);
                return Progress::Pending;
            }
            _ => {
                state.closed = true;
                return Progress::Closed;
            }
        }
        state.last_active = Instant::now();
        drop(state);
        let Some(sink) = session.sink.upgrade() else {
            return Progress::Closed;
        };
        let source = self.source.as_ref().unwrap_or(&session.target);
        sink.deliver(sink.reply_source(&session.target, source), &self.bytes);
        self.reset();
        Progress::More
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::node;
    use super::*;

    #[test]
    fn udp_frames_are_length_prefixed_and_preserve_boundaries() {
        let plain = node(r#""network":"tcp""#).unwrap();
        let target = TargetAddr::Domain("test".into(), 53);
        let mut buffer = Vec::new();
        plain.encode(&mut buffer, &target, b"hello", true).unwrap();
        assert_eq!(buffer, b"\0\x05hello");
        assert!(plain.check_datagram(&target, &vec![0; 65536]).is_err());
        let max = vec![7; 65_527];
        plain.encode(&mut buffer, &target, &max, false).unwrap();
        let read = |r: &mut dyn Read| {
            Frame::new().receive(r, Encoding::Plain, &target, Instant::now() + FRAME_TIMEOUT)
        };
        assert_eq!(read(&mut buffer.as_slice()).unwrap(), max);
        assert_eq!(
            read(&mut &65_528u16.to_be_bytes()[..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut wire = &b"\0\x02hi\0\0\0\x01!\0\x02?"[..];
        assert_eq!(read(&mut wire).unwrap(), b"hi");
        assert!(read(&mut wire).unwrap().is_empty());
        assert_eq!(read(&mut wire).unwrap(), b"!");
        assert_eq!(
            read(&mut wire).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn xudp_new_keep_and_fragmented_replies_preserve_sources() {
        let mux = node(r#""packet-encoding":"xudp""#).unwrap();
        let mut packet = Vec::new();
        let domain = TargetAddr::Domain("dns".into(), 53);
        mux.encode(&mut packet, &domain, b"a", true).unwrap();
        assert_eq!(packet, b"\0\x0c\0\0\x01\x01\x02\0\x35\x02\x03dns\0\x01a");
        let mut wire = b"\0\x04\0\0\x04\x01\0\x03abc\0\x04\0\0\x02\0".to_vec();
        let sources = [
            domain,
            TargetAddr::Ip("127.0.0.1:53".parse().unwrap()),
            TargetAddr::Ip("[::1]:53".parse().unwrap()),
        ];
        for (i, addr) in sources.iter().enumerate() {
            mux.encode(&mut packet, addr, &[i as u8], false).unwrap();
            assert_eq!(&packet[2..9], &[0, 0, 2, 1, 2, 0, 53]);
            wire.extend_from_slice(&packet);
        }
        wire.extend_from_slice(&[0, 4, 0, 0, 2, 1, 0, 0]);
        let mut frame = Frame::new();
        let mut replies = Vec::new();
        struct Pause;
        impl Read for Pause {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
        for byte in wire {
            let err = frame
                .advance(&mut Pause, Encoding::Xudp, &sources[0])
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            if frame
                .advance(&mut &[byte][..], Encoding::Xudp, &sources[0])
                .unwrap()
            {
                replies.push((frame.source.take(), frame.bytes.clone()));
                frame.reset();
            }
        }
        assert_eq!(replies.len(), 4);
        for (i, source) in sources.into_iter().enumerate() {
            assert_eq!(replies[i], (Some(source), vec![i as u8]));
        }
        assert_eq!(replies[3], (None, vec![]));
    }

    #[test]
    fn packetaddr_checks_ports_mapped_addresses_and_truncated_headers() {
        let node = node(r#""packet-encoding":"packetaddr""#).unwrap();
        let target = TargetAddr::Ip("[::ffff:192.0.2.7]:53".parse().unwrap());
        let mut wire = vec![
            0, 8, 1, 192, 0, 2, 7, 0, 52, 1, 0, 8, 1, 192, 0, 2, 8, 0, 53, 2,
        ];
        let mut reply = Vec::new();
        node.encode(&mut reply, &target, &[3], true).unwrap();
        assert_eq!(reply, [0, 8, 1, 192, 0, 2, 7, 0, 53, 3]);
        wire.extend(reply);
        let read = |bytes: &[u8]| {
            Frame::new().receive(
                &mut &bytes[..],
                Encoding::PacketAddr,
                &target,
                Instant::now() + FRAME_TIMEOUT,
            )
        };
        assert_eq!(read(&wire).unwrap(), [3]);
        assert!(read(&[0, 3, 1, 192, 0]).is_err());
        assert!(
            node.check_datagram(&TargetAddr::Domain("local.invalid".into(), 53), b"dns")
                .is_err()
        );
    }

    #[test]
    fn xudp_skips_foreign_destinations_without_losing_frame_boundaries() {
        let mux = node(r#""packet-encoding":"xudp""#).unwrap();
        let ip = |s: &str| TargetAddr::Ip(s.parse().unwrap());
        let target = ip("[2001:db8::1]:53");
        let mut wire = Vec::new();
        for (addr, payload) in [
            (ip("[2001:db8::2]:53"), &b"foreign"[..]),
            (ip("[2001:db8::1]:54"), b""),
            (target.clone(), b"ok"),
        ] {
            let mut packet = Vec::new();
            mux.encode(&mut packet, &addr, payload, false).unwrap();
            wire.extend(packet);
        }
        let mut input = wire.as_slice();
        assert_eq!(
            Frame::new()
                .receive(
                    &mut input,
                    Encoding::Xudp,
                    &target,
                    Instant::now() + FRAME_TIMEOUT
                )
                .unwrap(),
            b"ok"
        );
        assert!(input.is_empty());
    }

    #[test]
    fn xudp_rejects_malformed_metadata_and_stops_at_session_end() {
        use io::ErrorKind::{ConnectionReset, InvalidData, UnexpectedEof};
        for (mut bytes, expected) in [
            (&[0, 3][..], InvalidData),
            (&[2, 1], InvalidData),
            (&[0, 4, 0, 1, 2, 1], InvalidData),
            (&[0, 4, 0, 0, 1, 1], InvalidData),
            (&[0, 4, 0, 0, 2, 4], InvalidData),
            (&[0, 4, 0, 0, 2, 2], ConnectionReset),
            (&[0, 4, 0, 0, 3, 0], UnexpectedEof),
            (&[0, 5, 0, 0, 2, 1, 1], InvalidData),
            (&[0, 9, 0, 0, 2, 1, 2, 0, 53, 2, 1], InvalidData),
            (&[0, 4, 0, 0, 2, 1, 0, 2, 7], UnexpectedEof),
        ] {
            let err = Frame::new()
                .receive(
                    &mut bytes,
                    Encoding::Xudp,
                    &TargetAddr::Domain("dns".into(), 53),
                    Instant::now() + FRAME_TIMEOUT,
                )
                .unwrap_err();
            assert_eq!(err.kind(), expected, "{bytes:?}");
        }
        let node = node(r#""flow":"xtls-rprx-vision-udp443""#).unwrap();
        assert!(
            node.check_datagram(&TargetAddr::Ip("127.0.0.1:443".parse().unwrap()), b"quic")
                .is_ok()
        );
        assert!(
            node.check_datagram(&TargetAddr::Domain("x".repeat(256), 53), b"")
                .is_err()
        );
    }
}

#[cfg(all(test, any(unix, windows)))]
#[test]
fn shared_reader_drains_bursts_and_releases_a_silent_association() {
    use crate::common::stream::PollSource;
    use crate::engine::outbound::udp_sessions::UdpSessions;
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TargetAddr::Ip(listener.local_addr().unwrap());
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();
    let source = PollSource(Arc::new(client.try_clone().unwrap()));
    let sessions = UdpSessions::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let sink = UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
    let open = |sink| {
        Ok((
            Association {
                stream: Mutex::new(State {
                    io: VlessStream::new(Box::new(client)),
                    last_active: Instant::now(),
                    closed: false,
                    send: Vec::new(),
                    first: true,
                }),
                sink,
                target: target.clone(),
                encoding: Encoding::Plain,
                notification: pool::Notification::default(),
            },
            source,
        ))
    };
    sessions
        .get_or_schedule(&sink, &target, open, pool::schedule)
        .unwrap();
    let mut burst = vec![0, 0, 0, 0];
    for id in 0..40 {
        burst.extend([0, 1, id]);
    }
    peer.write_all(&burst).unwrap();
    let limit = Duration::from_secs(3);
    assert!(rx.recv_timeout(limit).unwrap().is_empty());
    for id in 0..40 {
        assert_eq!(rx.recv_timeout(limit).unwrap(), [id]);
    }
    drop(sink);
    let start = Instant::now();
    while sessions.live() > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sessions.live(), 0);
}

#[cfg(not(any(unix, windows)))]
impl Association {
    fn receive(self: Arc<Self>) {
        let mut frame = Frame::new();
        while !matches!(
            frame.step(&self, self.stream.lock(), true),
            Progress::Closed
        ) {}
    }
}
