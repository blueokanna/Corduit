//! UDP ASSOCIATE packets are a byte stream across Mieru segment boundaries.
use super::{MieruOutbound, Tunnel, append_target, wire};
use crate::common::CancellationToken;
use crate::common::stream::SyncStream;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::udp_sessions::{SessionSink, UdpSessions, matches_source, validate};
use crate::engine::outbound::{TargetAddr, UdpReplySink};
use crate::protocol::Address;
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(500);
const IDLE: Duration = Duration::from_secs(90);
const ASSOCIATE: &[u8] = &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

fn packet(target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
    validate(target, data.len())?;
    let mut buf = vec![0; 6];
    append_target(&mut buf, target)?;
    // Only the SOCKS packet counts toward the u16 length. The two markers
    // and length itself may extend the stream frame past 65535 bytes.
    if data.len() > u16::MAX as usize - (buf.len() - 3) {
        return Err(Error::protocol("Mieru UDP datagram too large"));
    }
    let size = (buf.len() - 3 + data.len()) as u16;
    buf[1..3].copy_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(data);
    buf.push(0xff);
    Ok(buf)
}

fn reply(input: &mut impl Read, target: &TargetAddr) -> Result<(TargetAddr, Vec<u8>)> {
    let mut header = [0; 3];
    input.read_exact(&mut header)?;
    let size = u16::from_be_bytes([header[1], header[2]]) as usize;
    if header[0] != 0 || size < 8 {
        return Err(Error::protocol("Invalid Mieru UDP header"));
    }
    let mut buf = vec![0; size + 1];
    input.read_exact(&mut buf)?;
    if buf.pop() != Some(0xff) || buf[..3] != [0, 0, 0] {
        return Err(Error::protocol("Invalid or fragmented Mieru UDP packet"));
    }
    let (address, used) =
        Address::read_from(&buf[3..]).map_err(|e| Error::protocol(e.to_string()))?;
    let source = TargetAddr::from(address);
    if !matches_source(target, &source) || buf.len() - (3 + used) > source.udp_payload_limit() {
        return Err(Error::protocol("Unexpected Mieru UDP reply source or size"));
    }
    buf.drain(..3 + used);
    Ok((source, buf))
}

pub(super) struct Client(UdpSessions<Session>);

impl Client {
    pub(super) fn new() -> Self {
        Self(UdpSessions::new())
    }

    pub(super) fn disconnect(&self) {
        self.0.disconnect();
    }

    pub(super) fn exchange(
        &self,
        proxy: &MieruOutbound,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let packet = packet(target, data)?;
        let mut tunnel = proxy.open(
            ASSOCIATE,
            Instant::now() + TIMEOUT,
            &CancellationToken::new(),
        )?;
        tunnel.write_all(&packet)?;
        let (_, answer) = reply(&mut tunnel, target)?;
        let _ = tunnel.finish_write();
        Ok(answer)
    }

    pub(super) fn submit(
        &self,
        proxy: &MieruOutbound,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        let packet = packet(target, data)?;
        let session = self
            .0
            .get_or_open(sink, target, "corduit-mieru-udp", |sink| {
                let Tunnel {
                    socket,
                    sender,
                    receiver,
                    ..
                } = proxy.open(
                    ASSOCIATE,
                    Instant::now() + TIMEOUT,
                    &CancellationToken::new(),
                )?;
                socket.set_read_timeout(Some(POLL))?;
                socket.set_write_timeout(Some(TIMEOUT))?;
                let session = Session {
                    socket,
                    sender: Mutex::new(sender),
                    target: target.clone(),
                    sink,
                    last: Mutex::new(Instant::now()),
                };
                Ok((session, move |session: Arc<Session>| session.pump(receiver)))
            })?;
        session.send(&packet)
    }
}

struct Session {
    socket: TcpStream,
    sender: Mutex<wire::Sender>,
    target: TargetAddr,
    sink: SessionSink,
    last: Mutex<Instant>,
}

impl Session {
    fn active(&self) -> bool {
        self.sink.active() && self.last.lock().elapsed() < IDLE
    }

    fn send(&self, mut bytes: &[u8]) -> Result<()> {
        // All fragments of one datagram must stay together across concurrent submits.
        let mut tx = self.sender.lock();
        if !self.active() {
            return Err(Error::network("Mieru UDP association closed"));
        }
        while !bytes.is_empty() {
            match tx.write(&mut &self.socket, bytes) {
                Ok(n) => bytes = &bytes[n..],
                Err(e) => {
                    let _ = self.socket.shutdown(Shutdown::Both);
                    return Err(e.into());
                }
            }
        }
        *self.last.lock() = Instant::now();
        Ok(())
    }

    fn pump(&self, receiver: wire::Receiver) {
        let mut reader = Replies {
            session: self,
            receiver,
        };
        while self.active() {
            let Ok((source, data)) = reply(&mut reader, &self.target) else {
                break;
            };
            if !self.active() {
                break;
            }
            let Some(sink) = self.sink.upgrade() else {
                break;
            };
            *self.last.lock() = Instant::now();
            sink.deliver(sink.reply_source(&self.target, &source), &data);
        }
        let _ = self
            .sender
            .lock()
            .close(&mut &self.socket, reader.receiver.close_requested());
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

struct Replies<'a> {
    session: &'a Session,
    receiver: wire::Receiver,
}

impl Read for Replies<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.session.active() {
            match self.receiver.read(&mut &self.session.socket, buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_limits_include_socks_header_but_exclude_outer_markers() {
        for (target, max) in [
            (TargetAddr::Ip("127.0.0.1:53".parse().unwrap()), 65_507),
            (TargetAddr::Ip("[::1]:53".parse().unwrap()), 65_513),
            (TargetAddr::Domain("x".repeat(255), 53), 65_273),
        ] {
            let data = vec![42; max + 1];
            assert!(packet(&target, &data).is_err());
            let frame = packet(&target, &data[..max]).unwrap();
            let (source, payload) = reply(&mut &frame[..], &target).unwrap();
            assert_eq!(source, target);
            assert_eq!(payload, data[..max]);
        }
        assert!(packet(&TargetAddr::Domain("x".repeat(256), 53), b"").is_err());
    }

    #[test]
    fn udp_preserves_boundaries_and_rejects_fragmentation_and_wrong_sources() {
        let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
        let first = packet(&target, b"hi").unwrap();
        assert_eq!(
            first,
            [0, 0, 12, 0, 0, 0, 1, 127, 0, 0, 1, 0, 53, b'h', b'i', 255]
        );
        let both = [first.clone(), packet(&target, b"").unwrap()].concat();
        let mut input = &both[..];
        assert_eq!(reply(&mut input, &target).unwrap().1, b"hi");
        assert!(reply(&mut input, &target).unwrap().1.is_empty());
        for index in [0, 2, 3, 5, 10, 12, 15] {
            let mut bad = first.clone();
            bad[index] ^= 1;
            assert!(reply(&mut &bad[..], &target).is_err(), "index {index}");
        }
    }
}
