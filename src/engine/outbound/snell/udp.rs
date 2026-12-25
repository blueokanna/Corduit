//! A Snell UDP association uses one TCP connection, with one datagram per record.

use super::{
    Arc, COMMAND_UDP, Duration, Error, Instant, MAX_PAYLOAD_LEN, Result, Shutdown, SnellOutbound,
    SnellStream, SyncStream, TargetAddr, UdpReplySink, Write, encode_request,
};
use crate::engine::outbound::udp_sessions::SessionSink;
use parking_lot::Mutex;
use std::io::ErrorKind;
use std::net::IpAddr;

const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(500);
const IDLE: Duration = Duration::from_secs(90);

fn packet(target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
    encode_packet(target, data, MAX_PAYLOAD_LEN)
}

fn encode_packet(target: &TargetAddr, data: &[u8], limit: usize) -> Result<Vec<u8>> {
    crate::engine::outbound::udp_sessions::validate(target, data.len())?;
    let header = match target {
        TargetAddr::Domain(host, _) => 4 + host.len(),
        TargetAddr::Ip(addr) if addr.ip().to_canonical().is_ipv4() => 9,
        TargetAddr::Ip(_) => 21,
    };
    if data.len() > limit - header {
        return Err(Error::protocol(
            "Snell UDP datagram too large for one record",
        ));
    }
    let mut out = Vec::with_capacity(header + data.len());
    out.push(1); // UDP forward
    match target {
        TargetAddr::Domain(host, _) => {
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
        TargetAddr::Ip(addr) => match addr.ip().to_canonical() {
            IpAddr::V4(ip) => {
                out.extend_from_slice(&[0, 4]);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.extend_from_slice(&[0, 6]);
                out.extend_from_slice(&ip.octets());
            }
        },
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    debug_assert_eq!(out.len(), header);
    out.extend_from_slice(data);
    Ok(out)
}

// Replies carry only the literal source address and port, without a command.
fn payload<'a>(target: &TargetAddr, bytes: &'a [u8]) -> Result<Option<(TargetAddr, &'a [u8])>> {
    let (ip, rest) = match bytes.split_first() {
        Some((4, rest)) => rest
            .split_first_chunk::<4>()
            .map(|(octets, rest)| (IpAddr::from(*octets), rest)),
        Some((6, rest)) => rest
            .split_first_chunk::<16>()
            .map(|(octets, rest)| (IpAddr::from(*octets), rest)),
        _ => None,
    }
    .ok_or_else(|| Error::protocol("Invalid Snell UDP source address"))?;
    let (port, data) = rest
        .split_first_chunk::<2>()
        .ok_or_else(|| Error::protocol("Truncated Snell UDP port"))?;
    let source = TargetAddr::Ip((ip.to_canonical(), u16::from_be_bytes(*port)).into());
    Ok(
        crate::engine::outbound::udp_sessions::matches_source(target, &source)
            .then_some((source, data)),
    )
}

fn next_packet<'a>(
    stream: &'a mut SnellStream,
    target: &TargetAddr,
) -> Result<Option<(TargetAddr, &'a [u8])>> {
    let bytes = stream
        .record()?
        .ok_or_else(|| Error::network("Snell UDP tunnel closed"))?;
    payload(target, bytes)
}

pub(super) struct Session {
    writer: Mutex<Option<SnellStream>>,
    sink: SessionSink,
    target: TargetAddr,
    last: Mutex<Instant>,
}

impl Session {
    fn send(&self, packet: &[u8]) -> Result<()> {
        let mut writer = self.writer.lock();
        let stream = writer
            .as_mut()
            .filter(|_| self.sink.active())
            .ok_or_else(|| Error::network("Closed Snell UDP association"))?;
        if let Err(e) = stream.write_all(packet) {
            // A partial write consumes a nonce. The tunnel is no longer usable.
            let _ = stream.shutdown(Shutdown::Both);
            writer.take();
            return Err(e.into());
        }
        *self.last.lock() = Instant::now();
        Ok(())
    }

    fn pump(&self, mut reader: SnellStream) -> Result<()> {
        if reader.version() == 3 {
            reader.read_reply(false)?;
        }
        reader.set_read_timeout(Some(POLL))?;
        while self.sink.active() && self.last.lock().elapsed() < IDLE {
            let (source, data) = match next_packet(&mut reader, &self.target) {
                Ok(Some(data)) => data,
                Ok(None) => continue,
                Err(Error::Io(e))
                    if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let Some(sink) = self.sink.upgrade() else {
                break;
            };
            *self.last.lock() = Instant::now();
            sink.deliver(sink.reply_source(&self.target, &source), data);
        }
        Ok(())
    }
}

impl SnellOutbound {
    fn udp_tunnel(&self, timeout: Duration) -> Result<(SnellStream, SnellStream)> {
        let deadline = Instant::now() + timeout;
        let tcp = self.dial(timeout)?;
        // The two obfs directions have independent preambles. Only the writer
        // emits a client hello and only the reader consumes the server hello.
        let mut reader = self.transport(tcp.try_clone()?, deadline)?;
        let mut writer = self.transport(tcp, deadline)?;
        writer.use_datagram_records();
        writer.write_request(&encode_request(
            COMMAND_UDP,
            &self.settings.client_id,
            None,
        )?)?;
        if self.settings.version >= 4 {
            reader.read_reply(false)?;
        }
        Ok((reader, writer))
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
            .ok_or_else(|| Error::config("Snell UDP disabled"))?;
        let packet = self.encode_udp_packet(target, data)?;
        let session = sessions.get_or_open(sink, target, "corduit-snell-udp", |sink| {
            let (reader, writer) = self.udp_tunnel(TIMEOUT)?;
            writer.set_write_timeout(Some(TIMEOUT))?;
            let session = Session {
                writer: Mutex::new(Some(writer)),
                sink,
                target: target.clone(),
                last: Mutex::new(Instant::now()),
            };
            Ok((session, move |session: Arc<Session>| {
                if let Err(e) = session.pump(reader) {
                    tracing::debug!("Snell UDP association ended: {e}");
                }
                session.writer.lock().take();
            }))
        })?;
        session.send(&packet)
    }

    pub(super) fn exchange_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if self.sessions.is_none() {
            return Err(Error::config("Snell UDP disabled"));
        }
        let packet = self.encode_udp_packet(target, data)?;
        let (mut reader, mut writer) = self.udp_tunnel(TIMEOUT)?;
        writer.write_all(&packet)?;
        if self.settings.version == 3 {
            reader.read_reply(false)?;
        }
        loop {
            if let Some((_, data)) = next_packet(&mut reader, target)? {
                return Ok(data.to_vec());
            }
        }
    }

    fn encode_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if self.v6.is_some() {
            encode_packet(target, data, crate::protocol::snell_v6::MAX_PAYLOAD)
        } else {
            packet(target, data)
        }
    }
}

#[cfg(test)]
mod tests;
