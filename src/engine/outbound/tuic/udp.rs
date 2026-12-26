use super::{
    ClientConnection, Error, MAX_ADDRESS, MAX_TUIC_DATAGRAM, Packet, QuicRecvStream,
    QuicSendStream, Result, TUIC_CMD_DISSOCIATE, TUIC_CMD_PACKET, TargetAddr, TuicConnection,
    UdpRelay, UdpRelayMode, V4, V5, build_udp_message, encode_address_bytes, parse_address,
    parse_udp_packet, validate_udp,
};
use crate::engine::outbound::quic_relay::{Associations, remaining};
use crate::protocol::quic::ReceivedDatagram;
use bytes::{Buf, BufMut};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const V4_HEADER: usize = 8;
const MAX_STREAM: usize = 10 + MAX_ADDRESS + 65_527;
const MAX_PENDING: usize = 64;
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn check_v4_native(address_len: usize, payload_len: usize) -> Result<()> {
    if V4_HEADER + address_len + payload_len > MAX_TUIC_DATAGRAM {
        return Err(Error::protocol(
            "TUIC v4 native packet exceeds datagram limit, use udp-relay-mode quic",
        ));
    }
    Ok(())
}

fn encode_v4(id: u32, addr: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let size =
        u16::try_from(data.len()).map_err(|_| Error::protocol("Oversized TUIC v4 packet"))?;
    let mut buf = Vec::with_capacity(V4_HEADER + addr.len() + data.len());
    buf.extend_from_slice(&[V4, TUIC_CMD_PACKET]);
    buf.put_u32(id);
    buf.put_u16(size);
    buf.extend_from_slice(addr);
    buf.extend_from_slice(data);
    Ok(buf)
}

fn decode_v4(mut buf: &[u8]) -> Result<Packet<'_>> {
    if buf.len() < V4_HEADER || buf.get_u8() != V4 || buf.get_u8() != TUIC_CMD_PACKET {
        return Err(Error::protocol("Invalid TUIC v4 packet header"));
    }
    let assoc_id = buf.get_u32();
    let size = usize::from(buf.get_u16());
    let (source, payload) = parse_address(buf)?;
    if payload.len() != size {
        return Err(Error::protocol("Invalid TUIC v4 packet size"));
    }
    validate_udp(&source, payload)?;
    Ok(Packet {
        assoc_id,
        packet_id: 0,
        frag_total: 1,
        frag_id: 0,
        target: Some(source),
        payload,
    })
}

fn dissociate(version: u8, id: u32) -> Vec<u8> {
    let mut message = vec![version, TUIC_CMD_DISSOCIATE];
    if version == V4 {
        message.put_u32(id);
    } else {
        message.put_u16(id as u16);
    }
    message
}

struct Incoming {
    stream: QuicRecvStream,
    buffer: Vec<u8>,
    end: Instant,
}

#[derive(Default)]
pub(super) struct Reader(Vec<Incoming>);

impl Reader {
    // A stalled stream must not prevent replies on another stream. Limit both
    // the number and lifetime of partially received packets, and require FIN.
    fn poll(&mut self, conn: &ClientConnection) -> Result<Option<ReceivedDatagram>> {
        while self.0.len() < MAX_PENDING {
            let Some(stream) = conn
                .try_accept_uni()
                .map_err(|e| Error::network(format!("TUIC UDP accept: {e}")))?
            else {
                break;
            };
            self.0.push(Incoming {
                stream,
                buffer: Vec::new(),
                end: Instant::now() + STREAM_TIMEOUT,
            });
        }
        let mut index = 0;
        while index < self.0.len() {
            let pending = &mut self.0[index];
            loop {
                if Instant::now() >= pending.end {
                    self.0.swap_remove(index);
                    break;
                }
                // At the size limit only FIN is valid. Read at most one extra
                // byte to distinguish an oversized stream from an exact fit.
                let room = (MAX_STREAM + 1 - pending.buffer.len()).min(4096);
                match pending.stream.try_read_buf(&mut pending.buffer, room) {
                    Ok(None) => {
                        index += 1;
                        break;
                    }
                    Ok(Some(0)) => return Ok(Some(self.0.swap_remove(index).buffer.into())),
                    Ok(Some(_)) if pending.buffer.len() <= MAX_STREAM => continue,
                    _ => {
                        self.0.swap_remove(index);
                        break;
                    }
                }
            }
        }
        Ok(None)
    }
}

impl UdpRelay for TuicConnection {
    type Reader = Reader;

    fn associations(&self) -> &Associations {
        &self.udp
    }

    fn wait_input(&self, timeout: Duration) {
        self.connection.input_ready().wait(timeout);
    }

    fn is_alive(&self) -> bool {
        !self.is_closed()
    }

    fn open_udp(
        &self,
        _: &TargetAddr,
        _: Instant,
    ) -> Result<(u32, Option<(QuicSendStream, QuicRecvStream)>)> {
        if self.udp_relay_mode == UdpRelayMode::Native && !self.connection.supports_datagrams() {
            return Err(Error::protocol("TUIC peer did not negotiate QUIC DATAGRAM"));
        }
        let max = if self.version == V4 {
            u32::MAX
        } else {
            u32::from(u16::MAX)
        };
        Ok((self.udp.allocate_id(max)?, None))
    }

    fn dissociate(&self, id: u32, end: Instant) {
        if let Ok(stream) = self.connection.open_uni_until(Some(end)) {
            let _ = stream.send_final(&dissociate(self.version, id), end);
        }
    }

    fn send_udp_until(
        &self,
        id: u32,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<()> {
        let mut storage = [0; MAX_ADDRESS];
        let addr = encode_address_bytes(target, &mut storage)?;
        let native = self.udp_relay_mode == UdpRelayMode::Native;
        let emit = |message| {
            remaining(end)?;
            if native {
                self.connection
                    .send_datagram(message)
                    .map_err(|e| Error::network(format!("TUIC UDP datagram: {e}")))
            } else {
                self.connection
                    .open_uni_until(Some(end))
                    .map_err(|e| Error::network(format!("TUIC UDP stream: {e}")))?
                    .send_final(&message, end)
                    .map_err(|e| Error::network(format!("TUIC UDP send: {e}")))
            }
        };
        if self.version == V4 {
            return emit(encode_v4(id, addr, data)?);
        }
        let packet = self.next_packet.fetch_add(1, Ordering::Relaxed);
        let chunk = MAX_TUIC_DATAGRAM - 10 - addr.len();
        if !native || data.len() <= chunk {
            return emit(build_udp_message(id as u16, packet, 1, 0, addr, data)?);
        }
        let count = data.len().div_ceil(chunk) as u8;
        for (index, part) in data.chunks(chunk).enumerate() {
            emit(build_udp_message(
                id as u16,
                packet,
                count,
                index as u8,
                addr,
                part,
            )?)?;
        }
        Ok(())
    }

    fn poll(&self, reader: &mut Reader) -> Result<Option<ReceivedDatagram>> {
        match self.udp_relay_mode {
            UdpRelayMode::Native => self
                .connection
                .try_datagram()
                .map_err(|e| Error::network(format!("TUIC UDP receive: {e}"))),
            UdpRelayMode::Quic => reader.poll(&self.connection),
        }
    }

    fn parse<'a>(&self, frame: &'a [u8]) -> Result<Packet<'a>> {
        match self.version {
            V4 => decode_v4(frame),
            V5 => parse_udp_packet(frame),
            _ => Err(Error::protocol("Invalid TUIC version")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_packet_and_dissociate_use_all_four_id_bytes() {
        let target = TargetAddr::Domain("a.b".into(), 443);
        let mut storage = [0; MAX_ADDRESS];
        let addr = encode_address_bytes(&target, &mut storage).unwrap();
        let frame = encode_v4(0x12345678, addr, b"hi").unwrap();
        assert_eq!(
            frame,
            [
                4, 2, 0x12, 0x34, 0x56, 0x78, 0, 2, 0, 3, b'a', b'.', b'b', 1, 187, b'h', b'i'
            ]
        );
        assert_eq!(dissociate(V4, 0x12345678), [4, 3, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(dissociate(V5, 0x5678), [5, 3, 0x56, 0x78]);
        let packet = decode_v4(&frame).unwrap();
        assert_eq!(packet.assoc_id, 0x12345678);
        assert_eq!(packet.target, Some(target));
        assert_eq!(packet.payload, b"hi");
        assert!(std::ptr::eq(
            packet.payload,
            &frame[V4_HEADER + addr.len()..]
        ));
        for end in 0..frame.len() {
            assert!(decode_v4(&frame[..end]).is_err());
        }
        for (offset, invalid) in [(0, 5), (1, 3), (7, 1), (8, 255)] {
            let mut bad = frame.clone();
            bad[offset] = invalid;
            assert!(decode_v4(&bad).is_err());
        }
        assert!(parse_udp_packet(&frame).is_err());
        assert!(decode_v4(&build_udp_message(1, 1, 1, 0, addr, b"hi").unwrap()).is_err());
        let budget = MAX_TUIC_DATAGRAM - V4_HEADER - addr.len();
        check_v4_native(addr.len(), budget).unwrap();
        assert!(check_v4_native(addr.len(), budget + 1).is_err());
        assert!(encode_v4(1, addr, &vec![0; 65_536]).is_err());
    }
}
