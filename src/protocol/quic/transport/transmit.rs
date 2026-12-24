//! STREAM data lives in the send queue until a contiguous ACK releases it.
//! Recovery records absolute offsets so queue growth and wraparound are safe.
use super::{ConnState, Frame, PacketKey, PacketObfs, QuicError, Result};
use std::net::UdpSocket;

/// Keep the provider's ciphertext allocation through the UDP write. Only the
/// header-protection sample needs contiguous storage with the header.
pub(super) struct TxPacket {
    header: Vec<u8>,
    sealed: Vec<u8>,
}

impl TxPacket {
    pub(super) fn protect(
        key: &PacketKey,
        mut header: Vec<u8>,
        pn_offset: usize,
        long: bool,
        sealed: Vec<u8>,
    ) -> Result<Self> {
        // RFC 9001 §5.4.2 samples 16 bytes starting four bytes after the
        // packet-number offset. The provider updates only the header.
        let len = header.len();
        let sample_end = pn_offset + 4 + 16;
        let prefix = sealed
            .get(..sample_end.saturating_sub(len))
            .ok_or_else(|| QuicError::Protocol("short QUIC header sample".into()))?;
        header.extend_from_slice(prefix);
        key.protect_header(&mut header, pn_offset, long)
            .map_err(|e| QuicError::Protocol(e.to_string()))?;
        header.truncate(len);
        Ok(Self { header, sealed })
    }

    pub(super) fn len(&self) -> usize {
        self.header.len() + self.sealed.len()
    }

    pub(super) fn send(
        mut self,
        socket: &UdpSocket,
        obfs: Option<&PacketObfs>,
    ) -> std::io::Result<()> {
        if let Some(obfs) = obfs {
            obfs.encode_in_place(&mut self.header, &mut self.sealed);
        }
        crate::common::datagram::send_prefixed(socket, None, &self.header, &self.sealed)
            .map_err(std::io::Error::other)
    }

    #[cfg(test)]
    pub(super) fn wire(&self) -> Vec<u8> {
        [self.header.as_slice(), &self.sealed].concat()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(super) enum TxFrame {
    Stream {
        stream_id: u64,
        start: u64,
        end: u64,
        fin: bool,
    },
    Other(Frame),
}

impl TxFrame {
    pub(super) fn encode(&self, state: &ConnState, payload: &mut Vec<u8>) -> Result<()> {
        match *self {
            Self::Other(ref frame) => frame.encode(payload),
            Self::Stream {
                stream_id,
                start,
                end,
                fin,
            } => {
                let s = state.streams.get(&stream_id).ok_or(QuicError::Closed)?;
                if start < s.ack_pos || end < start || end - s.ack_pos > s.send_buf.len() as u64 {
                    return Err(QuicError::Protocol("invalid queued STREAM range".into()));
                }
                // Courierust emits the explicit OFFSET and LEN fields. Append
                // the matching bytes straight from the two ring slices.
                Frame::Stream {
                    stream_id,
                    offset: Some(start),
                    length: Some(end - start),
                    data: Vec::new(),
                    fin,
                }
                .encode(payload);
                let left = (start - s.ack_pos) as usize;
                let right = (end - s.ack_pos) as usize;
                let (head, tail) = s.send_buf.as_slices();
                if left < head.len() {
                    payload.extend_from_slice(&head[left..right.min(head.len())]);
                }
                if right > head.len() {
                    payload.extend_from_slice(
                        &tail[left.saturating_sub(head.len())..right - head.len()],
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn probe(&self, state: &ConnState) -> Option<Self> {
        match *self {
            Self::Stream {
                stream_id,
                start,
                end,
                fin,
            } => {
                let s = state.streams.get(&stream_id)?;
                if s.reset_sent.is_some() {
                    return None;
                }
                let fin = fin && !s.fin_acked;
                let Some((start, stop)) = s.acked_ranges.first_missing(start.max(s.ack_pos), end)
                else {
                    return fin.then_some(Self::Stream {
                        stream_id,
                        start: end,
                        end,
                        fin,
                    });
                };
                Some(Self::Stream {
                    stream_id,
                    start,
                    end: stop,
                    fin: fin && stop == end,
                })
            }
            Self::Other(Frame::Datagram { .. }) => None,
            Self::Other(Frame::StopSending { stream_id, .. }) => {
                (!state.streams.get(&stream_id)?.fin_recv).then(|| self.clone())
            }
            Self::Other(Frame::ResetStream { stream_id, .. }) => {
                (!state.streams.get(&stream_id)?.reset_acked).then(|| self.clone())
            }
            _ => Some(self.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::quic::{Salamander, XPlus};
    use courierust::courierust_quic::packet;
    use std::time::Duration;

    #[test]
    fn vectored_packets_keep_the_sealed_allocation_and_match_contiguous_protection() {
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        origin
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(origin.local_addr().unwrap()).unwrap();
        let dcid = b"sampleid";
        let key = PacketKey::initial(dcid, false).unwrap();
        let mut pn = 0;
        for obfs in [
            None,
            Some(PacketObfs::Salamander(Salamander::new(b"test"))),
            Some(PacketObfs::XPlus(XPlus::new(b"test"))),
        ] {
            for width in 1..=4 {
                for size in [4 - width, 32, 1152] {
                    let header = packet::encode_short(dcid, pn, width, false).unwrap();
                    let offset = header.len() - width;
                    let sealed = key.seal(pn, &header, &vec![pn as u8; size]).unwrap();
                    let ptr = sealed.as_ptr();
                    let mut expected = [header.as_slice(), &sealed].concat();
                    key.protect_header(&mut expected, offset, false).unwrap();
                    let packet = TxPacket::protect(&key, header, offset, false, sealed).unwrap();
                    assert_eq!(packet.sealed.as_ptr(), ptr);
                    assert_eq!(packet.len(), expected.len());
                    packet.send(&socket, obfs.as_ref()).unwrap();
                    let mut buf = [0; 1220];
                    let n = origin.recv(&mut buf).unwrap();
                    let wire = &buf[..n];
                    match &obfs {
                        None => assert_eq!(wire, expected),
                        Some(o) => assert_eq!(o.deobfuscate_packet(wire).unwrap(), expected),
                    }
                    pn += 1;
                }
            }
        }
    }
}
