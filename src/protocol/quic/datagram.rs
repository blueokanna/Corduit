//! An authenticated packet containing just one RFC 9221 frame can back the
//! receive queue directly. Keep the frame header out of the application view.
use bytes::{Buf, Bytes};
use courierust::courierust_quic::varint;

pub(crate) struct ReceivedDatagram {
    storage: Vec<u8>,
    start: usize,
}

impl ReceivedDatagram {
    /// Leave the input intact for the general frame decoder on every miss.
    pub(super) fn take_single(plain: &mut Vec<u8>, limit: usize) -> Option<Self> {
        if plain.len() > limit {
            return None;
        }
        let (&kind, rest) = plain.split_first()?;
        let start = match kind {
            0x30 => 1, // No LEN field, so the payload consumes the packet.
            0x31 => {
                let (len, width) = varint::decode(rest).ok()?;
                if len != (rest.len() - width) as u64 {
                    return None;
                }
                1 + width
            }
            _ => return None,
        };
        Some(Self {
            storage: std::mem::take(plain),
            start,
        })
    }

    /// A Vec must own the allocation at its base. Remove the QUIC header and
    /// any already parsed relay prefix in one move at that API boundary.
    pub(crate) fn into_vec(mut self, prefix: usize) -> Vec<u8> {
        self.storage.drain(..self.start + prefix);
        self.storage
    }
}

impl From<Vec<u8>> for ReceivedDatagram {
    fn from(storage: Vec<u8>) -> Self {
        Self { storage, start: 0 }
    }
}

impl std::ops::Deref for ReceivedDatagram {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.storage[self.start..]
    }
}

impl From<ReceivedDatagram> for Bytes {
    fn from(packet: ReceivedDatagram) -> Self {
        let mut bytes = Self::from(packet.storage);
        bytes.advance(packet.start);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use courierust::courierust_quic::frame::Frame;

    fn check(wire: &[u8], limit: usize) {
        let expected = match Frame::decode(wire) {
            Ok((Frame::Datagram { data, .. }, used)) if used == wire.len() && used <= limit => data,
            _ => {
                let mut plain = wire.to_vec();
                assert!(ReceivedDatagram::take_single(&mut plain, limit).is_none());
                assert_eq!(plain, wire);
                return;
            }
        };
        let mut plain = wire.to_vec();
        let base = plain.as_ptr();
        let payload = plain[wire.len() - expected.len()..].as_ptr();
        let packet = ReceivedDatagram::take_single(&mut plain, limit).unwrap();
        assert!(plain.is_empty());
        assert_eq!(packet.as_ptr(), payload);
        assert_eq!(&*packet, expected);
        let owned = packet.into_vec(0);
        assert_eq!(owned.as_ptr(), base);
        assert_eq!(owned, expected);
    }

    #[test]
    fn single_datagram_matches_the_frame_codec_and_keeps_the_plaintext() {
        for size in (0..=1200).chain([16_383, 16_384, 65_500]) {
            let mut wire = vec![0x30];
            wire.extend((0..size).map(|i| i as u8));
            check(&wire, wire.len());
            check(&wire, wire.len() - 1);
            for (tag, width) in [(0, 1), (0x40, 2), (0x80, 4), (0xc0, 8)] {
                if size >= 1u64 << (width * 8 - 2) {
                    continue;
                }
                let mut explicit = vec![0x31];
                explicit.extend_from_slice(&size.to_be_bytes()[8 - width..]);
                explicit[1] |= tag;
                explicit.extend_from_slice(&wire[1..]);
                check(&explicit, explicit.len());
                check(&explicit, explicit.len() - 1);
                check(&explicit[..explicit.len() - 1], explicit.len());
                explicit.push(1); // A following PING must reach the general decoder.
                check(&explicit, explicit.len());
            }
        }
    }

    #[test]
    fn truncated_lengths_and_mixed_packets_stay_with_the_general_decoder() {
        for wire in [
            &[0x31, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            &[0x31, 0x80, 0, 0, 1],
            &[0x31, 0x40, 1],
            &[1, 0x30, 2],
            &[0x31, 1, 2, 0x30, 3],
        ] {
            for end in 0..=wire.len() {
                check(&wire[..end], wire.len());
            }
        }
    }

    #[test]
    fn relay_prefixes_are_removed_once_at_the_ownership_boundary() {
        for data in [&b""[..], &b"answer"[..]] {
            let mut plain = vec![0x31, 0x40, 2 + data.len() as u8, 0x12, 0x34];
            plain.extend_from_slice(data);
            let mut other = plain.clone();
            let base = plain.as_ptr();
            let packet = ReceivedDatagram::take_single(&mut plain, 1200).unwrap();
            let owned = packet.into_vec(2);
            assert_eq!(owned, data);
            assert_eq!(owned.as_ptr(), base);
            let packet = ReceivedDatagram::take_single(&mut other, 1200).unwrap();
            let payload = packet.as_ptr();
            let bytes = Bytes::from(packet);
            assert_eq!(bytes.as_ptr(), payload);
            assert_eq!(&bytes[2..], data);
        }
    }
}
