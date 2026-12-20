//! NaiveProxy variant 1. Its records span HTTP/2 DATA boundaries and count
//! independently in each direction. HTTP/2 flow control covers all wire bytes.

use super::{BytesMut, protocol_error};
use std::io;

const RECORDS: u8 = 8;
const HEADER: usize = 3;

#[derive(Default)]
pub(super) struct Padding {
    rx: Decoder,
    tx: Encoder,
}

impl Padding {
    pub(super) fn negotiate(reply: Option<&str>, legacy: bool) -> io::Result<Self> {
        // An explicit selection takes precedence over the legacy header.
        let framed = match reply.map(str::trim) {
            Some("0") => false,
            Some("1") => true,
            None => legacy,
            _ => return Err(protocol_error("Unsupported NaiveProxy padding-type-reply")),
        };
        let mut state = Self::default();
        if framed {
            state.rx.remaining = RECORDS;
            state.tx.remaining = RECORDS;
        }
        Ok(state)
    }

    /// Append application bytes and return the number of consumed wire bytes
    /// that can be credited immediately without waiting for a user read.
    pub(super) fn receive(
        &mut self,
        input: &[u8],
        dst: &mut Vec<u8>,
        fin: bool,
    ) -> io::Result<usize> {
        let before = dst.len();
        self.rx.decode(input, dst);
        if fin && self.rx.used != 0 {
            dst.truncate(before);
            return Err(protocol_error("Truncated NaiveProxy record"));
        }
        Ok(input.len() - (dst.len() - before))
    }

    pub(super) fn capacity(&self, len: usize, room: usize) -> usize {
        let overhead = if self.tx.remaining == 0 {
            0
        } else {
            HEADER + u8::MAX as usize
        };
        len.saturating_add(overhead).min(room)
    }

    /// Append directly to the HTTP/2 output buffer, including any padding.
    /// Return only the application bytes consumed from `data`.
    pub(super) fn encode(
        &mut self,
        data: &[u8],
        room: usize,
        dst: &mut BytesMut,
    ) -> io::Result<usize> {
        self.tx.encode(data, room, dst)
    }

    pub(super) fn finish_write(&self) -> io::Result<()> {
        if self.tx.sent != 0 {
            return Err(protocol_error("Incomplete NaiveProxy record header"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Decoder {
    remaining: u8,
    header: [u8; HEADER],
    used: u8,
    payload: u16,
    skip: u8,
}

impl Decoder {
    fn decode(&mut self, mut input: &[u8], dst: &mut Vec<u8>) {
        while self.remaining != 0 && !input.is_empty() {
            let offset = usize::from(self.used);
            if offset < HEADER {
                let n = (HEADER - offset).min(input.len());
                self.header[offset..offset + n].copy_from_slice(&input[..n]);
                self.used += n as u8;
                input = &input[n..];
                if usize::from(self.used) < HEADER {
                    return;
                }
                let [hi, lo, pad] = self.header;
                self.payload = u16::from_be_bytes([hi, lo]);
                self.skip = pad;
            }
            let n = usize::from(self.payload).min(input.len());
            dst.extend_from_slice(&input[..n]);
            input = &input[n..];
            self.payload -= n as u16;
            let n = usize::from(self.skip).min(input.len());
            self.skip -= n as u8;
            input = &input[n..];
            if self.payload == 0 && self.skip == 0 {
                self.remaining -= 1;
                self.used = 0;
            }
        }
        dst.extend_from_slice(input);
    }
}

#[derive(Default)]
struct Encoder {
    remaining: u8,
    sent: u8,
}

impl Encoder {
    fn encode(&mut self, data: &[u8], room: usize, dst: &mut BytesMut) -> io::Result<usize> {
        debug_assert!(!data.is_empty() && room > 0 && room <= super::MAX_DATA);
        if self.remaining == 0 {
            let n = data.len().min(room);
            dst.extend_from_slice(&data[..n]);
            return Ok(n);
        }
        if room <= HEADER || self.sent != 0 {
            // Even a one-byte window must progress. A partial header always
            // advertises one byte, so a retry may supply any nonempty slice.
            let single = [0, 1, 0, data[0]];
            let start = usize::from(self.sent);
            let end = (start + room).min(single.len());
            dst.extend_from_slice(&single[start..end]);
            if end == single.len() {
                self.sent = 0;
                self.remaining -= 1;
                return Ok(1);
            }
            self.sent = end as u8;
            return Ok(0);
        }
        let mut random = [0];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("NaiveProxy padding unavailable"))?;
        let pad = usize::from(random[0]).min(room - HEADER - 1);
        let n = data.len().min(room - HEADER - pad);
        let [hi, lo] = (n as u16).to_be_bytes();
        dst.extend_from_slice(&[hi, lo, pad as u8]);
        dst.extend_from_slice(&data[..n]);
        dst.resize(dst.len() + pad, 0);
        self.remaining -= 1;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_selection_overrides_legacy_header_and_unknown_values_fail() {
        for (reply, legacy, yes) in [
            (None, false, false),
            (None, true, true),
            (Some("1"), false, true),
            (Some("0"), true, false),
        ] {
            let mut codec = Padding::negotiate(reply, legacy).unwrap();
            let mut data = BytesMut::new();
            let n = codec.encode(b"hi", 1024, &mut data).unwrap();
            assert_eq!(n, 2);
            if yes {
                assert_eq!(data[..2], [0, 2]);
                assert_eq!(&data[3..5], b"hi");
                assert_eq!(data.len(), 5 + usize::from(data[2]));
                assert!(data[5..].iter().all(|b| *b == 0));
            } else {
                assert_eq!(&data[..], b"hi");
            }
        }
        for invalid in ["", "2", "1, 0", "01", "-1"] {
            assert!(Padding::negotiate(Some(invalid), true).is_err());
        }
    }

    #[test]
    fn segmented_records_charge_only_overhead_and_switch_to_plain_data_mid_frame() {
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for (size, pad) in [
            (0u16, 0u8),
            (0, 255),
            (1, 0),
            (256, 3),
            (7, 4),
            (1, 2),
            (5, 0),
            (8, 1),
        ] {
            wire.extend_from_slice(&size.to_be_bytes());
            wire.push(pad);
            wire.extend(std::iter::repeat_n(size as u8, size as usize));
            wire.extend(std::iter::repeat_n(0, pad as usize));
            expected.extend(std::iter::repeat_n(size as u8, size as usize));
        }
        wire.extend_from_slice(b"\0\0\x01plain");
        expected.extend_from_slice(b"\0\0\x01plain");
        for split in 0..=wire.len() {
            let mut codec = Padding::negotiate(None, true).unwrap();
            let mut output = Vec::new();
            let mut credit = codec.receive(&wire[..split], &mut output, false).unwrap();
            credit += codec.receive(&wire[split..], &mut output, true).unwrap();
            assert_eq!(output, expected);
            assert_eq!(credit + output.len(), wire.len());
        }
        for end in 1..8 {
            let mut codec = Padding::negotiate(None, true).unwrap();
            let record = b"\x00\x03\x02abc\x00\x00";
            assert!(
                codec
                    .receive(&record[..end], &mut Vec::new(), true)
                    .is_err()
            );
        }
    }

    #[test]
    fn tiny_windows_retries_and_one_byte_reads_preserve_both_directions() {
        for window in 1..=6 {
            let mut codec = Padding::negotiate(Some("1"), false).unwrap();
            let mut output = Vec::new();
            let mut input = b"abcdefgh\x00\x00\x03raw".as_slice();
            let mut total = 0;
            while !input.is_empty() {
                let mut data = BytesMut::new();
                let consumed = codec.encode(&input[..1], window, &mut data).unwrap();
                assert!(!data.is_empty() && data.len() <= window);
                assert_eq!(codec.finish_write().is_ok(), consumed != 0);
                input = &input[consumed..];
                for chunk in data.chunks(1) {
                    total += 1;
                    assert!(total <= 8 * 6 + 6);
                    codec.receive(chunk, &mut output, false).unwrap();
                }
            }
            codec.receive(&[], &mut output, true).unwrap();
            assert_eq!(output, b"abcdefgh\x00\x00\x03raw");
        }
    }
}
