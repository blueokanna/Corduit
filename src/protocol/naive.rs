//! NaiveProxy variant 1. Its records span HTTP/2 or HTTP/3 DATA boundaries
//! and count independently in each direction. Flow control covers all wire bytes.

use alloc::vec::Vec;
use courierust::courierust_bytes::BytesMut;

pub const RECORDS: usize = 8;
const HEADER: usize = 3;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FramingError {
    #[error("Unsupported NaiveProxy padding-type-reply")]
    Negotiation,
    #[error("Truncated NaiveProxy record")]
    Truncated,
    #[error("Incomplete NaiveProxy record header")]
    PartialHeader,
    #[error("NaiveProxy encoding requires data and a nonempty window")]
    Empty,
}

#[derive(Default)]
pub struct Padding {
    rx: Decoder,
    tx: Encoder,
}

impl Padding {
    /// Supply one independently sampled padding length per outbound record.
    pub fn negotiate(
        reply: Option<&str>,
        legacy: bool,
        lengths: [u8; RECORDS],
    ) -> Result<Self, FramingError> {
        // An explicit selection takes precedence over the legacy header.
        let framed = match reply.map(str::trim) {
            Some("0") => false,
            Some("1") => true,
            None => legacy,
            _ => return Err(FramingError::Negotiation),
        };
        let mut state = Self::default();
        if framed {
            state.rx.remaining = RECORDS as u8;
            state.tx.remaining = RECORDS as u8;
            state.tx.lengths = lengths;
        }
        Ok(state)
    }

    /// Append application bytes and return the number of consumed wire bytes
    /// that can be credited immediately without waiting for a user read.
    /// An incomplete final fragment leaves both the decoder and `dst` unchanged.
    pub fn receive(
        &mut self,
        input: &[u8],
        dst: &mut Vec<u8>,
        fin: bool,
    ) -> Result<usize, FramingError> {
        if fin {
            self.validate_fin(input)?;
        }
        let before = dst.len();
        self.rx
            .decode(input, input.len(), |part| dst.extend_from_slice(part));
        Ok(input.len() - (dst.len() - before))
    }

    /// Decode into fixed storage. Returns (wire bytes consumed, application
    /// bytes written). Keep any unconsumed suffix for the next call. Headers
    /// and padding can consume input without producing application bytes.
    /// Call `finish_read` after the last input byte, including on an empty FIN.
    pub fn receive_into(&mut self, input: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let mut written = 0;
        let consumed = self.rx.decode(input, dst.len(), |part| {
            dst[written..written + part.len()].copy_from_slice(part);
            written += part.len();
        });
        (consumed, written)
    }

    /// An empty stream and a close between records are both valid.
    pub fn finish_read(&self) -> Result<(), FramingError> {
        self.rx.finish()
    }

    /// Check a whole final fragment before exposing any part of it. This only
    /// inspects record boundaries and leaves the live cursor unchanged. On
    /// success, feed the same fragment through `receive_into` until consumed.
    pub fn validate_fin(&self, input: &[u8]) -> Result<(), FramingError> {
        if self.receives_plain_data() {
            return Ok(());
        }
        let mut cursor = self.rx;
        cursor.decode(input, input.len(), |_| {});
        cursor.finish()
    }

    /// True once incoming bytes need no further record decoding. The outbound
    /// direction has an independent count and may still require padding.
    pub fn receives_plain_data(&self) -> bool {
        self.rx.remaining == 0
    }

    pub fn capacity(&self, len: usize, room: usize) -> usize {
        let overhead = if self.tx.remaining == 0 {
            0
        } else {
            HEADER + u8::MAX as usize
        };
        len.saturating_add(overhead).min(room)
    }

    /// Encode into a caller-owned wire window. Returns (application bytes
    /// consumed, wire bytes written). A small window may only advance the
    /// header. Send those bytes and retry the unconsumed application suffix.
    /// Empty input or an empty window reports `Empty` without changing state.
    pub fn encode_into(
        &mut self,
        data: &[u8],
        dst: &mut [u8],
    ) -> Result<(usize, usize), FramingError> {
        let mut written = 0;
        let consumed = self.tx.encode(data, dst.len(), |part| {
            dst[written..written + part.len()].copy_from_slice(part);
            written += part.len();
        })?;
        Ok((consumed, written))
    }

    /// Append directly to the transport output buffer, including any padding.
    /// Return only the application bytes consumed from `data`.
    pub fn encode(
        &mut self,
        data: &[u8],
        room: usize,
        dst: &mut BytesMut,
    ) -> Result<usize, FramingError> {
        self.tx
            .encode(data, room, |part| dst.extend_from_slice(part))
    }

    pub fn finish_write(&self) -> Result<(), FramingError> {
        if self.tx.sent != 0 {
            return Err(FramingError::PartialHeader);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct Decoder {
    remaining: u8,
    header: [u8; HEADER],
    used: u8,
    payload: u16,
    skip: u8,
}

impl Decoder {
    fn finish(&self) -> Result<(), FramingError> {
        if self.used == 0 {
            Ok(())
        } else {
            Err(FramingError::Truncated)
        }
    }

    fn decode(&mut self, mut input: &[u8], mut room: usize, mut emit: impl FnMut(&[u8])) -> usize {
        let total = input.len();
        while self.remaining != 0 && !input.is_empty() {
            let offset = usize::from(self.used);
            if offset < HEADER {
                let n = (HEADER - offset).min(input.len());
                self.header[offset..offset + n].copy_from_slice(&input[..n]);
                self.used += n as u8;
                input = &input[n..];
                if usize::from(self.used) < HEADER {
                    return total;
                }
                let [hi, lo, pad] = self.header;
                self.payload = u16::from_be_bytes([hi, lo]);
                self.skip = pad;
            }
            let n = usize::from(self.payload).min(input.len()).min(room);
            emit(&input[..n]);
            input = &input[n..];
            room -= n;
            self.payload -= n as u16;
            // No padding byte can be skipped until the entire payload fits.
            if self.payload != 0 {
                return total - input.len();
            }
            let n = usize::from(self.skip).min(input.len());
            self.skip -= n as u8;
            input = &input[n..];
            if self.skip == 0 {
                self.remaining -= 1;
                self.used = 0;
            }
        }
        let n = input.len().min(room);
        emit(&input[..n]);
        total - input.len() + n
    }
}

#[derive(Default)]
struct Encoder {
    remaining: u8,
    sent: u8,
    lengths: [u8; RECORDS],
}

impl Encoder {
    fn encode(
        &mut self,
        data: &[u8],
        room: usize,
        mut emit: impl FnMut(&[u8]),
    ) -> Result<usize, FramingError> {
        if data.is_empty() || room == 0 {
            return Err(FramingError::Empty);
        }
        if self.remaining == 0 {
            let n = data.len().min(room);
            emit(&data[..n]);
            return Ok(n);
        }
        if room <= HEADER || self.sent != 0 {
            // Even a one-byte window must progress. A partial header always
            // advertises one byte, so a retry may supply any nonempty slice.
            let single = [0, 1, 0, data[0]];
            let start = usize::from(self.sent);
            let end = start.saturating_add(room).min(single.len());
            emit(&single[start..end]);
            if end == single.len() {
                self.sent = 0;
                self.remaining -= 1;
                return Ok(1);
            }
            self.sent = end as u8;
            return Ok(0);
        }
        let random = self.lengths[RECORDS - usize::from(self.remaining)];
        let pad = usize::from(random).min(room - HEADER - 1);
        let n = data.len().min(room - HEADER - pad).min(u16::MAX as usize);
        let [hi, lo] = (n as u16).to_be_bytes();
        emit(&[hi, lo, pad as u8]);
        emit(&data[..n]);
        if pad != 0 {
            emit(&[0; 255][..pad]);
        }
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
            let mut codec = Padding::negotiate(reply, legacy, [7; RECORDS]).unwrap();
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
            assert!(Padding::negotiate(Some(invalid), true, [0; RECORDS]).is_err());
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
            wire.extend(core::iter::repeat_n(size as u8, size as usize));
            wire.extend(core::iter::repeat_n(0, pad as usize));
            expected.extend(core::iter::repeat_n(size as u8, size as usize));
        }
        wire.extend_from_slice(b"\0\0\x01plain");
        expected.extend_from_slice(b"\0\0\x01plain");
        for split in 0..=wire.len() {
            let mut codec = Padding::negotiate(None, true, [0; RECORDS]).unwrap();
            assert!(!codec.receives_plain_data());
            let mut output = Vec::new();
            let mut credit = codec.receive(&wire[..split], &mut output, false).unwrap();
            credit += codec.receive(&wire[split..], &mut output, true).unwrap();
            assert!(codec.receives_plain_data());
            assert_eq!(output, expected);
            assert_eq!(credit + output.len(), wire.len());
        }
        for end in 1..8 {
            let mut codec = Padding::negotiate(None, true, [0; RECORDS]).unwrap();
            let record = b"\x00\x03\x02abc\x00\x00";
            assert!(
                codec
                    .receive(&record[..end], &mut Vec::new(), true)
                    .is_err()
            );
        }
    }

    #[test]
    fn fixed_output_resumes_at_each_payload_padding_and_plain_boundary() {
        let mut wire = Vec::new();
        let mut want = Vec::new();
        for (n, pad) in [
            (0u16, 0u8),
            (3, 255),
            (0, 4),
            (254, 0),
            (17, 9),
            (1, 2),
            (10, 0),
            (7, 5),
        ] {
            let payload: Vec<_> = (0..n).map(|i| (i ^ n) as u8).collect();
            wire.extend(n.to_be_bytes());
            wire.push(pad);
            wire.extend_from_slice(&payload);
            wire.extend(core::iter::repeat_n(0xee, pad as usize));
            want.extend_from_slice(&payload);
        }
        wire.extend_from_slice(b"\0\0\x0fplain bytes");
        want.extend_from_slice(b"\0\0\x0fplain bytes");
        for chunk in [1, 2, 3, 7, 17, 256, wire.len()] {
            for room in [1, 2, 4, 16, 255, 512] {
                let mut decoder = Padding::negotiate(Some("1"), false, [0; RECORDS]).unwrap();
                let mut got = Vec::new();
                let mut overhead = 0;
                for mut src in wire.chunks(chunk) {
                    while !src.is_empty() {
                        let mut dst = [0xfa; 512];
                        let (used, n) = decoder.receive_into(src, &mut dst[..room]);
                        assert!(used > 0 && used <= src.len() && n <= used && n <= room);
                        assert!(dst[n..].iter().all(|&b| b == 0xfa));
                        got.extend_from_slice(&dst[..n]);
                        overhead += used - n;
                        src = &src[used..];
                    }
                }
                decoder.finish_read().unwrap();
                assert!(decoder.receives_plain_data());
                assert_eq!(got, want);
                assert_eq!(overhead, wire.len() - want.len());
            }
        }
    }

    #[test]
    fn fixed_output_can_switch_to_append_and_detects_incomplete_fin() {
        let record = b"\x00\x03\x02abc\xff\xee";
        let decoder = || Padding::negotiate(Some("1"), false, [0; RECORDS]).unwrap();
        for cut in 0..=record.len() {
            let mut codec = decoder();
            let mut dst = [0; 3];
            let (consumed, written) = codec.receive_into(&record[..cut], &mut dst);
            assert_eq!(consumed, cut);
            assert_eq!(codec.finish_read().is_ok(), cut == 0 || cut == record.len());
            let mut output = dst[..written].to_vec();
            let overhead = codec.receive(&record[cut..], &mut output, true).unwrap();
            assert_eq!(output, b"abc");
            assert_eq!(consumed - written + overhead, 5);
        }
        let mut codec = decoder();
        assert_eq!(codec.receive_into(record, &mut []), (3, 0));
        assert_eq!(codec.receive_into(&record[3..], &mut []), (0, 0));
        let mut output = b"prefix".to_vec();
        assert_eq!(
            codec.receive(&record[3..7], &mut output, true),
            Err(FramingError::Truncated)
        );
        assert_eq!(output, b"prefix");
        assert_eq!(codec.receive(&record[3..], &mut output, true), Ok(2));
        assert_eq!(output, b"prefixabc");
    }

    #[test]
    fn final_fragment_validation_does_not_advance_the_cursor() {
        let wire = b"\x00\x03\x02abc..\x00\x00\x01.\x00\x02\x00yz";
        for split in 0..=wire.len() {
            let mut codec = Padding::negotiate(None, true, [0; RECORDS]).unwrap();
            let mut output = Vec::new();
            codec.receive(&wire[..split], &mut output, false).unwrap();
            for end in split..=wire.len() {
                assert_eq!(
                    codec.validate_fin(&wire[split..end]).is_ok(),
                    matches!(end, 0 | 8 | 12 | 17)
                );
            }
            codec.receive(&wire[split..], &mut output, true).unwrap();
            assert_eq!(output, b"abcyz");
        }
    }

    #[test]
    fn fixed_writes_follow_the_window_through_headers_padding_and_plain_data() {
        let make = || Padding::negotiate(Some("1"), false, [0, 255, 3, 1, 31, 0, 254, 4]).unwrap();
        let mut fixed = make();
        let mut append = make();
        let mut wire = BytesMut::new();
        let mut expected = Vec::new();
        let mut buf = alloc::vec![0xfa; 65535 + 259];
        let data: Vec<_> = (0..70000).map(|i| i as u8).collect();
        for room in [1, 1, 1, 4, 65793, 3, 1, 5, 256, 7, 258, 260, 68000] {
            let room = room.min(buf.len() - 1);
            buf.fill(0xfa);
            assert_eq!(fixed.encode_into(&[], &mut buf), Err(FramingError::Empty));
            assert_eq!(fixed.encode_into(&data, &mut []), Err(FramingError::Empty));
            let before = wire.len();
            let bound = fixed.capacity(data.len(), room);
            let (n, sent) = fixed.encode_into(&data, &mut buf[..room]).unwrap();
            assert!(sent > 0 && sent <= bound);
            assert_eq!(append.encode(&data, room, &mut wire).unwrap(), n);
            assert_eq!(&wire[before..], &buf[..sent]);
            assert!(buf[sent..].iter().all(|&b| b == 0xfa));
            assert_eq!(fixed.finish_write().is_ok(), n > 0);
            expected.extend_from_slice(&data[..n]);
        }
        assert_eq!(&wire[..4], &[0, 1, 0, 0]);
        assert_eq!(&wire[4..7], &[255; 3]);
        assert_eq!(&wire[7..7 + 65535], &data[..65535]);
        assert_eq!(&wire[7 + 65535..7 + 65535 + 255], &[0; 255]);
        assert_eq!(
            &wire[wire.len() - (buf.len() - 1)..],
            &data[..buf.len() - 1]
        );
        let mut output = Vec::new();
        fixed.receive(&wire, &mut output, true).unwrap();
        assert!(fixed.receives_plain_data());
        assert!(expected == output);
    }

    #[test]
    fn tiny_windows_retries_and_one_byte_reads_preserve_both_directions() {
        for window in 1..=6 {
            let mut codec = Padding::negotiate(Some("1"), false, [255; RECORDS]).unwrap();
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
