//! Incremental HTTP/2 frames for a single CONNECT tunnel. Keep initialized
//! space across polls, but never expose bytes beyond the last successful read.
use super::{MAX_FRAME_SIZE, frame, protocol_error};
use std::io::{self, Read};
use std::ops::Range;

const SMALL: usize = 2048;
const MAX_BUFFER: usize = frame::FRAME_HEADER_LEN + MAX_FRAME_SIZE * 2;

#[derive(Default)]
pub(super) struct Input {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
    large: bool,
}

impl Input {
    /// The payload range stays valid until the next read. Consecutive frames
    /// in the same TLS record share the allocation without splitting ownership.
    pub(super) fn packet(&mut self) -> io::Result<Option<(frame::FrameHeader, Range<usize>)>> {
        let pending = &self.bytes[self.start..self.end];
        let Some(header) = pending.first_chunk::<{ frame::FRAME_HEADER_LEN }>() else {
            return Ok(None);
        };
        let header = frame::decode_header(header);
        let len = header.len as usize;
        if len > MAX_FRAME_SIZE {
            return Err(protocol_error(format!(
                "a {len}-byte frame is past the {MAX_FRAME_SIZE}-byte limit this client advertised"
            )));
        }
        let total = frame::FRAME_HEADER_LEN + len;
        if pending.len() < total {
            self.large |= total > SMALL;
            return Ok(None);
        }
        let payload = self.start + frame::FRAME_HEADER_LEN;
        self.start += total;
        Ok(Some((header, payload..self.start)))
    }

    pub(super) fn payload(&self, range: Range<usize>) -> &[u8] {
        &self.bytes[range]
    }

    /// RFC 9113 §6.1. Exclude the Pad Length octet and the trailing bytes
    /// from the tunnel payload. Both still consume HTTP/2 window credit.
    pub(super) fn data_range(
        &self,
        mut range: Range<usize>,
        flags: u8,
    ) -> io::Result<Range<usize>> {
        if flags & frame::flag::PADDED != 0 {
            let padding = self.bytes[range.clone()]
                .first()
                .copied()
                .map(usize::from)
                .filter(|&n| n < range.len())
                .ok_or_else(|| protocol_error("invalid HTTP/2 DATA padding"))?;
            range.start += 1;
            range.end -= padding;
        }
        Ok(range)
    }

    /// Called only with an incomplete frame. Leave room for both that prefix
    /// and one read, even if the peer sends several frames together.
    pub(super) fn refill(&mut self, io: &mut impl Read) -> io::Result<()> {
        let (window, capacity) = if self.large {
            (MAX_FRAME_SIZE, MAX_BUFFER)
        } else {
            (SMALL, 2 * SMALL)
        };
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.bytes.len() - self.end < window && self.start != 0 {
            self.bytes.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.bytes.len() < capacity {
            self.bytes.resize(capacity, 0);
        }
        let n = io.read(&mut self.bytes[self.end..self.end + window])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP/2 transport closed without END_STREAM",
            ));
        }
        self.end += n;
        self.large |= n == window;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.bytes.truncate(self.end);
        self.bytes.extend_from_slice(bytes);
        self.end += bytes.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Timeout;

    impl Read for Timeout {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            dst.fill(0xff);
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    fn frame(len: usize, byte: u8) -> Vec<u8> {
        let mut wire = vec![0; frame::FRAME_HEADER_LEN];
        wire[..3].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
        wire[8] = 1;
        wire.resize(wire.len() + len, byte);
        wire
    }

    #[test]
    fn timeout_never_commits_the_read_tail_or_consumes_a_partial_frame() {
        let wire = frame(MAX_FRAME_SIZE, 0x6b);
        for cut in [0, 1, 8, 9, 10, SMALL, MAX_FRAME_SIZE, wire.len() - 1] {
            let mut input = Input::default();
            let mut first = &wire[..cut];
            while !first.is_empty() {
                assert!(input.packet().unwrap().is_none());
                input.refill(&mut first).unwrap();
            }
            assert!(input.packet().unwrap().is_none());
            for _ in 0..2 {
                assert_eq!(
                    input.refill(&mut Timeout).unwrap_err().kind(),
                    io::ErrorKind::TimedOut
                );
                assert!(input.packet().unwrap().is_none());
            }
            let mut last = &wire[cut..];
            while !last.is_empty() {
                assert!(input.packet().unwrap().is_none());
                input.refill(&mut last).unwrap();
            }
            let (header, range) = input.packet().unwrap().unwrap();
            assert_eq!(header.stream_id, 1);
            assert_eq!(input.payload(range), &wire[9..]);
            assert!(input.packet().unwrap().is_none());
            assert_eq!(
                input.refill(&mut &[][..]).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn coalesced_and_fragmented_frames_reuse_bounded_storage() {
        let sizes = [
            0,
            1,
            8,
            9,
            128,
            SMALL - 9,
            SMALL,
            MAX_FRAME_SIZE,
            15,
            MAX_FRAME_SIZE - 1,
        ];
        let mut wire = Vec::new();
        for (i, size) in sizes.iter().cycle().take(100).enumerate() {
            wire.extend(frame(*size, i as u8));
        }
        for chunk in [1, 7, 512, 1200, SMALL, 8191, MAX_FRAME_SIZE] {
            let mut input = Input::default();
            let mut source = wire.as_slice();
            let mut allocated = None;
            for (i, size) in sizes.iter().cycle().take(100).enumerate() {
                let (header, range) = loop {
                    if let Some(frame) = input.packet().unwrap() {
                        break frame;
                    }
                    let mut part = source.take(chunk as u64);
                    input.refill(&mut part).unwrap();
                    source = part.into_inner();
                    if input.bytes.len() == MAX_BUFFER {
                        assert_eq!(
                            *allocated.get_or_insert(input.bytes.as_ptr()),
                            input.bytes.as_ptr()
                        );
                    }
                };
                assert_eq!(header.len as usize, *size);
                assert_eq!(input.payload(range), vec![i as u8; *size]);
            }
            assert!(source.is_empty() && input.packet().unwrap().is_none());
            assert!(allocated.is_some());
        }
    }

    #[test]
    fn oversized_frame_is_rejected_before_growing_a_small_connection() {
        let mut input = Input::default();
        input
            .refill(&mut &frame(MAX_FRAME_SIZE + 1, 0)[..9])
            .unwrap();
        assert!(matches!(input.packet(), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(input.bytes.len(), 2 * SMALL);
    }
}
