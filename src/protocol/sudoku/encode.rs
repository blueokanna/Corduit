//! Fixed-buffer encoders for classic four-clue puzzles and packed groups.
use super::{Layout, PUZZLES, Table};

const PREFIX: usize = 14;

// Materialize each layout once. This also keeps the cost of a custom X/P/V
// layout out of the inner loop for both encodings.
struct Alphabet {
    symbols: [u8; 64],
    padding: [u8; 44],
    choices: u8,
    marker: u8,
    threshold: u64,
}

// This generator selects padding and equivalent clues. Never use it for keys, record
// nonces, or any other security-sensitive value.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
}

struct Writer<'a> {
    encoder: &'a Alphabet,
    draw: Draw,
    dst: &'a mut [u8],
    used: usize,
}

impl Writer<'_> {
    fn put(&mut self, byte: u8) {
        self.dst[self.used] = byte;
        self.used += 1;
    }

    fn pad(&mut self) {
        let index = (u64::from(self.draw.next()) * u64::from(self.encoder.choices)) >> 32;
        self.put(self.encoder.padding[index as usize]);
    }

    fn optional(&mut self) {
        if self.encoder.threshold != 0 && u64::from(self.draw.next()) < self.encoder.threshold {
            self.pad();
        }
    }

    fn group(&mut self, value: u8) {
        self.optional();
        self.put(self.encoder.symbols[usize::from(value & 63)]);
    }
}

impl Alphabet {
    fn new(layout: Layout, min: u8, max: u8, draw: u32, packed: bool) -> Option<Self> {
        if min > max || max > 100 {
            return None;
        }
        let rate = |percent| (u64::from(percent) << 32) / 100;
        let low = rate(min);
        let threshold = low + (((rate(max) - low) * u64::from(draw)) >> 32);
        let marker = layout.marker();
        let mut padding = [0; 44];
        let mut choices = 0;
        let count = match layout {
            Layout::Ascii => 32,
            Layout::Entropy => 16,
            Layout::Custom(_) => 44,
        };
        for i in 0..count {
            let byte = layout.padding(i);
            // Only the packed decoder treats this byte as a bit reset.
            if !packed || byte != marker {
                padding[choices] = byte;
                choices += 1;
            }
        }
        debug_assert_eq!(choices + usize::from(packed), usize::from(count));
        Some(Self {
            symbols: core::array::from_fn(|i| layout.hint(i as u8)),
            padding,
            choices: choices as u8,
            marker,
            threshold,
        })
    }

    fn writer<'a>(&'a self, seed: u64, dst: &'a mut [u8]) -> Writer<'a> {
        Writer {
            encoder: self,
            draw: Draw(seed),
            dst,
            used: 0,
        }
    }
}

/// Classic uplink state for one connection. The key-specific table can be
/// shared by multiple encoders, including encoders using other layouts.
pub struct ClassicEncoder(Alphabet);

impl ClassicEncoder {
    /// Select the connection's padding rate with a random draw. Reject a
    /// reversed interval or a percentage above 100.
    pub fn new(layout: Layout, min: u8, max: u8, draw: u32) -> Option<Self> {
        Alphabet::new(layout, min, max, draw, false).map(Self)
    }

    /// Four clues with one optional pad before the puzzle and before each
    /// clue. Returns `None` if the upper bound overflows.
    pub fn capacity(&self, len: usize) -> Option<usize> {
        len.checked_mul(if self.0.threshold == 0 { 4 } else { 9 })
    }

    /// Encode one write with a fresh random seed. Returns the wire length or
    /// leaves the destination untouched if it has less than `capacity` space.
    pub fn encode_into(
        &self,
        table: &Table,
        src: &[u8],
        seed: u64,
        dst: &mut [u8],
    ) -> Option<usize> {
        let dst = dst.get_mut(..self.capacity(src.len())?)?;
        let clues = |b: u8, draw| PUZZLES.clues(usize::from(table.order[usize::from(b)]), draw);
        if self.0.threshold == 0 {
            let mut draw = Draw(seed);
            for (&b, slot) in src.iter().zip(dst.as_chunks_mut::<4>().0) {
                *slot = clues(b, draw.next()).map(|v| self.0.symbols[usize::from(v)]);
            }
            return Some(dst.len());
        }
        let mut out = self.0.writer(seed, dst);
        for &b in src {
            let hints = clues(b, out.draw.next());
            out.optional();
            for hint in hints {
                out.group(hint);
            }
        }
        Some(out.used)
    }
}

/// Six-bit groups for one direction. Only a partial final block emits the
/// alignment marker. Supply a fresh random seed for each write.
pub struct PackedEncoder(Alphabet);

impl PackedEncoder {
    /// Choose the padding probability once, between the supplied percentages.
    /// Returns `None` for a reversed range or a percentage above 100.
    pub fn new(layout: Layout, min: u8, max: u8, draw: u32) -> Option<Self> {
        Alphabet::new(layout, min, max, draw, true).map(Self)
    }

    /// Maximum output length including the protected prefix, optional padding
    /// and alignment marker. Returns `None` on arithmetic overflow.
    pub fn capacity(&self, len: usize) -> Option<usize> {
        if len == 0 {
            return Some(0);
        }
        let groups = len.checked_add(len.div_ceil(3))?;
        let marker = usize::from(!len.is_multiple_of(3));
        let extra = if self.0.threshold == 0 {
            0
        } else {
            groups.checked_add(2)?
        };
        groups
            .checked_add(extra)?
            .checked_add(2 + len.min(PREFIX) + marker)
    }

    /// Encode a complete write into caller-owned storage. A short buffer
    /// (less than `capacity`) is left untouched. Returns the wire length.
    pub fn encode_into(&self, src: &[u8], seed: u64, dst: &mut [u8]) -> Option<usize> {
        let dst = dst.get_mut(..self.capacity(src.len())?)?;
        if src.is_empty() {
            return Some(0);
        }
        let mut out = self.0.writer(seed, dst);
        // The record length and sequence header occupy the first 14 bytes.
        // Interleave mandatory padding every one or two input bytes even at
        // a zero optional rate. Byte 15 restores three-byte alignment.
        for _ in 0..=(out.draw.next() & 1) {
            out.pad();
        }
        let mut gap = 1 + (out.draw.next() & 1);
        let (prefix, rest) = src.split_at(src.len().min(PREFIX + 1));
        let mut bits = 0u16;
        let mut count = 0;
        for (i, &byte) in prefix.iter().enumerate() {
            if i == PREFIX {
                out.optional();
            }
            bits = (bits << 8) | u16::from(byte);
            count += 8;
            while count >= 6 {
                count -= 6;
                out.group((bits >> count) as u8);
            }
            gap -= 1;
            if gap == 0 && i < PREFIX {
                out.pad();
                gap = 1 + (out.draw.next() & 1);
            }
        }
        let (blocks, tail) = rest.as_chunks::<3>();
        for &[a, b, c] in blocks {
            let groups = [a >> 2, (a << 4) | (b >> 4), (b << 2) | (c >> 6), c];
            if self.0.threshold == 0 {
                let hints = groups.map(|v| self.0.symbols[usize::from(v & 63)]);
                out.dst[out.used..out.used + 4].copy_from_slice(&hints);
                out.used += 4;
            } else {
                for v in groups {
                    out.group(v);
                }
            }
        }
        for &byte in tail {
            bits = (bits << 8) | u16::from(byte);
            count += 2;
            out.group((bits >> count) as u8);
        }
        if count != 0 {
            out.group((bits << (6 - count)) as u8);
            out.put(self.0.marker);
        }
        out.optional();
        Some(out.used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::sudoku::Decoder;
    use alloc::vec;

    #[test]
    fn classic_writes_match_the_table_and_all_five_padding_slots() {
        let table = Table::new("classic");
        let data: [u8; 256] = core::array::from_fn(|i| i as u8);
        for layout in [
            Layout::Entropy,
            Layout::Ascii,
            Layout::custom("xpxvvpvv").unwrap(),
        ] {
            assert!(ClassicEncoder::new(layout, 8, 7, 0).is_none());
            assert!(ClassicEncoder::new(layout, 0, 101, 0).is_none());
            for (min, max, draw) in [
                (0, 0, 0),
                (0, 100, 0),
                (100, 100, 0),
                (0, 100, u32::MAX / 2),
            ] {
                let encoder = ClassicEncoder::new(layout, min, max, draw).unwrap();
                assert_eq!(encoder.capacity(usize::MAX), None);
                assert_eq!(encoder.encode_into(&table, &[], 0, &mut []), Some(0));
                let cap = encoder.capacity(data.len()).unwrap();
                let mut wire = vec![0xee; cap + 1];
                assert_eq!(
                    encoder.encode_into(&table, &data, 0, &mut wire[..cap - 1]),
                    None
                );
                assert!(wire.iter().all(|&b| b == 0xee));
                let n = encoder.encode_into(&table, &data, 123, &mut wire).unwrap();
                assert!(wire[n..].iter().all(|&b| b == 0xee));
                let wire = &wire[..n];
                if min == 100 {
                    assert_eq!(n, data.len() * 9);
                    for puzzle in wire.as_chunks::<9>().0 {
                        for (i, &b) in puzzle.iter().enumerate() {
                            assert_eq!(layout.group(b).is_some(), matches!(i, 2 | 4 | 6 | 8));
                        }
                    }
                } else if draw == 0 {
                    assert_eq!(n, data.len() * 4);
                    let mut rng = Draw(123);
                    for (&b, actual) in data.iter().zip(wire.as_chunks::<4>().0) {
                        assert_eq!(actual.as_slice(), table.encode(layout, b, rng.next()));
                    }
                } else {
                    assert_eq!(encoder.0.threshold, u64::from(draw));
                    assert!(n > data.len() * 4 && n < cap);
                }
                let mut decoded = [0; 256];
                let mut decoder = Decoder::default();
                assert_eq!(
                    decoder.decode_into(layout, Some(&table), wire, &mut decoded),
                    Ok((n, data.len()))
                );
                assert_eq!(decoded, data);
                assert!(!decoder.incomplete());
            }
        }
    }

    #[test]
    fn bounds_and_alignment_are_per_write() {
        assert!(PackedEncoder::new(Layout::Ascii, 50, 49, 0).is_none());
        assert!(PackedEncoder::new(Layout::Ascii, 0, 101, 0).is_none());
        let encoder = PackedEncoder::new(Layout::Ascii, 0, 0, 0).unwrap();
        assert_eq!(encoder.capacity(usize::MAX), None);
        assert_eq!(encoder.capacity(16414), Some(21903));
        assert_eq!(encoder.encode_into(&[], 0, &mut []), Some(0));
        let mut wire = [0; 96];
        let mut len = 0;
        for (i, (part, expected)) in [
            (&b"a"[..], &b"XP?"[..]),
            (b"bc", b"XfL?"),
            (b"def", b"YFUf"),
            (&[255, 255, 255], b"\n\n\n\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let cap = encoder.capacity(part.len()).unwrap();
            let buf = &mut wire[len..len + cap];
            assert_eq!(encoder.encode_into(part, 0, &mut buf[..cap - 1]), None);
            assert!(buf.iter().all(|&v| v == 0));
            let used = encoder.encode_into(part, i as u64, buf).unwrap();
            assert!((32..63).contains(&buf[0]));
            assert!(
                buf[..used]
                    .iter()
                    .copied()
                    .filter(|v| !(32..63).contains(v))
                    .eq(expected.iter().copied())
            );
            len += used;
        }
        let mut decoded = [0; 9];
        let mut decoder = Decoder::default();
        let mut offset = 0;
        for &v in &wire[..len] {
            let mut byte = [0];
            let (n, count) = decoder
                .decode_into(Layout::Ascii, None, &[v], &mut byte)
                .unwrap();
            assert_eq!(n, 1);
            if count == 1 {
                decoded[offset] = byte[0];
                offset += 1;
            }
        }
        assert_eq!(&decoded, b"abcdef\xff\xff\xff");
        assert!(!decoder.incomplete());
    }

    fn check(layout: Layout, len: usize, percent: u8) {
        let encoder = PackedEncoder::new(layout, percent, percent, u32::MAX).unwrap();
        let data = (0..len)
            .map(|i| (i ^ (i >> 8)) as u8)
            .collect::<alloc::vec::Vec<_>>();
        let cap = encoder.capacity(len).unwrap();
        let mut wire = vec![0xab; cap + 1];
        let n = encoder.encode_into(&data, len as u64, &mut wire).unwrap();
        assert!(wire[n..].iter().all(|&b| b == 0xab));
        let wire = &wire[..n];
        assert_eq!(
            wire.iter().filter(|&&v| v == layout.marker()).count(),
            usize::from(!len.is_multiple_of(3))
        );
        let groups = len + len.div_ceil(3);
        assert_eq!(
            wire.iter().filter(|&&v| layout.group(v).is_some()).count(),
            groups
        );
        if percent == 100 {
            assert!(n >= 2 * groups + 2);
        }
        let mut decoder = Decoder::default();
        let mut decoded = vec![0; len + 1];
        assert_eq!(
            decoder.decode_into(layout, None, wire, &mut decoded),
            Ok((n, len))
        );
        assert_eq!(data, decoded[..len]);
        assert!(!decoder.incomplete());
    }

    #[test]
    fn packed_prefix_and_tail_cover_every_layout_and_padding_extreme() {
        for layout in [
            Layout::Ascii,
            Layout::Entropy,
            Layout::custom("vvvvppxx").unwrap(),
        ] {
            for len in (1..=64).chain([255, 256, 16384, 16414, 65535]) {
                for rate in [0, 17, 100] {
                    check(layout, len, rate);
                }
            }
        }
        let mut layouts = 0;
        for x in (0u8..=255).filter(|v| v.count_ones() == 2) {
            for p in (0u8..=255).filter(|v| v.count_ones() == 2 && x & v == 0) {
                let pattern: [u8; 8] = core::array::from_fn(|i| {
                    if x & (1 << i) != 0 {
                        b'x'
                    } else if p & (1 << i) != 0 {
                        b'p'
                    } else {
                        b'v'
                    }
                });
                let layout = Layout::custom(core::str::from_utf8(&pattern).unwrap()).unwrap();
                let symbols = layout.symbols();
                for b in 0..=255u8 {
                    assert_eq!(
                        symbols[b as usize],
                        layout.group(b).unwrap_or(super::super::PADDING)
                    );
                }
                check(layout, 257, 100);
                layouts += 1;
            }
        }
        assert_eq!(layouts, 420);
    }
}
