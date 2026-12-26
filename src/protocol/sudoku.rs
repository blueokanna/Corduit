//! Sudoku v0.5 wire alphabet. Independent of sockets, clocks and entropy sources.
//! The order of solved grids and Go's math/rand v1 shuffle are part of the format.
mod encode;
mod inventory;
mod seed;
use crate::crypto::hash::Sha256;
use alloc::vec::Vec;
pub use encode::{ClassicEncoder, PackedEncoder};

#[derive(Clone, Copy)]
pub enum Layout {
    Entropy,
    Ascii,
    Custom(Pattern),
}

/// Mask and bit positions for a negotiated X/P/V alphabet, most significant first.
#[derive(Clone, Copy)]
pub struct Pattern {
    mask: u8,
    bits: [u8; 6],
    marker: u8,
}

impl Pattern {
    const fn pack(self, group: u8) -> u8 {
        let mut byte = self.mask;
        let mut i = 0;
        while i < self.bits.len() {
            byte |= ((group >> (5 - i)) & 1) << self.bits[i];
            i += 1;
        }
        byte
    }
    fn unpack(self, wire: u8) -> u8 {
        self.bits
            .into_iter()
            .fold(0, |v, pos| (v << 1) | ((wire >> pos) & 1))
    }
}

impl Layout {
    /// `x` fixes a bit, `p` carries a two-bit cell value and `v` a four-bit index.
    pub fn custom(input: &str) -> Option<Self> {
        let mut bits = [0; 6];
        let (mut p, mut v, mut mask, mut width) = (0, 2, 0u8, 0);
        for symbol in input.trim().bytes().filter(|b| *b != b' ') {
            if width == 8 {
                return None;
            }
            let bit = 7 - width;
            width += 1;
            match symbol.to_ascii_lowercase() {
                b'x' => mask |= 1 << bit,
                b'p' if p < 2 => {
                    bits[p] = bit;
                    p += 1;
                }
                b'v' if v < 6 => {
                    bits[v] = bit;
                    v += 1;
                }
                _ => return None,
            }
        }
        if width != 8 || p != 2 || v != 6 {
            return None;
        }
        let marker = (0u8..=255).find(|&b| (b & mask).count_ones() == 1 && b.count_ones() >= 5)?;
        Some(Self::Custom(Pattern { mask, bits, marker }))
    }

    pub fn padding(self, draw: u8) -> u8 {
        match self {
            Self::Ascii => 32 + (draw & 31),
            Self::Entropy => (if draw & 8 == 0 { 128 } else { 16 }) | (draw & 7),
            Self::Custom(p) => {
                // The 22 six-bit words with at least four set bits, times two marker bits.
                const WORDS: [u8; 22] = [
                    15, 23, 27, 29, 30, 31, 39, 43, 45, 46, 47, 51, 53, 54, 55, 57, 58, 59, 60, 61,
                    62, 63,
                ];
                let low = p.mask & p.mask.wrapping_neg();
                let drop = if draw & 1 == 0 { low } else { p.mask ^ low };
                p.pack(WORDS[usize::from(draw >> 1) % WORDS.len()]) ^ drop
            }
        }
    }

    fn marker(self) -> u8 {
        match self {
            Self::Entropy => 128,
            Self::Ascii => 63,
            Self::Custom(p) => p.marker,
        }
    }

    const fn hint(self, code: u8) -> u8 {
        match self {
            Self::Entropy => (code & 15) | ((code & 48) << 1),
            Self::Ascii if code == 63 => b'\n',
            Self::Ascii => 64 | code,
            Self::Custom(p) => p.pack(code),
        }
    }
    fn group(self, b: u8) -> Option<u8> {
        match self {
            Self::Entropy if b & 0x90 == 0 => Some((b & 15) | ((b >> 1) & 48)),
            Self::Ascii if b == b'\n' => Some(63),
            Self::Ascii if b & 64 != 0 => Some(b & 63),
            Self::Custom(p) if b & p.mask == p.mask => Some(p.unpack(b)),
            _ => None,
        }
    }

    // Invert the 64 canonical symbols. Packed ASCII also accepts aliases with
    // bit 6 set, whereas a classic puzzle containing one must be rejected.
    const fn symbols(self) -> [u8; 256] {
        let mut map = [PADDING; 256];
        let mut i = 0;
        while i < 64 {
            map[self.hint(i) as usize] = i;
            i += 1;
        }
        map
    }
}

const PADDING: u8 = 0xff;
const INVALID: u8 = 0xfe;
static ENTROPY: [u8; 256] = Layout::Entropy.symbols();
static CLASSIC_ASCII: [u8; 256] = ascii_symbols(false);
static PACKED_ASCII: [u8; 256] = ascii_symbols(true);

const fn ascii_symbols(packed: bool) -> [u8; 256] {
    let mut map = Layout::Ascii.symbols();
    let mut i = 127;
    while i < 256 {
        if i & 64 != 0 {
            map[i] = if packed { (i & 63) as u8 } else { INVALID };
        }
        i += 1;
    }
    map
}

/// Only used to reproduce the protocol's public permutation, never for secrets.
fn shuffle(grids: &mut [u16], seed: i64) {
    let mut x = seed.rem_euclid(i32::MAX as i64);
    if x == 0 {
        x = 89482311;
    }
    let mut next = || {
        x = (x * 48271) % i32::MAX as i64;
        x as u64
    };
    for _ in 0..20 {
        next();
    }
    let mut state = seed::SEED.map(|word| word as u64 ^ (next() << 40) ^ (next() << 20) ^ next());
    let mut tap = 0;
    for n in (2..=grids.len() as u32).rev() {
        let index = loop {
            tap = (tap + 606) % 607;
            let feed = (tap + 334) % 607;
            state[feed] = state[feed].wrapping_add(state[tap]);
            let draw = (state[feed] >> 31) as u32;
            let product = u64::from(draw) * u64::from(n);
            if product as u32 >= n.wrapping_neg() % n {
                break (product >> 32) as usize;
            }
        };
        grids.swap(n as usize - 1, index);
    }
}

#[cfg(test)]
fn enumerate(grids: &mut Vec<[u8; 16]>, grid: &mut [u8; 16], used: &mut [u8; 12], pos: usize) {
    if pos == 16 {
        grids.push(*grid);
        return;
    }
    let row = pos / 4;
    let col = 4 + pos % 4;
    let block = 8 + (row / 2) * 2 + (pos % 4) / 2;
    let mut free = 15 & !(used[row] | used[col] | used[block]);
    while free != 0 {
        let v = free.trailing_zeros() as u8;
        let bit = 1 << v;
        free ^= bit;
        grid[pos] = v;
        for i in [row, col, block] {
            used[i] |= bit;
        }
        enumerate(grids, grid, used, pos + 1);
        for i in [row, col, block] {
            used[i] ^= bit;
        }
    }
}

// Each first-row permutation preserves the positions and order of every
// unique four-cell puzzle. Only the values at those positions change.
#[derive(Clone, Copy)]
struct Grid {
    start: u16,
    end: u16,
    hints: [u8; 16],
}

// Permute the four nibble offsets once at compile time. The order of the
// Fisher-Yates choices must match the original draw for every layout.
const CLUE_SHIFTS: [[u8; 4]; 24] = {
    let mut orders = [[0, 4, 8, 12]; 24];
    let mut i = 0;
    while i < orders.len() {
        let mut choice = i;
        let mut n = 4;
        while n > 1 {
            orders[i].swap(n - 1, choice % n);
            choice /= n;
            n -= 1;
        }
        i += 1;
    }
    orders
};

/// Index all 288 grids, including the 32 unused codes, when checking uniqueness.
struct Puzzles {
    candidates: [[u64; 5]; 64],
    positions: [u16; 1072],
    grids: [Grid; 288],
}

static PUZZLES: Puzzles = inventory::build();

impl Puzzles {
    fn clues(&self, index: usize, draw: u32) -> [u8; 4] {
        let grid = &self.grids[index];
        let options = &self.positions[grid.start as usize..grid.end as usize];
        let packed = options[(draw / 24) as usize % options.len()];
        CLUE_SHIFTS[draw as usize % 24].map(|shift| grid.hints[usize::from((packed >> shift) & 15)])
    }

    const fn solve(&self, clues: [u8; 4]) -> Option<usize> {
        let [a, b, c, d] = clues;
        let (mut words, mut bits) = (0u8, 0u64);
        let mut k = 0;
        while k < 5 {
            let mask = self.candidates[a as usize][k]
                & self.candidates[b as usize][k]
                & self.candidates[c as usize][k]
                & self.candidates[d as usize][k];
            words |= ((mask != 0) as u8) << k;
            bits |= mask;
            k += 1;
        }
        // Exactly one nonempty word and one bit in that word. Checking both
        // rejects solutions at the same bit position in different words.
        if words.is_power_of_two() && bits.is_power_of_two() {
            Some((64 * words.trailing_zeros() + bits.trailing_zeros()) as usize)
        } else {
            None
        }
    }
}

/// Every target shares the read-only inventory. Only the permutation and its
/// inverse depend on the key, and neither needs a heap allocation.
pub struct Table {
    order: [u16; 288],
    inverse: [u16; 288],
}

impl Table {
    pub fn new(key: &str) -> Self {
        let mut order = core::array::from_fn(|i| i as u16);
        shuffle(
            &mut order,
            i64::from_be_bytes(Sha256::digest(key.as_bytes())[..8].try_into().unwrap()),
        );
        let mut inverse = [0; 288];
        for (i, &grid) in order.iter().enumerate() {
            inverse[grid as usize] = i as u16;
        }
        Self { order, inverse }
    }

    fn solve(&self, clues: [u8; 4]) -> Option<u8> {
        let index = PUZZLES.solve(clues)?;
        self.inverse[index].try_into().ok()
    }

    /// `draw` chooses a puzzle and one of its 24 clue orders.
    pub fn encode(&self, layout: Layout, byte: u8, draw: u32) -> [u8; 4] {
        let i = self.order[byte as usize] as usize;
        PUZZLES.clues(i, draw).map(|v| layout.hint(v))
    }
}

/// Incremental decoding across arbitrary socket and record boundaries.
#[derive(Default)]
pub struct Decoder {
    clues: [u8; 4],
    used: usize,
    bits: u16,
    count: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidPuzzle;

impl Decoder {
    /// Append the entire fragment's decoded bytes. Pass the same layout and
    /// table (or `None` for packed input) for every fragment in a direction.
    pub fn decode(
        &mut self,
        layout: Layout,
        classic: Option<&Table>,
        wire: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), InvalidPuzzle> {
        self.consume(layout, classic, wire, |byte| {
            out.push(byte);
            true
        })?;
        Ok(())
    }

    /// Decode without allocation. Returns (wire bytes consumed, bytes written).
    /// Submit the remaining suffix again with space for more output, even if
    /// it contains only padding or a packed alignment marker. An empty output
    /// consumes nothing. Discard this stream and its output on `InvalidPuzzle`.
    pub fn decode_into(
        &mut self,
        layout: Layout,
        classic: Option<&Table>,
        wire: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), InvalidPuzzle> {
        if out.is_empty() {
            return Ok((0, 0));
        }
        let mut written = 0;
        let consumed = self.consume(layout, classic, wire, |byte| {
            out[written] = byte;
            written += 1;
            written < out.len()
        })?;
        Ok((consumed, written))
    }

    fn consume(
        &mut self,
        layout: Layout,
        classic: Option<&Table>,
        wire: &[u8],
        emit: impl FnMut(u8) -> bool,
    ) -> Result<usize, InvalidPuzzle> {
        let custom;
        let map = match layout {
            Layout::Ascii if classic.is_some() => &CLASSIC_ASCII,
            Layout::Ascii => &PACKED_ASCII,
            Layout::Entropy => &ENTROPY,
            // Do not build a table for every one-byte read. Larger fragments
            // amortize the inversion without growing the per-stream state.
            Layout::Custom(_) if wire.len() < 128 => {
                return self.groups(
                    classic,
                    wire,
                    layout.marker(),
                    |b| layout.group(b).unwrap_or(PADDING),
                    emit,
                );
            }
            Layout::Custom(_) => {
                custom = layout.symbols();
                &custom
            }
        };
        self.groups(classic, wire, layout.marker(), |b| map[b as usize], emit)
    }

    fn groups(
        &mut self,
        classic: Option<&Table>,
        wire: &[u8],
        marker: u8,
        symbol: impl Fn(u8) -> u8,
        mut emit: impl FnMut(u8) -> bool,
    ) -> Result<usize, InvalidPuzzle> {
        if let Some(table) = classic {
            for (i, &b) in wire.iter().enumerate() {
                let group = symbol(b);
                match group {
                    PADDING => continue,
                    INVALID => return Err(InvalidPuzzle),
                    _ => (),
                }
                self.clues[self.used] = group;
                self.used += 1;
                if self.used == 4 {
                    self.used = 0;
                    if !emit(table.solve(self.clues).ok_or(InvalidPuzzle)?) {
                        return Ok(i + 1);
                    }
                }
            }
        } else {
            for (i, &b) in wire.iter().enumerate() {
                let group = symbol(b);
                if group == PADDING {
                    if b == marker {
                        self.bits = 0;
                        self.count = 0;
                    }
                    continue;
                }
                self.bits = (self.bits << 6) | u16::from(group);
                self.count += 6;
                if self.count >= 8 {
                    self.count -= 8;
                    if !emit((self.bits >> self.count) as u8) {
                        return Ok(i + 1);
                    }
                }
            }
        }
        Ok(wire.len())
    }

    /// Check for a partial four-clue puzzle or a packed group awaiting more
    /// input. Test only after feeding the entire wire suffix at end of stream.
    pub fn incomplete(&self) -> bool {
        self.used != 0 || self.count != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_four_cell_assignment_has_the_expected_solution_count() {
        // Count the matching grids directly, independently of the candidate
        // masks. Include impossible and ambiguous assignments too.
        let mut grids = Vec::new();
        enumerate(&mut grids, &mut [0; 16], &mut [0; 12], 0);
        for a in 0..13 {
            for b in a + 1..14 {
                for c in b + 1..15 {
                    for d in c + 1..16 {
                        let mut counts = [0u16; 256];
                        let mut last = [0; 256];
                        for (index, grid) in grids.iter().enumerate() {
                            let values = usize::from(
                                grid[a] | (grid[b] << 2) | (grid[c] << 4) | (grid[d] << 6),
                            );
                            counts[values] += 1;
                            last[values] = index;
                        }
                        for (values, count) in counts.into_iter().enumerate() {
                            let clues = core::array::from_fn(|i| {
                                let digit = (values >> (2 * i)) & 3;
                                (16 * digit + [a, b, c, d][i]) as u8
                            });
                            assert_eq!(PUZZLES.solve(clues), (count == 1).then_some(last[values]));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn wire_tables_keep_ascii_aliases_exclusive_to_packed_groups() {
        for b in 0..=255u8 {
            let ascii = Layout::Ascii.group(b);
            assert_eq!(PACKED_ASCII[b as usize], ascii.unwrap_or(PADDING));
            let classic = if b >= 127 && ascii.is_some() {
                INVALID
            } else {
                ascii.unwrap_or(PADDING)
            };
            assert_eq!(CLASSIC_ASCII[b as usize], classic);
            assert_eq!(
                ENTROPY[b as usize],
                Layout::Entropy.group(b).unwrap_or(PADDING)
            );
        }
        let table = Table::new("aliases");
        for alias in [127, 192, 255] {
            let mut d = Decoder::default();
            assert_eq!(
                d.decode_into(Layout::Ascii, Some(&table), &[alias], &mut [0]),
                Err(InvalidPuzzle)
            );
            let mut out = [0; 2];
            let mut d = Decoder::default();
            assert_eq!(
                d.decode_into(Layout::Ascii, None, &[alias, 64, 63], &mut out),
                Ok((3, 1))
            );
            assert_eq!(out[0], alias << 2);
            assert!(!d.incomplete());
        }
    }

    #[test]
    fn relabeled_clues_match_exhaustive_enumeration() {
        let puzzles = &PUZZLES;
        let mut grids = Vec::new();
        enumerate(&mut grids, &mut [0; 16], &mut [0; 12], 0);
        assert_eq!(grids.len(), 288);
        assert_eq!(core::mem::size_of::<Puzzles>(), 10464);
        assert_eq!(core::mem::size_of::<Table>(), 1152);
        let mut total = 0;
        for (i, grid) in grids.iter().enumerate() {
            for (pos, &digit) in grid.iter().enumerate() {
                assert_eq!(puzzles.grids[i].hints[pos], digit * 16 + pos as u8);
                for value in 0..4 {
                    let mask = puzzles.candidates[value * 16 + pos][i / 64];
                    assert_eq!(mask & (1 << (i % 64)) != 0, value == digit as usize);
                }
            }
            let mut choice = 0;
            for a in 0..13 {
                for b in a + 1..14 {
                    for c in b + 1..15 {
                        for d in c + 1..16 {
                            let clues = [a, b, c, d].map(|p| grid[p] * 16 + p as u8);
                            if puzzles.solve(clues) == Some(i) {
                                for order in 0..24 {
                                    let mut expected = clues;
                                    let mut permutation = order;
                                    for n in (2..=4).rev() {
                                        expected.swap(n - 1, permutation % n);
                                        permutation /= n;
                                    }
                                    assert_eq!(
                                        puzzles.clues(i, (choice * 24 + order) as u32),
                                        expected
                                    );
                                }
                                choice += 1;
                            }
                        }
                    }
                }
            }
            assert_eq!(
                choice,
                usize::from(puzzles.grids[i].end - puzzles.grids[i].start)
            );
            total += choice;
        }
        assert_eq!(total, 25_728);
    }

    #[test]
    fn fixed_decode_resumes_at_each_classic_and_packed_boundary() {
        let table = Table::new("fixed input");
        for layout in [
            Layout::Entropy,
            Layout::Ascii,
            Layout::custom("xpxvvpvv").unwrap(),
        ] {
            let expected = b"abcdef";
            let mut clues = Vec::new();
            for (i, &byte) in expected.iter().enumerate() {
                for hint in table.encode(layout, byte, i as u32) {
                    clues.extend([layout.padding(i as u8), hint]);
                }
            }
            // Independent six-bit groups for "a", "bc", "def". Only the
            // first two writes have residual bits and require a marker.
            let mut packed = Vec::new();
            for groups in [&[24, 16][..], &[24, 38, 12], &[25, 6, 21, 38]] {
                packed.extend(groups.iter().map(|&v| layout.hint(v)));
                if groups.len() != 4 {
                    packed.push(layout.marker());
                }
            }
            for (wire, mode) in [(&clues, Some(&table)), (&packed, None)] {
                for boundary in 0..=wire.len() {
                    for room in 1..=expected.len() {
                        let mut decoder = Decoder::default();
                        let mut result = Vec::new();
                        for mut input in [&wire[..boundary], &wire[boundary..]] {
                            while !input.is_empty() {
                                let mut out = [0xaa; 7];
                                assert_eq!(
                                    decoder.decode_into(layout, mode, input, &mut []),
                                    Ok((0, 0))
                                );
                                let (n, count) = decoder
                                    .decode_into(layout, mode, input, &mut out[..room])
                                    .unwrap();
                                assert!(n > 0 && count <= room);
                                assert!(out[count..].iter().all(|&v| v == 0xaa));
                                result.extend_from_slice(&out[..count]);
                                input = &input[n..];
                            }
                        }
                        assert_eq!(result, expected);
                        assert!(!decoder.incomplete());
                    }
                    let mut decoder = Decoder::default();
                    let mut first = [0; 2];
                    let (n, written) = decoder
                        .decode_into(layout, mode, &wire[..boundary], &mut first)
                        .unwrap();
                    let mut output = first[..written].to_vec();
                    decoder
                        .decode(layout, mode, &wire[n..], &mut output)
                        .unwrap();
                    assert_eq!(output, expected);
                    assert!(!decoder.incomplete());
                }
            }
            let mut decoder = Decoder::default();
            assert_eq!(
                decoder.decode_into(layout, None, &packed[..2], &mut [0]),
                Ok((2, 1))
            );
            assert!(decoder.incomplete());
            assert_eq!(
                decoder.decode_into(layout, None, &packed[2..3], &mut [0]),
                Ok((1, 0))
            );
            assert!(!decoder.incomplete());
            assert_eq!(
                decoder.decode_into(layout, Some(&table), &[layout.hint(0); 4], &mut [0]),
                Err(InvalidPuzzle)
            );
        }
    }

    #[test]
    fn all_bytes_survive_fragmentation_and_padding() {
        let table = Table::new("test");
        for invalid in ["", "xpxvvpv", "xxxppvvv", "xppvpvvx", "pvvxvvxa"] {
            assert!(Layout::custom(invalid).is_none());
        }
        for layout in [
            Layout::Entropy,
            Layout::Ascii,
            Layout::custom("XPXV VPVV").unwrap(),
            Layout::custom("vvvvppxx").unwrap(),
        ] {
            let mut decoder = Decoder::default();
            let mut out = Vec::new();
            for v in 0..=255u8 {
                for b in table.encode(layout, v, 0x12345 + u32::from(v)) {
                    decoder
                        .decode(layout, Some(&table), &[layout.padding(v), b], &mut out)
                        .unwrap();
                }
            }
            assert!(out.into_iter().eq(0..=255));
            assert!(!decoder.incomplete());
            assert_eq!(
                decoder.decode(layout, Some(&table), &[layout.hint(0); 4], &mut Vec::new()),
                Err(InvalidPuzzle)
            );
        }
    }
}
