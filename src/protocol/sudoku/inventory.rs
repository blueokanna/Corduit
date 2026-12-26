//! Generate the key-independent inventory in read-only storage, including on
//! targets without a process-wide allocator or startup synchronization.
use super::{Grid, Puzzles};

pub(super) const fn build() -> Puzzles {
    let mut puzzles = Puzzles {
        candidates: [[0; 5]; 64],
        positions: [0; 1072],
        grids: [Grid {
            start: 0,
            end: 0,
            hints: [0; 16],
        }; 288],
    };
    let mut count = 0;
    puzzles.enumerate(&mut count, [0; 16], [0; 12], 0);
    assert!(count == puzzles.grids.len());
    // The first twelve grids begin with 0, 1, 2, 3. Any other first row
    // defines a relabeling of those digits and preserves the clue positions.
    let mut end = 0;
    let mut i = 0;
    while i < 12 {
        puzzles.grids[i].start = end;
        end = puzzles.collect(i, end);
        puzzles.grids[i].end = end;
        i += 1;
    }
    assert!(end as usize == puzzles.positions.len());
    while i < count {
        let grid = puzzles.grids[i].hints;
        let mut source = 0;
        loop {
            assert!(source < 12);
            let base = puzzles.grids[source];
            let mut p = 4;
            while p < 16 && grid[p] >> 4 == grid[(base.hints[p] >> 4) as usize] >> 4 {
                p += 1;
            }
            if p == 16 {
                puzzles.grids[i].start = base.start;
                puzzles.grids[i].end = base.end;
                break;
            }
            source += 1;
        }
        i += 1;
    }
    puzzles
}

impl Puzzles {
    // Traverse in wire order. Each recursive call owns its row, column and
    // block masks so a sibling never sees another branch's assignments.
    const fn enumerate(
        &mut self,
        count: &mut usize,
        mut hints: [u8; 16],
        used: [u8; 12],
        pos: usize,
    ) {
        if pos == 16 {
            let i = *count;
            self.grids[i].hints = hints;
            let mut p = 0;
            while p < 16 {
                self.candidates[hints[p] as usize][i / 64] |= 1 << (i % 64);
                p += 1;
            }
            *count += 1;
            return;
        }
        let row = pos / 4;
        let col = 4 + pos % 4;
        let block = 8 + (row / 2) * 2 + (pos % 4) / 2;
        let mut free = 15 & !(used[row] | used[col] | used[block]);
        while free != 0 {
            let digit = free.trailing_zeros() as u8;
            let bit = 1 << digit;
            free ^= bit;
            hints[pos] = digit * 16 + pos as u8;
            let mut next = used;
            next[row] |= bit;
            next[col] |= bit;
            next[block] |= bit;
            self.enumerate(count, hints, next, pos + 1);
        }
    }

    // Pack four cell indices into one word in lexicographic order.
    const fn collect(&mut self, index: usize, mut end: u16) -> u16 {
        let grid = self.grids[index].hints;
        let mut a = 0;
        while a < 13 {
            let mut b = a + 1;
            while b < 14 {
                let mut c = b + 1;
                while c < 15 {
                    let mut d = c + 1;
                    while d < 16 {
                        if let Some(solution) = self.solve([grid[a], grid[b], grid[c], grid[d]]) {
                            assert!(solution == index);
                            self.positions[end as usize] =
                                (a | (b << 4) | (c << 8) | (d << 12)) as u16;
                            end += 1;
                        }
                        d += 1;
                    }
                    c += 1;
                }
                b += 1;
            }
            a += 1;
        }
        end
    }
}
