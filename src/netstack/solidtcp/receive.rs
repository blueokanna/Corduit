//! Sparse TCP receive reassembly. All offsets are relative to RCV.NXT and
//! bounded by the unscaled receive window, including across sequence wrap.

use alloc::boxed::Box;
use alloc::collections::VecDeque;

const MAX_FRAGMENTS: usize = 128;

struct Fragment {
    seq: u32,
    data: Box<[u8]>,
}

impl Fragment {
    fn offset(&self, next: u32) -> usize {
        self.seq.wrapping_sub(next) as usize
    }
}

#[derive(Default)]
pub struct Reassembly {
    fragments: VecDeque<Fragment>,
    bytes: usize,
    fin: Option<u32>,
}

impl Reassembly {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn has_idle_storage(&self) -> bool {
        self.fragments.is_empty() && self.fragments.capacity() != 0
    }

    pub fn release_idle_storage(&mut self) {
        if self.fragments.is_empty() {
            self.fragments = VecDeque::new();
        }
    }

    /// Queue future bytes and borrow the in-order prefix directly from the
    /// packet. Closing a gap never requires another fragment slot.
    pub fn accept<'a>(&mut self, next: u32, seq: u32, data: &'a [u8], window: usize) -> &'a [u8] {
        let span = self
            .fin
            .map_or(window, |fin| window.min(fin.wrapping_sub(next) as usize));
        let offset = seq.wrapping_sub(next) as i32;
        if offset > 0 {
            let len = data.len().min(span.saturating_sub(offset as usize));
            if len != 0 {
                self.insert(next, seq, &data[..len]);
            }
            return &[];
        }
        let fresh = data
            .get(offset.unsigned_abs() as usize..)
            .unwrap_or_default();
        &fresh[..fresh.len().min(span)]
    }

    pub fn remember_fin(&mut self, next: u32, seq: u32, window: usize) {
        let end = seq.wrapping_sub(next) as usize;
        if self.fin.is_some() || end > window {
            return;
        }
        self.fin = Some(seq);
        while let Some(last) = self.fragments.back_mut() {
            let start = last.offset(next);
            if start >= end {
                self.bytes -= last.data.len();
                self.fragments.pop_back();
            } else {
                if last.data.len() > end - start {
                    self.bytes -= last.data.len() - (end - start);
                    last.data = last.data[..end - start].into();
                }
                break;
            }
        }
    }

    pub fn take_fin(&mut self, next: u32) -> bool {
        self.fin.take_if(|&mut seq| seq == next).is_some()
    }

    /// Store only uncovered ranges. The caller bounds the right edge by the
    /// space left after ordered uploads, so every hole can still be filled.
    fn insert(&mut self, next: u32, seq: u32, data: &[u8]) {
        let start = seq.wrapping_sub(next) as usize;
        let end = start + data.len();
        let mut cursor = start;
        let mut index = self
            .fragments
            .partition_point(|part| part.offset(next) + part.data.len() <= start);
        while cursor < end && self.fragments.len() < MAX_FRAGMENTS {
            let gap_end = match self.fragments.get(index) {
                Some(part) if part.offset(next) <= cursor => {
                    cursor = part.offset(next) + part.data.len();
                    index += 1;
                    continue;
                }
                Some(part) => end.min(part.offset(next)),
                None => end,
            };
            self.fragments.insert(
                index,
                Fragment {
                    seq: next.wrapping_add(cursor as u32),
                    data: data[cursor - start..gap_end - start].into(),
                },
            );
            self.bytes += gap_end - cursor;
            cursor = gap_end;
            index += 1;
        }
    }

    /// Prefer previously accepted bytes where the new prefix overlaps a fragment.
    pub fn pop_ready(&mut self, next: u32, prefix_len: usize) -> Option<(usize, Box<[u8]>)> {
        let gap = self.fragments.front()?.offset(next);
        if gap > prefix_len {
            return None;
        }
        let part = self.fragments.pop_front()?;
        self.bytes -= part.data.len();
        Some((gap, part.data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_fragments_are_bounded_and_retired_in_sequence_order() {
        let mut queue = Reassembly::default();
        let next = u32::MAX - 60;
        for i in (1..=MAX_FRAGMENTS as u32).rev() {
            queue.insert(next, next.wrapping_add(i), &[i as u8]);
        }
        queue.insert(next, next.wrapping_add(150), b"extra");
        assert_eq!(queue.bytes(), MAX_FRAGMENTS);
        assert!(queue.pop_ready(next, 0).is_none());
        assert_eq!(queue.accept(next, next, b"x", 256), b"x");
        for i in 1..=MAX_FRAGMENTS as u32 {
            let (gap, bytes) = queue.pop_ready(next.wrapping_add(i), 0).unwrap();
            assert_eq!(gap, 0);
            assert_eq!(&*bytes, &[i as u8]);
        }
        assert_eq!(queue.bytes(), 0);
    }
}
