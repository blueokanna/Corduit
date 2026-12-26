//! Reassembly after the transport has checked flow control and final size.
//! The decoder owns each frame. Keep its allocation on the ordered path and
//! coalesce short writes so a byte at a time cannot pin a descriptor per byte.
use std::collections::{BTreeMap, VecDeque};

const MAX_GAPS: usize = 1024;
const SMALL: usize = 512;

/// Disjoint, non-adjacent runs above the readable prefix. A ring lets a
/// reverse-order burst grow at the front without copying the entire suffix
/// each time. Neither STREAM nor CRYPTO allocates for holes between runs.
#[derive(Default)]
pub(super) struct Gaps(BTreeMap<u64, VecDeque<u8>>);

impl Gaps {
    /// The caller bounds the end offset and total span. At the run limit,
    /// duplicates and segments joining existing runs must still be accepted.
    pub(super) fn insert(&mut self, offset: u64, data: Vec<u8>) -> bool {
        if data.is_empty() {
            return true;
        }
        let end = offset + data.len() as u64;
        let mut start = offset;
        let mut run = VecDeque::from(data);
        if let Some((&left, bytes)) = self.0.range(..=offset).next_back() {
            let through = left + bytes.len() as u64;
            if through >= end {
                return true;
            }
            if through >= offset {
                let mut prefix = self.0.remove(&left).unwrap();
                run.drain(..(through - offset) as usize);
                prefix.append(&mut run);
                run = prefix;
                start = left;
            }
        }
        while let Some((&right, _)) = self.0.range(start..=end).next() {
            let mut suffix = self.0.remove(&right).unwrap();
            let overlap = (end - right) as usize;
            if overlap >= suffix.len() {
                continue;
            }
            suffix.drain(..overlap);
            if suffix.len() > run.len() {
                // VecDeque rotates the shorter side. Prepend a whole frame
                // without shifting the accumulated suffix on every arrival.
                let added = run.len();
                suffix.append(&mut run);
                suffix.rotate_right(added);
                run = suffix;
            } else {
                run.append(&mut suffix);
            }
            break;
        }
        if self.0.len() == MAX_GAPS {
            return false;
        }
        self.0.insert(start, run);
        true
    }

    pub(super) fn take_ready(&mut self, through: u64) -> Option<Vec<u8>> {
        while let Some(entry) = self.0.first_entry() {
            let overlap = through.checked_sub(*entry.key())?;
            let mut bytes = entry.remove();
            if overlap < bytes.len() as u64 {
                bytes.drain(..overlap as usize);
                return Some(bytes.into());
            }
        }
        None
    }
}

#[derive(Default)]
pub(super) struct ReceiveQueue {
    ready: VecDeque<Vec<u8>>,
    head: usize,
    len: usize,
    gaps: Gaps,
}

impl ReceiveQueue {
    /// Whether there is anything the caller can read at the current offset.
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub(super) fn is_released(&self) -> bool {
        self.is_empty() && self.ready.capacity() == 0 && self.gaps.0.is_empty()
    }

    pub(super) fn insert(&mut self, read: u64, offset: u64, mut data: Vec<u8>) -> bool {
        let through = read + self.len as u64;
        if offset > through {
            return self.gaps.insert(offset, data);
        }
        let overlap = through - offset;
        if overlap >= data.len() as u64 {
            return true;
        }
        if overlap != 0 {
            data.drain(..overlap as usize);
        }
        self.push(data);
        if self.gaps.0.is_empty() {
            return true;
        }
        while let Some(bytes) = self.gaps.take_ready(read + self.len as u64) {
            self.push(bytes);
        }
        true
    }

    fn push(&mut self, mut bytes: Vec<u8>) {
        self.len += bytes.len();
        if bytes.len() < SMALL
            && let Some(tail) = self.ready.back_mut()
            && tail.len() < SMALL
        {
            if let [byte] = bytes.as_slice() {
                tail.push(*byte);
            } else {
                tail.extend_from_slice(&bytes);
            }
            return;
        }
        // A retransmission can overlap almost the entire frame or gap.
        // Never queue a large allocation for just its last few bytes.
        if bytes.capacity() > bytes.len() * 2 {
            bytes.shrink_to_fit();
        }
        self.ready.push_back(bytes);
    }

    pub(super) fn read(&mut self, mut dst: impl bytes::BufMut, limit: usize) -> usize {
        let limit = limit.min(dst.remaining_mut());
        let mut n = 0;
        while n < limit
            && let Some(chunk) = self.ready.front_mut()
        {
            let bytes = &chunk[self.head..];
            let take = bytes.len().min(limit - n);
            dst.put_slice(&bytes[..take]);
            n += take;
            self.head += take;
            if self.head == chunk.len() {
                self.ready.pop_front();
                self.head = 0;
            } else if self.head >= 16 * 1024 && self.head >= chunk.len() / 2 {
                // A gap can grow to the full receive window. Compact it
                // geometrically as credit is returned to other streams.
                chunk.drain(..self.head);
                chunk.shrink_to_fit();
                self.head = 0;
            }
        }
        self.len -= n;
        if self.ready.capacity() > 64 && self.ready.len() < self.ready.capacity() / 4 {
            self.ready.shrink_to(self.ready.len() * 2);
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_frames_keep_their_allocations_across_partial_reads() {
        let mut queue = ReceiveQueue::default();
        let mut expected = Vec::new();
        for i in 0..80 {
            let data = vec![i; 1152];
            let pointer = data.as_ptr();
            let start = expected.len() as u64;
            expected.extend_from_slice(&data);
            assert!(queue.insert(0, start, data));
            assert_eq!(queue.ready.back().unwrap().as_ptr(), pointer);
        }
        assert_eq!(queue.read(&mut [0u8; 0][..], usize::MAX), 0);
        for part in expected.chunks(2047) {
            let mut out = [0; 2047];
            assert_eq!(queue.read(&mut out[..], usize::MAX), part.len());
            assert_eq!(&out[..part.len()], part);
        }
        assert!(queue.is_empty());
        assert!(queue.ready.capacity() <= 64);
    }

    #[test]
    fn tiny_frames_and_overlapping_retransmissions_bound_retained_storage() {
        let mut queue = ReceiveQueue::default();
        for i in 0..8192 {
            assert!(queue.insert(0, i, vec![i as u8]));
        }
        assert_eq!(queue.ready.len(), 8192 / SMALL);
        let mut out = [0; 8192];
        assert_eq!(queue.read(&mut out[..], usize::MAX), out.len());
        assert!(out.iter().enumerate().all(|(i, &b)| b == i as u8));
        assert!(queue.insert(8192, 0, vec![9; 8193]));
        assert_eq!(queue.ready[0].capacity(), 1);
        assert!(queue.insert(8192, 8193, vec![2; 1 << 18]));
        let mut prefix = Vec::<u8>::new();
        assert_eq!(queue.read(&mut prefix, 1 << 18), 1 << 18);
        assert_eq!(prefix.len(), 1 << 18);
        assert_eq!(queue.ready[0].capacity(), 1);
        assert_eq!(queue.read(&mut out[..], usize::MAX), 1);
        assert_eq!(out[0], 2);
    }

    #[test]
    fn full_gap_table_accepts_duplicates_and_bridges_but_rejects_new_holes() {
        let mut queue = ReceiveQueue::default();
        let base = (1u64 << 62) - 4096;
        let bytes: Vec<_> = (0..MAX_GAPS * 2).map(|n| n as u8).collect();
        for i in (1..bytes.len()).step_by(2) {
            assert!(queue.insert(base, base + i as u64, vec![bytes[i]]));
        }
        assert!(!queue.insert(base, base + 3000, vec![0]));
        assert!(queue.insert(base, base + 1, vec![1]));
        assert!(queue.insert(base, base + 3000, Vec::new()));
        for i in (0..bytes.len()).step_by(2).rev() {
            assert!(queue.insert(base, base + i as u64, vec![bytes[i]]));
        }
        assert!(queue.gaps.0.is_empty());
        let mut out = vec![0; bytes.len()];
        assert_eq!(queue.read(&mut out[..], usize::MAX), out.len());
        assert_eq!(out, bytes);
    }

    #[test]
    fn reverse_order_and_partially_covered_gaps_preserve_only_fresh_bytes() {
        let mut queue = ReceiveQueue::default();
        let bytes: Vec<_> = (0..65536).map(|n| (n % 251) as u8).collect();
        for (i, part) in bytes.chunks(64).enumerate().skip(1).rev() {
            assert!(queue.insert(0, (i * 64) as u64, part.to_vec()));
        }
        assert_eq!(queue.gaps.0.len(), 1);
        assert!(queue.insert(0, 0, bytes[..121].to_vec()));
        let mut out = vec![0; bytes.len()];
        assert_eq!(queue.read(&mut out[..], 113), 113);
        assert!(queue.insert(113, 0, bytes[..112].to_vec()));
        assert_eq!(queue.read(&mut out[113..], usize::MAX), bytes.len() - 113);
        assert_eq!(out, bytes);
        assert!(queue.is_empty());
    }
}
