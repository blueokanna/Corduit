//! Bounded, cumulative-ACK TCP sender for the local TUN peer.
//!
//! Keep bytes until acknowledged: a successful write to the TUN device does
//! not mean the application's socket accepted the segment. No window scaling
//! is negotiated by this stack, so the peer window is the raw 16-bit value.

use alloc::collections::VecDeque;
use core::time::Duration;

#[cfg(feature = "std")]
pub type Timestamp = std::time::Instant;
#[cfg(not(feature = "std"))]
pub type Timestamp = u64;

#[cfg(feature = "std")]
fn timestamp_after(now: Timestamp, duration: Duration) -> Timestamp {
    now + duration
}

#[cfg(not(feature = "std"))]
fn timestamp_after(now: Timestamp, duration: Duration) -> Timestamp {
    now.saturating_add(duration.as_millis().min(u128::from(u64::MAX)) as u64)
}

const INITIAL_RTO: Duration = Duration::from_millis(300);
const MAX_RTO: Duration = Duration::from_secs(8);

pub struct Segment {
    pub seq: u32,
    pub len: usize,
    pub fin: bool,
}

/// Loss recovery for the oldest unacknowledged byte. Only an advancing ACK
/// permits a new round of fast retransmission.
#[derive(Clone, Copy)]
enum Recovery {
    Counting(u8),
    Probe,
    Pending,
    Retried,
}

pub struct SendQueue {
    bytes: VecDeque<u8>,
    capacity: usize,
    base: u32,
    next: u32,
    window: u32,
    window_seq: Option<u32>,
    window_ack: u32,
    deadline: Option<Timestamp>,
    rto: Duration,
    recovery: Recovery,
    eof: bool,
    fin_seq: Option<u32>,
    fin_acked: bool,
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl SendQueue {
    pub fn new(sequence: u32, capacity: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            capacity,
            base: sequence,
            next: sequence,
            window: 0,
            window_seq: None,
            window_ack: sequence,
            deadline: None,
            rto: INITIAL_RTO,
            recovery: Recovery::Counting(0),
            eof: false,
            fin_seq: None,
            fin_acked: false,
        }
    }

    pub fn next_sequence(&self) -> u32 {
        self.next
    }
    pub fn fin_sent(&self) -> bool {
        self.fin_seq.is_some()
    }
    #[cfg(test)]
    pub fn fin_acked(&self) -> bool {
        self.fin_acked
    }
    pub fn outstanding(&self) -> bool {
        self.base != self.next
    }
    pub fn deadline(&self) -> Option<Timestamp> {
        self.deadline
    }
    pub fn remaining(&self) -> usize {
        self.capacity.saturating_sub(self.bytes.len())
    }
    pub fn can_read(&self) -> bool {
        !self.eof && self.remaining() > 0 && self.bytes.len() < self.window.max(1) as usize
    }
    pub fn finish(&mut self) {
        self.eof = true;
    }
    pub fn clear(&mut self) {
        self.bytes = VecDeque::new();
    }
    pub fn has_idle_storage(&self) -> bool {
        self.bytes.is_empty() && self.bytes.capacity() != 0
    }
    pub fn release_idle_storage(&mut self) {
        if self.bytes.is_empty() {
            self.clear();
        }
    }

    pub fn enqueue(&mut self, data: &[u8]) -> bool {
        if self.eof || data.len() > self.remaining() {
            return false;
        }
        let needed = self.bytes.len() + data.len();
        if needed > self.bytes.capacity() {
            let size = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.capacity);
            self.bytes.reserve_exact(size - self.bytes.len());
        }
        self.bytes.extend(data);
        true
    }

    /// Borrow a segment before the next ACK can advance the queue head.
    pub fn payload(&self, segment: &Segment) -> [&[u8]; 2] {
        if segment.len == 0 {
            return [&[], &[]];
        }
        let offset = segment.seq.wrapping_sub(self.base) as usize;
        let (front, back) = self.bytes.as_slices();
        if offset >= front.len() {
            let start = offset - front.len();
            return [&back[start..start + segment.len], &[]];
        }
        let n = segment.len.min(front.len() - offset);
        [&front[offset..offset + n], &back[..segment.len - n]]
    }

    /// Report whether the relay has work to do. A partial ACK moves the timer
    /// later, so the existing wakeup can recheck it without a separate signal.
    pub fn on_ack(
        &mut self,
        seq: u32,
        ack: u32,
        window: u16,
        pure_ack: bool,
        now: Timestamp,
    ) -> bool {
        if before(ack, self.base) || before(self.next, ack) {
            return false;
        }
        let was_readable = self.can_read();
        let old_window = self.window;
        let current = self
            .window_seq
            .is_none_or(|old| before(old, seq) || (old == seq && !before(ack, self.window_ack)));
        if current {
            self.window = window as u32;
            self.window_seq = Some(seq);
            self.window_ack = ack;
        }
        let acknowledged = ack.wrapping_sub(self.base) as usize;
        if acknowledged == 0 {
            if !current {
                return false;
            }
            if old_window == self.window {
                if pure_ack
                    && self.window != 0
                    && self.outstanding()
                    && !self.fin_sent()
                    && let Recovery::Counting(count) = self.recovery
                {
                    if count == 2 {
                        self.recovery = Recovery::Pending;
                        return true;
                    }
                    self.recovery = Recovery::Counting(count + 1);
                }
                return false;
            }
            match self.recovery {
                Recovery::Probe if self.window != 0 => {
                    // The peer reopened without accepting the probe byte.
                    self.recovery = Recovery::Pending;
                    self.rto = INITIAL_RTO;
                    return true;
                }
                Recovery::Pending if self.window == 0 => self.recovery = Recovery::Probe,
                Recovery::Counting(_) => self.recovery = Recovery::Counting(0),
                _ => (),
            }
        } else {
            self.bytes.drain(..acknowledged.min(self.bytes.len()));
            self.base = ack;
            self.fin_acked = self.fin_seq.is_some_and(|fin| ack == fin.wrapping_add(1));
            self.recovery = Recovery::Counting(0);
            self.rto = INITIAL_RTO;
            let previous = self.deadline;
            self.deadline = self.outstanding().then_some(timestamp_after(now, self.rto));
            if self.deadline.is_some() && self.deadline < previous {
                return true;
            }
        }
        let in_flight = self.next.wrapping_sub(self.base) as usize;
        let can_send = self.bytes.len() > in_flight && in_flight < self.window.max(1) as usize;
        can_send || (!was_readable && self.can_read()) || (self.eof && self.bytes.is_empty())
    }

    pub fn next_segment(&mut self, now: Timestamp, mss: usize) -> Option<Segment> {
        let mss = mss.max(1);
        let in_flight = self.next.wrapping_sub(self.base) as usize;
        let immediate = matches!(self.recovery, Recovery::Pending);
        if in_flight > 0 && (immediate || self.deadline.is_some_and(|deadline| now >= deadline)) {
            let fin = self.fin_seq == Some(self.base);
            let count = if fin {
                0
            } else {
                in_flight
                    .min(self.bytes.len())
                    .min(mss)
                    .min(self.window.max(1) as usize)
            };
            self.recovery = if self.window == 0 && !fin {
                Recovery::Probe
            } else {
                Recovery::Retried
            };
            if !immediate {
                self.rto = (self.rto * 2).min(MAX_RTO);
            }
            self.deadline = Some(timestamp_after(now, self.rto));
            return Some(Segment {
                seq: self.base,
                len: count,
                fin,
            });
        }
        if self.fin_seq.is_some() {
            return None;
        }
        let available = (self.window as usize).saturating_sub(in_flight);
        let unsent = self.bytes.len().saturating_sub(in_flight);
        if unsent > 0 {
            let allowance = if self.window == 0 && in_flight == 0 {
                self.recovery = Recovery::Probe;
                1
            } else {
                available
            };
            let count = unsent.min(mss).min(allowance);
            if count == 0 {
                return None;
            }
            let segment = Segment {
                seq: self.next,
                len: count,
                fin: false,
            };
            self.next = self.next.wrapping_add(count as u32);
            if self.deadline.is_none() {
                self.deadline = Some(timestamp_after(now, self.rto));
            }
            return Some(segment);
        }
        if self.eof && self.bytes.is_empty() && available > 0 && !self.fin_acked {
            self.fin_seq = Some(self.next);
            let segment = Segment {
                seq: self.next,
                len: 0,
                fin: true,
            };
            self.next = self.next.wrapping_add(1);
            self.deadline = Some(timestamp_after(now, self.rto));
            return Some(segment);
        }
        if self.eof
            && self.window == 0
            && self.bytes.is_empty()
            && self.deadline.is_none_or(|deadline| now >= deadline)
        {
            self.deadline = Some(timestamp_after(now, self.rto));
            self.rto = (self.rto * 2).min(MAX_RTO);
            return Some(Segment {
                seq: self.next.wrapping_sub(1),
                len: 0,
                fin: false,
            });
        }
        None
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::time::Instant;

    impl SendQueue {
        fn acknowledge(&mut self, seq: u32, ack: u32, window: u16, now: Instant) -> bool {
            self.on_ack(seq, ack, window, true, now)
        }
    }

    fn next_bytes(queue: &mut SendQueue, now: Instant, mss: usize) -> Vec<u8> {
        let segment = queue.next_segment(now, mss).unwrap();
        queue.payload(&segment).concat()
    }

    #[test]
    fn ack_wakes_blocked_reads_and_pending_sends_but_skips_idle_updates() {
        let now = Instant::now();
        let mut queue = SendQueue::new(100, 8);
        assert!(!queue.acknowledge(1, 100, 8, now));
        assert!(queue.enqueue(b"ab"));
        assert_eq!(next_bytes(&mut queue, now, 8), b"ab");
        assert!(!queue.acknowledge(2, 100, 8, now));
        assert!(!queue.acknowledge(3, 102, 8, now));
        assert!(queue.can_read());

        assert!(queue.enqueue(b"abcdefgh"));
        assert_eq!(next_bytes(&mut queue, now, 8), b"abcdefgh");
        assert!(!queue.can_read());
        assert!(queue.acknowledge(4, 110, 8, now));
        assert!(queue.can_read());

        assert!(!queue.acknowledge(5, 110, 0, now));
        assert!(queue.enqueue(b"xy"));
        assert_eq!(next_bytes(&mut queue, now, 8), b"x");
        assert!(queue.acknowledge(6, 110, 8, now));
        assert_eq!(next_bytes(&mut queue, now, 8), b"x");
        assert_eq!(next_bytes(&mut queue, now, 8), b"y");
        queue.finish();
        assert!(queue.acknowledge(7, 112, 8, now));
        assert!(queue.next_segment(now, 8).unwrap().fin);
    }

    #[test]
    fn wrapped_payload_survives_partial_ack_and_retransmission() {
        let now = Instant::now();
        let start = u32::MAX - 6;
        let mut queue = SendQueue::new(start, 8);
        queue.acknowledge(1, start, 8, now);
        assert!(queue.enqueue(b"abcdefgh"));
        assert_eq!(next_bytes(&mut queue, now, 5), b"abcde");
        queue.acknowledge(1, start + 5, 8, now);
        assert!(queue.enqueue(b"ijklm"));
        let wrapped = queue.next_segment(now, 6).unwrap();
        assert_eq!(queue.payload(&wrapped), [&b"fgh"[..], &b"ijk"[..]]);
        assert_eq!(next_bytes(&mut queue, now, 6), b"lm");
        queue.acknowledge(1, u32::MAX, 8, now);
        assert_eq!(next_bytes(&mut queue, now + INITIAL_RTO, 6), b"ghijkl");
    }

    #[test]
    fn lost_segments_and_partial_acks_preserve_exact_bytes() {
        let now = Instant::now();
        let mut queue = SendQueue::new(u32::MAX - 3, 16);
        queue.acknowledge(10, u32::MAX - 3, 5, now);
        assert!(queue.enqueue(b"abcdefgh"));
        assert_eq!(next_bytes(&mut queue, now, 3), b"abc");
        assert_eq!(next_bytes(&mut queue, now, 3), b"de");
        assert!(queue.next_segment(now, 3).is_none());
        assert_eq!(next_bytes(&mut queue, now + INITIAL_RTO, 3), b"abc");
        queue.acknowledge(10, u32::MAX - 1, 5, now + INITIAL_RTO);
        assert_eq!(next_bytes(&mut queue, now + INITIAL_RTO, 3), b"fg");
        queue.acknowledge(10, 1, 5, now + INITIAL_RTO);
        assert_eq!(next_bytes(&mut queue, now + INITIAL_RTO, 3), b"h");
        queue.acknowledge(10, 4, 5, now);
        assert_eq!(queue.remaining(), 16);
        assert!(!queue.outstanding());
    }

    #[test]
    fn closed_window_probes_recover_after_a_lost_window_update() {
        let now = Instant::now();
        let mut queue = SendQueue::new(100, 8);
        queue.acknowledge(10, 100, 0, now);
        assert!(queue.enqueue(b"payload"));
        let probe = queue.next_segment(now, 1400).unwrap();
        assert_eq!((probe.seq, queue.payload(&probe)[0]), (100, &b"p"[..]));
        assert!(queue.next_segment(now, 1400).is_none());
        let retry = queue.next_segment(now + INITIAL_RTO, 1400).unwrap();
        assert_eq!((retry.seq, queue.payload(&retry)[0]), (100, &b"p"[..]));
        queue.acknowledge(10, 101, 8, now);
        assert_eq!(next_bytes(&mut queue, now, 1400), b"ayload");
        assert!(!queue.enqueue(b"overflow"));
    }

    #[test]
    fn fin_waits_for_payload_ack_and_is_retransmitted() {
        let now = Instant::now();
        let mut queue = SendQueue::new(100, 8);
        queue.acknowledge(10, 100, 8, now);
        assert!(queue.enqueue(b"data"));
        queue.finish();
        assert!(!queue.next_segment(now, 1400).unwrap().fin);
        assert!(queue.next_segment(now, 1400).is_none());
        queue.acknowledge(10, 104, 8, now);
        let fin = queue.next_segment(now, 1400).unwrap();
        assert!(fin.fin);
        assert_eq!(fin.seq, 104);
        assert!(queue.next_segment(now + INITIAL_RTO, 1400).unwrap().fin);
        queue.acknowledge(10, 105, 8, now);
        assert!(queue.fin_acked());
        assert!(queue.next_segment(now + MAX_RTO, 1400).is_none());
    }

    #[test]
    fn future_acks_and_stale_window_updates_are_ignored() {
        let now = Instant::now();
        let mut queue = SendQueue::new(100, 8);
        queue.acknowledge(20, 100, 4, now);
        assert!(queue.enqueue(b"abcdefgh"));
        queue.acknowledge(21, 108, 65535, now);
        queue.acknowledge(19, 100, 65535, now);
        assert_eq!(next_bytes(&mut queue, now, 1400), b"abcd");
        assert!(queue.next_segment(now, 1400).is_none());
    }
}
