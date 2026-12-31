//! Nonblocking TUN egress with bounds on both packet bytes and queue metadata.
//!
//! A full device queue drops packets, as a network interface may. TCP retains
//! unacknowledged data and retransmits; blocking here could prevent its ACKs
//! from being processed. A disconnected writer remains a terminal error.

use bytes::{Bytes, BytesMut};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

pub const MAX_QUEUED_BYTES: usize = 1024 * 1024;
pub const MAX_QUEUED_PACKETS: usize = 512;
// Matches the largest packet representable by the platform TUN adapters.
pub const MAX_PACKET_BYTES: usize = u16::MAX as usize;

#[derive(Default)]
pub(super) struct QueueDepth(AtomicU32);

impl QueueDepth {
    // Current depth and interval peak share one word so resetting the peak
    // cannot lose a producer update. Both queue capacities fit in 16 bits.
    pub(super) fn reserve(&self, capacity: u16) -> bool {
        let mut current = self.0.load(Ordering::Relaxed);
        loop {
            let depth = current as u16;
            if depth >= capacity {
                return false;
            }
            let depth = depth + 1;
            let peak = ((current >> 16) as u16).max(depth);
            let next = (u32::from(peak) << 16) | u32::from(depth);
            match self
                .0
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(updated) => current = updated,
            }
        }
    }

    pub(super) fn release(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }

    #[cfg(any(windows, test))]
    pub(super) fn sample(&self) -> (u16, u16) {
        let mut current = self.0.load(Ordering::Relaxed);
        loop {
            let depth = current as u16;
            let next = (u32::from(depth) << 16) | u32::from(depth);
            match self
                .0
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return (depth, (current >> 16) as u16),
                Err(updated) => current = updated,
            }
        }
    }
}

#[derive(Default)]
pub(super) struct ByteBudget(AtomicUsize);

impl ByteBudget {
    pub(super) fn reserve(&self, length: usize, limit: usize) -> bool {
        let mut used = self.used();
        loop {
            let Some(total) = used.checked_add(length).filter(|&total| total <= limit) else {
                return false;
            };
            match self
                .0
                .compare_exchange_weak(used, total, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
    }

    pub(super) fn release(&self, length: usize) {
        self.0.fetch_sub(length, Ordering::AcqRel);
    }

    pub(super) fn used(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

struct Budget {
    bytes: ByteBudget,
    full: AtomicU64,
    oversized: AtomicU64,
    closed: AtomicBool,
    waiting: QueueDepth,
    capacity: u16,
}

impl Budget {
    fn new(capacity: u16) -> Self {
        Self {
            bytes: ByteBudget::default(),
            full: 0.into(),
            oversized: 0.into(),
            closed: false.into(),
            waiting: QueueDepth::default(),
            capacity,
        }
    }

    fn admit(&self, length: usize) -> bool {
        if length > MAX_PACKET_BYTES {
            self.oversized.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self.bytes.reserve(length, MAX_QUEUED_BYTES) {
            if self.waiting.reserve(self.capacity) {
                return true;
            }
            self.bytes.release(length);
        }
        self.full.fetch_add(1, Ordering::Relaxed);
        false
    }
}

/// A queued packet owns exactly its payload, never a larger shared read buffer.
/// Its reservation lasts until the writer finishes with it, including I/O.
pub struct QueuedPacket {
    bytes: Box<[u8]>,
    budget: Arc<Budget>,
    waiting: bool,
}
impl Deref for QueuedPacket {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
impl Drop for QueuedPacket {
    fn drop(&mut self) {
        if self.waiting {
            self.budget.waiting.release();
        }
        let length = self.bytes.len();
        drop(std::mem::take(&mut self.bytes));
        self.budget.bytes.release(length);
    }
}

/// A best-effort packet sink. `Ok(())` means the writer is alive, not delivery.
/// Legacy caller-owned channels remain supported by the stack constructors;
/// platform TUN devices always use the bounded channel below.
#[derive(Clone)]
pub struct PacketSender(Sender);
#[derive(Clone)]
enum Sender {
    Bounded(mpsc::SyncSender<QueuedPacket>, Arc<Budget>),
    Legacy(mpsc::Sender<BytesMut>),
}
impl From<mpsc::Sender<BytesMut>> for PacketSender {
    fn from(sender: mpsc::Sender<BytesMut>) -> Self {
        Self(Sender::Legacy(sender))
    }
}
impl PacketSender {
    pub fn send(&self, packet: BytesMut) -> Result<(), mpsc::SendError<BytesMut>> {
        let (sender, budget) = match &self.0 {
            Sender::Bounded(sender, budget) => (sender, budget),
            Sender::Legacy(sender) => return sender.send(packet),
        };
        if budget.closed.load(Ordering::Acquire) {
            return Err(mpsc::SendError(packet));
        }
        if !budget.admit(packet.len()) {
            return Ok(());
        }
        // Vec can take over a unique allocation. Shared slices are copied by
        // bytes, and the boxed slice caps the retained storage at the payload length.
        let bytes = Vec::from(packet).into_boxed_slice();
        enqueue(sender, budget, bytes).map_err(|error| mpsc::SendError(Bytes::from(error.0).into()))
    }

    pub(crate) fn send_owned(&self, packet: Vec<u8>) -> Result<(), mpsc::SendError<()>> {
        let (sender, budget) = match &self.0 {
            Sender::Bounded(sender, budget) => (sender, budget),
            Sender::Legacy(sender) => {
                return sender
                    .send(Bytes::from(packet).into())
                    .map_err(|_| mpsc::SendError(()));
            }
        };
        if budget.closed.load(Ordering::Acquire) {
            return Err(mpsc::SendError(()));
        }
        if !budget.admit(packet.len()) {
            return Ok(());
        }
        enqueue(sender, budget, packet.into_boxed_slice()).map_err(|_| mpsc::SendError(()))
    }

    /// Includes packets currently held by the writer, not only waiting packets.
    pub fn retained_bytes(&self) -> Option<usize> {
        match &self.0 {
            Sender::Bounded(_, budget) => Some(budget.bytes.used()),
            Sender::Legacy(_) => None,
        }
    }
    pub fn dropped_packets(&self) -> u64 {
        match &self.0 {
            Sender::Bounded(_, budget) => {
                budget.full.load(Ordering::Relaxed) + budget.oversized.load(Ordering::Relaxed)
            }
            Sender::Legacy(_) => 0,
        }
    }

    #[cfg(windows)]
    pub(super) fn sample_queue(&self) -> Option<(u64, u64, u16, u16)> {
        let Sender::Bounded(_, budget) = &self.0 else {
            return None;
        };
        let (depth, peak) = budget.waiting.sample();
        Some((
            budget.full.load(Ordering::Relaxed),
            budget.oversized.load(Ordering::Relaxed),
            depth,
            peak,
        ))
    }
}

fn enqueue(
    sender: &mpsc::SyncSender<QueuedPacket>,
    budget: &Arc<Budget>,
    bytes: Box<[u8]>,
) -> Result<(), mpsc::SendError<Box<[u8]>>> {
    let packet = QueuedPacket {
        bytes,
        budget: Arc::clone(budget),
        waiting: true,
    };
    match sender.try_send(packet) {
        Ok(()) => Ok(()),
        Err(mpsc::TrySendError::Full(_)) => {
            budget.full.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Err(mpsc::TrySendError::Disconnected(mut packet)) => {
            let bytes = std::mem::take(&mut packet.bytes);
            packet.budget.bytes.release(bytes.len());
            Err(mpsc::SendError(bytes))
        }
    }
}

pub struct PacketReceiver {
    receiver: mpsc::Receiver<QueuedPacket>,
    budget: Arc<Budget>,
}
impl PacketReceiver {
    pub fn recv(&self) -> Result<QueuedPacket, mpsc::RecvError> {
        self.receiver.recv().map(dequeued)
    }

    pub fn try_recv(&self) -> Result<QueuedPacket, mpsc::TryRecvError> {
        self.receiver.try_recv().map(dequeued)
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<QueuedPacket, mpsc::RecvTimeoutError> {
        self.receiver.recv_timeout(timeout).map(dequeued)
    }
}
impl Drop for PacketReceiver {
    fn drop(&mut self) {
        self.budget.closed.store(true, Ordering::Release);
    }
}

fn dequeued(mut packet: QueuedPacket) -> QueuedPacket {
    packet.waiting = false;
    packet.budget.waiting.release();
    packet
}

pub fn channel(packets: usize) -> (PacketSender, PacketReceiver) {
    let capacity = packets.clamp(1, MAX_QUEUED_PACKETS);
    let budget = Arc::new(Budget::new(capacity as u16));
    let (sender, receiver) = mpsc::sync_channel(capacity);
    (
        PacketSender(Sender::Bounded(sender, Arc::clone(&budget))),
        PacketReceiver { receiver, budget },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_packet_is_queued_without_copying() {
        let (sender, receiver) = channel(1);
        let packet = vec![0x42; 1400];
        let address = packet.as_ptr();
        sender.send_owned(packet).unwrap();
        let queued = receiver.recv().unwrap();
        assert_eq!(queued.as_ptr(), address);
        assert_eq!(sender.retained_bytes(), Some(1400));
        drop(queued);
        assert_eq!(sender.retained_bytes(), Some(0));
    }

    #[test]
    fn unique_bytes_are_queued_without_copying() {
        let (sender, receiver) = channel(1);
        let packet = BytesMut::zeroed(1400);
        let address = packet.as_ptr();
        sender.send(packet).unwrap();
        let queued = receiver.recv().unwrap();
        assert_eq!(queued.as_ptr(), address);
        assert_eq!(sender.retained_bytes(), Some(1400));
        drop(queued);
        assert_eq!(sender.retained_bytes(), Some(0));
    }

    #[test]
    fn enqueue_racing_with_receiver_close_releases_the_reservation_and_returns_bytes() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let budget = Arc::new(Budget::new(1));
        let bytes: Box<[u8]> = b"packet"[..].into();
        assert!(budget.admit(bytes.len()));
        drop(receiver);
        assert_eq!(&*enqueue(&sender, &budget, bytes).unwrap_err().0, b"packet");
        assert_eq!(budget.bytes.used(), 0);
        assert_eq!(budget.waiting.sample(), (0, 1));
    }

    #[test]
    fn peak_spans_the_sample_boundary_and_excludes_packets_held_by_the_writer() {
        let (sender, receiver) = channel(2);
        sender.send_owned(vec![1]).unwrap();
        sender.send_owned(vec![2]).unwrap();
        sender.send_owned(vec![3]).unwrap();
        let first = receiver.recv().unwrap();
        assert_eq!(sender.dropped_packets(), 1);
        assert_eq!(sender.retained_bytes(), Some(2));
        assert_eq!(receiver.budget.waiting.sample(), (1, 2));
        assert_eq!(receiver.budget.waiting.sample(), (1, 1));
        drop(first);
        drop(receiver);
        let Sender::Bounded(_, budget) = sender.0 else {
            unreachable!()
        };
        assert_eq!(budget.waiting.sample(), (0, 1));
    }

    #[test]
    fn slow_writer_cannot_retain_more_than_the_byte_budget() {
        let (sender, receiver) = channel(MAX_QUEUED_PACKETS);
        for _ in 0..1000 {
            sender.send(BytesMut::from(&[42; 16384][..])).unwrap();
        }
        assert_eq!(sender.retained_bytes(), Some(MAX_QUEUED_BYTES));
        assert_eq!(sender.dropped_packets(), 936);
        let packet = receiver.recv_timeout(Duration::ZERO).unwrap();
        assert_eq!(packet.len(), 16384);
        assert_eq!(sender.retained_bytes(), Some(MAX_QUEUED_BYTES));
        drop(packet);
        assert_eq!(sender.retained_bytes(), Some(MAX_QUEUED_BYTES - 16384));
        sender.send(BytesMut::from(&[7; 16384][..])).unwrap();
        assert_eq!(sender.retained_bytes(), Some(MAX_QUEUED_BYTES));
        drop(receiver);
        assert_eq!(sender.retained_bytes(), Some(0));
        assert!(sender.send(BytesMut::from(&b"closed"[..])).is_err());
    }

    #[test]
    fn packet_count_and_small_slices_do_not_retain_large_backing_buffers() {
        let (sender, receiver) = channel(2);
        let mut backing = BytesMut::with_capacity(8 * 1024 * 1024);
        backing.extend_from_slice(b"abc");
        sender.send(backing.split_to(3)).unwrap();
        sender.send(BytesMut::new()).unwrap();
        sender.send(BytesMut::new()).unwrap();
        assert_eq!(sender.dropped_packets(), 1);
        assert_eq!(sender.retained_bytes(), Some(3));
        let packet = receiver.recv_timeout(Duration::ZERO).unwrap();
        assert_eq!(&*packet, b"abc");
        assert_eq!(packet.bytes.len(), 3);
        drop(backing);
        drop(packet);
        assert_eq!(sender.retained_bytes(), Some(0));
    }

    #[test]
    fn oversized_packets_are_dropped_before_device_length_conversion() {
        let (sender, receiver) = channel(1);
        sender
            .send(BytesMut::from(&vec![1; MAX_PACKET_BYTES + 1][..]))
            .unwrap();
        assert_eq!(sender.retained_bytes(), Some(0));
        assert_eq!(sender.dropped_packets(), 1);
        assert!(matches!(
            receiver.recv_timeout(Duration::ZERO),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }

    #[test]
    fn concurrent_producers_share_one_budget_and_stop_without_blocking() {
        let (sender, receiver) = channel(MAX_QUEUED_PACKETS);
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let sender = sender.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        sender.send(BytesMut::from(&[1; 8192][..])).unwrap();
                        assert!(sender.retained_bytes().unwrap() <= MAX_QUEUED_BYTES);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(sender.retained_bytes(), Some(MAX_QUEUED_BYTES));
        drop(receiver);
        assert_eq!(sender.retained_bytes(), Some(0));
    }
}
