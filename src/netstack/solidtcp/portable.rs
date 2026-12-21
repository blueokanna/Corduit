//! Platform-independent SolidTCP primitives.
//!
//! These types are the stateful part of the TCP data path that does not need an
//! operating system. A firmware transport supplies a monotonic timestamp,
//! feeds received segments to [`TcpReassembly`], and uses [`TcpSendQueue`] to
//! retain bytes until cumulative acknowledgement. Socket, interrupt and DMA
//! ownership remain with the platform adapter.

pub use super::receive::Reassembly as TcpReassembly;
pub use super::send::{Segment as TcpSegment, SendQueue as TcpSendQueue, Timestamp};

#[cfg(all(test, not(feature = "std")))]
mod tests {
    use super::*;

    #[test]
    fn tick_based_sender_retains_bytes_until_acknowledged() {
        let mut queue = TcpSendQueue::new(100, 8);
        assert!(!queue.on_ack(0, 100, 8, true, 0));
        assert!(queue.enqueue(b"payload"));

        let first = queue.next_segment(0, 4).expect("first segment");
        assert_eq!(first.seq, 100);
        assert_eq!(queue.payload(&first)[0], b"payl");

        let second = queue.next_segment(0, 4).expect("second segment");
        assert_eq!(second.seq, 104);
        assert!(queue.next_segment(299, 4).is_none());
        let retry = queue.next_segment(300, 4).expect("RTO retransmission");
        assert_eq!(retry.seq, 100);
        assert_eq!(queue.payload(&retry)[0], b"payl");

        queue.on_ack(0, 104, 8, true, 300);
        assert_eq!(queue.remaining(), 5);
    }
}
