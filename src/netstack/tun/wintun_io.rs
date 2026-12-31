use crate::common::timer::{self, TimerHandle};
use crate::netstack::packet_queue::{self, PacketSender};
use crate::wintun::{Packet, Session};
use bytes::BytesMut;
use nextjson::NsonSerialize;
use parking_lot::Mutex;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak, mpsc};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_INVALID_DATA, ERROR_OPERATION_ABORTED,
};

/// Size each direction for a burst of MTU-sized packets, capped at 4 MiB.
pub(super) fn ring_capacity(mtu: u16) -> u32 {
    crate::wintun::ring_capacity(mtu, packet_queue::MAX_QUEUED_PACKETS as u16).min(4 * 1024 * 1024)
}

#[derive(Clone, Copy, Debug, Default, NsonSerialize)]
pub struct WindowsTunIoCounters {
    pub driver_received: u64,
    pub driver_read_wakes: u64,
    /// Ingress rejected by the slot limit, byte budget or reserved DNS headroom.
    pub ingress_queue_full: u64,
    /// Egress admission rejected by either the byte or packet budget.
    pub egress_queue_full: u64,
    pub egress_oversized: u64,
    pub driver_send_ring_full: u64,
    pub driver_send_errors: u64,
    /// Packets published to the outgoing ring. This counts delivery to the driver.
    pub driver_sent: u64,
    pub driver_sent_bytes: u64,
}

#[derive(Clone, Copy, Debug, NsonSerialize)]
pub struct WindowsTunIoSample {
    pub sample: u64,
    pub elapsed_ms: u64,
    pub totals: WindowsTunIoCounters,
    pub interval: WindowsTunIoCounters,
    pub ingress_depth: u16,
    pub ingress_peak: u16,
    pub egress_depth: u16,
    pub egress_peak: u16,
}

#[derive(Default)]
pub(super) struct IoStats {
    ingress: super::IngressBudget,
    pub(super) ingress_closed: AtomicBool,
    driver_received: AtomicU64,
    driver_read_wakes: AtomicU64,
    ingress_queue_full: AtomicU64,
    pub(super) driver_send_ring_full: AtomicU64,
    pub(super) driver_send_errors: AtomicU64,
    pub(super) driver_sent: AtomicU64,
    pub(super) driver_sent_bytes: AtomicU64,
    latest: Mutex<Option<WindowsTunIoSample>>,
}

/// The stack can keep its receiver across a device restart. A weak reference
/// wakes an idle reader on disconnect without pinning the old driver mapping.
pub(super) struct Ingress<T> {
    stats: Arc<IoStats>,
    session: Weak<Session>,
    length: fn(&T) -> usize,
}

impl Ingress<BytesMut> {
    pub(super) fn new(stats: Arc<IoStats>, session: &Arc<Session>) -> Self {
        Self {
            stats,
            session: Arc::downgrade(session),
            length: BytesMut::len,
        }
    }
}

impl<T> Ingress<T> {
    pub(super) fn release(&self, packet: &T) {
        self.stats.ingress.release((self.length)(packet));
    }
}

impl<T> Drop for Ingress<T> {
    fn drop(&mut self) {
        self.stats.ingress_closed.store(true, Ordering::Release);
        if let Some(session) = self.session.upgrade()
            && let Err(error) = session.shutdown()
        {
            tracing::warn!(%error, "Failed to wake the Wintun reader on disconnect");
        }
    }
}

impl IoStats {
    /// Admission precedes the copy. Every failed enqueue returns both credits.
    pub(super) fn forward(
        &self,
        sender: &mpsc::SyncSender<BytesMut>,
        slab: &mut super::PacketSlab,
        packet: &[u8],
    ) -> bool {
        self.driver_received.fetch_add(1, Ordering::Relaxed);
        match slab.forward_copy(sender, &self.ingress, packet) {
            Ok(true) => (),
            Ok(false) => {
                self.ingress_queue_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(()) => return false,
        }
        true
    }

    pub(super) fn receive<'a>(&self, session: &'a Session) -> io::Result<Packet<'a>> {
        loop {
            for _ in 0..5 {
                if let Some(packet) = session.try_receive()? {
                    return Ok(packet);
                }
            }
            session.wait_read()?;
            self.driver_read_wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn latest(&self) -> Option<WindowsTunIoSample> {
        *self.latest.lock()
    }

    pub(super) fn observe(self: &Arc<Self>, egress: PacketSender) -> TimerHandle {
        let mut sample = 0;
        let mut previous = WindowsTunIoCounters::default();
        let mut last = Instant::now();
        let weak = Arc::downgrade(self);
        timer::every(Duration::from_secs(1), move || {
            let Some(stats) = weak.upgrade() else {
                return;
            };
            let Some((full, oversized, egress_depth, egress_peak)) = egress.sample_queue() else {
                return;
            };
            let (ingress_depth, ingress_peak) = stats.ingress.depth.sample();
            let totals = WindowsTunIoCounters {
                driver_received: stats.driver_received.load(Ordering::Relaxed),
                driver_read_wakes: stats.driver_read_wakes.load(Ordering::Relaxed),
                ingress_queue_full: stats.ingress_queue_full.load(Ordering::Relaxed),
                egress_queue_full: full,
                egress_oversized: oversized,
                driver_send_ring_full: stats.driver_send_ring_full.load(Ordering::Relaxed),
                driver_send_errors: stats.driver_send_errors.load(Ordering::Relaxed),
                driver_sent: stats.driver_sent.load(Ordering::Relaxed),
                driver_sent_bytes: stats.driver_sent_bytes.load(Ordering::Relaxed),
            };
            let interval = WindowsTunIoCounters {
                driver_received: totals
                    .driver_received
                    .wrapping_sub(previous.driver_received),
                driver_read_wakes: totals
                    .driver_read_wakes
                    .wrapping_sub(previous.driver_read_wakes),
                ingress_queue_full: totals
                    .ingress_queue_full
                    .wrapping_sub(previous.ingress_queue_full),
                egress_queue_full: totals
                    .egress_queue_full
                    .wrapping_sub(previous.egress_queue_full),
                egress_oversized: totals
                    .egress_oversized
                    .wrapping_sub(previous.egress_oversized),
                driver_send_ring_full: totals
                    .driver_send_ring_full
                    .wrapping_sub(previous.driver_send_ring_full),
                driver_send_errors: totals
                    .driver_send_errors
                    .wrapping_sub(previous.driver_send_errors),
                driver_sent: totals.driver_sent.wrapping_sub(previous.driver_sent),
                driver_sent_bytes: totals
                    .driver_sent_bytes
                    .wrapping_sub(previous.driver_sent_bytes),
            };
            let now = Instant::now();
            sample += 1;
            *stats.latest.lock() = Some(WindowsTunIoSample {
                sample,
                elapsed_ms: now.duration_since(last).as_millis() as u64,
                totals,
                interval,
                ingress_depth,
                ingress_peak,
                egress_depth,
                egress_peak,
            });
            last = now;
            previous = totals;
        })
    }
}

pub(super) fn session_ended(error: &io::Error) -> bool {
    match error.raw_os_error().map(|code| code as u32) {
        Some(ERROR_HANDLE_EOF | ERROR_OPERATION_ABORTED) => true,
        Some(ERROR_INVALID_DATA) => {
            tracing::error!(%error, "Invalid Wintun ring state, stopping the session");
            true
        }
        _ => false,
    }
}

pub(super) fn ring_full(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32)
}

#[cfg(test)]
mod tests {
    use super::super::{PacketSlab, SendReceiver};
    use super::*;

    #[test]
    fn mtu_scales_both_rings_within_the_session_budget() {
        assert_eq!(ring_capacity(super::super::DEFAULT_TUN_MTU), 1024 * 1024);
        assert_eq!(ring_capacity(1500), 1024 * 1024);
        assert_eq!(ring_capacity(4000), 2 * 1024 * 1024);
        assert_eq!(ring_capacity(9000), 4 * 1024 * 1024);
        assert_eq!(ring_capacity(u16::MAX), 4 * 1024 * 1024);
    }

    #[test]
    fn byte_pressure_preserves_dns_headroom_and_rejects_before_copying() {
        use crate::netstack::solidtcp::packet::build_ipv4_udp;
        use std::net::Ipv4Addr;

        let stats = IoStats::default();
        let mut slab = PacketSlab::default();
        let (sender, receiver) = mpsc::sync_channel(super::super::TUN_RX_QUEUE_CAPACITY);
        let jumbo = vec![0x45; packet_queue::MAX_PACKET_BYTES];
        for _ in 0..12 {
            assert!(stats.forward(&sender, &mut slab, &jumbo));
        }
        assert!(stats.forward(&sender, &mut slab, &[0x45; 1400]));
        assert_eq!(slab.0.capacity(), 0);
        assert_eq!(stats.ingress_queue_full.load(Ordering::Relaxed), 1);
        let dns = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 3000, 53, &[0; 12]);
        assert!(stats.forward(&sender, &mut slab, &dns));
        assert_eq!(stats.ingress.depth.sample(), (13, 13));
        assert_eq!(stats.ingress.bytes.used(), 12 * jumbo.len() + dns.len());
        for _ in 0..12 {
            let packet = receiver.try_recv().unwrap();
            assert_eq!(packet.capacity(), jumbo.len());
            stats.ingress.release(packet.len());
        }
        let packet = receiver.try_recv().unwrap();
        assert_eq!(&packet[..], &dns[..]);
        stats.ingress.release(packet.len());
        assert_eq!(stats.ingress.bytes.used(), 0);
        assert!(stats.forward(&sender, &mut slab, &jumbo));
    }

    #[test]
    fn every_dequeue_and_failed_enqueue_returns_both_credits() {
        let stats = Arc::new(IoStats::default());
        let session = Arc::new(Session::unregistered());
        let (sender, rx) = mpsc::sync_channel(1);
        let mut receiver = SendReceiver::new(rx);
        receiver.ingress = Some(Ingress::new(Arc::clone(&stats), &session));
        let mut slab = PacketSlab::default();
        assert!(stats.forward(&sender, &mut slab, b"one"));
        assert!(stats.forward(&sender, &mut slab, b"rejected"));
        assert_eq!(stats.ingress.bytes.used(), 3);
        assert_eq!(&receiver.try_recv().unwrap()[..], b"one");
        assert!(receiver.try_recv().is_err());
        assert!(stats.forward(&sender, &mut slab, b"two"));
        assert_eq!(&receiver.recv().unwrap()[..], b"two");
        assert!(stats.forward(&sender, &mut slab, b"three"));
        assert_eq!(
            &receiver.recv_timeout(Duration::ZERO).unwrap()[..],
            b"three"
        );
        drop(receiver);
        assert!(!stats.forward(&sender, &mut slab, b"closed"));
        assert_eq!(stats.ingress.depth.sample().0, 0);
        assert_eq!(stats.ingress.bytes.used(), 0);
        assert_eq!(stats.ingress_queue_full.load(Ordering::Relaxed), 1);
        assert!(stats.ingress_closed.load(Ordering::Acquire));
        assert!(session.shutdown_signalled());
    }

    #[test]
    fn outstanding_receiver_cannot_pin_a_closed_session() {
        let session = Arc::new(Session::unregistered());
        let ingress = Ingress::new(Arc::default(), &session);
        drop(session);
        assert!(ingress.session.upgrade().is_none());
    }

    #[test]
    fn classifies_driver_status_without_rendering_localized_errors() {
        for code in [
            ERROR_HANDLE_EOF,
            ERROR_OPERATION_ABORTED,
            ERROR_INVALID_DATA,
        ] {
            let error = io::Error::from_raw_os_error(code as i32);
            assert!(session_ended(&error));
            assert!(!ring_full(&error));
        }
        let overflow = io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32);
        assert!(ring_full(&overflow));
        assert!(!session_ended(&overflow));
        assert!(!ring_full(&io::Error::other("ERROR_BUFFER_OVERFLOW")));
    }
}
