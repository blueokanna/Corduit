use crate::common::timer::{self, TimerHandle};
use crate::netstack::packet_queue::{PacketSender, QueueDepth};
use nextjson::NsonSerialize;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, WIN32_ERROR};
use wintun_bindings::{Error, Packet, Session};

#[derive(Clone, Copy, Debug, Default, NsonSerialize)]
pub struct WindowsTunIoCounters {
    pub driver_received: u64,
    pub driver_read_wakes: u64,
    pub ingress_queue_full: u64,
    /// Egress admission rejected by either the byte or packet budget.
    pub egress_queue_full: u64,
    pub egress_oversized: u64,
    pub driver_send_ring_full: u64,
    pub driver_send_errors: u64,
    /// Packets committed by WintunSendPacket. This counts delivery to the driver.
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
    pub(super) ingress: QueueDepth,
    pub(super) ingress_closed: AtomicBool,
    pub(super) driver_received: AtomicU64,
    driver_read_wakes: AtomicU64,
    pub(super) ingress_queue_full: AtomicU64,
    pub(super) driver_send_ring_full: AtomicU64,
    pub(super) driver_send_errors: AtomicU64,
    pub(super) driver_sent: AtomicU64,
    pub(super) driver_sent_bytes: AtomicU64,
    latest: Mutex<Option<WindowsTunIoSample>>,
}

impl IoStats {
    pub(super) fn receive(&self, session: &Arc<Session>) -> Result<Packet, Error> {
        loop {
            // Match the bindings' spin budget before waiting on the read event.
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
            let (ingress_depth, ingress_peak) = stats.ingress.sample();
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

fn has_code(error: &Error, code: WIN32_ERROR) -> bool {
    matches!(error, Error::Io(error) if error.raw_os_error() == Some(code.0 as i32))
}

pub(super) fn session_ended(error: &Error) -> bool {
    matches!(error, Error::ShuttingDown) || has_code(error, ERROR_HANDLE_EOF)
}

pub(super) fn ring_full(error: &Error) -> bool {
    has_code(error, ERROR_BUFFER_OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn classifies_driver_status_without_rendering_localized_errors() {
        let eof = Error::from(io::Error::from_raw_os_error(ERROR_HANDLE_EOF.0 as i32));
        let overflow = Error::from(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW.0 as i32));
        assert!(session_ended(&eof));
        assert!(session_ended(&Error::ShuttingDown));
        assert!(!session_ended(&overflow));
        assert!(ring_full(&overflow));
        assert!(!ring_full(&eof));
        assert!(!ring_full(&Error::from("ERROR_BUFFER_OVERFLOW")));
    }
}
