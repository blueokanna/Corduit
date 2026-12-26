//! Keep the first datagrams together until their shared ClientHello can be
//! routed. Dropping the association or expiring the timer frees every packet.
use crate::common::timer::{self, TimerHandle};
use crate::flow::sniff::initial::Message;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 256;
const MAX_WIRE: usize = 32 * 1024;
const MAX_PACKETS: usize = 24;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct Flight {
    pub message: Message,
    pub packets: Vec<Box<[u8]>>,
    bytes: usize,
    started: Option<Instant>,
    permit: Option<Permit>,
}

pub(super) struct Pending {
    value: Arc<Mutex<Option<Flight>>>,
    _expiry: TimerHandle,
}

impl Pending {
    pub fn store(mut flight: Flight, packet: &[u8]) -> Option<Self> {
        if flight.packets.len() >= MAX_PACKETS || packet.len() > MAX_WIRE - flight.bytes {
            return None;
        }
        if flight.permit.is_none() {
            ACTIVE
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < MAX_PENDING).then_some(n + 1)
                })
                .ok()?;
            flight.permit = Some(Permit);
        }
        let remaining =
            TIMEOUT.checked_sub(flight.started.get_or_insert_with(Instant::now).elapsed())?;
        flight.bytes += packet.len();
        flight.packets.push(packet.into());
        let value = Arc::new(Mutex::new(Some(flight)));
        let weak = Arc::downgrade(&value);
        let expiry = timer::after(remaining, move || {
            if let Some(data) = weak.upgrade() {
                data.lock().take();
            }
        });
        Some(Self {
            value,
            _expiry: expiry,
        })
    }

    pub fn take(self) -> Option<Flight> {
        self.value
            .lock()
            .take()
            .filter(|f| f.started.is_some_and(|t| t.elapsed() < TIMEOUT))
    }
}

#[cfg(test)]
#[test]
fn sniffer_quic_pending_limits_are_independent_of_retransmits() {
    let mut f = Flight::default();
    for _ in 0..MAX_PACKETS {
        f = Pending::store(f, &[0; 1200]).unwrap().take().unwrap();
    }
    assert!(Pending::store(f, &[0; 1200]).is_none());
    assert!(Pending::store(Flight::default(), &vec![0; MAX_WIRE + 1]).is_none());
    let stale = Flight {
        started: Some(Instant::now() - TIMEOUT),
        ..Default::default()
    };
    assert!(Pending::store(stale, &[0; 1200]).is_none());
}
