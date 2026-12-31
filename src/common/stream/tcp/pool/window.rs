//! Reserve a larger receive queue only on busy, owned loopback sockets.
//! Leave Windows receive window autotuning alone on network paths.

use super::super::{BULK_SIZE, TCP_BUFFERS};
use super::Duplex;
use crate::common::budget::{Budget, Permit};
use socket2::SockRef;
use std::net::{IpAddr, TcpStream};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const THRESHOLD: u64 = 128 * 1024;
const QUEUE_SIZE: usize = 1536 * 1024;
const SHARED_QUEUE_SIZE: usize = 2 * 1024 * 1024;
const RETRY_BYTES: u64 = 2 * 1024 * 1024;
const QUIET: Duration = Duration::from_millis(32);
const DIRECTIONS: usize = 24 * 1024 * 1024 / SHARED_QUEUE_SIZE;
static BUDGET: Budget = Budget::new(DIRECTIONS);

// Align long loopback reads to whole send segments. Share the worker one
// large segment at a time when several receive queues are active.
pub(in super::super) fn read_limit(bulk: bool, mss: Option<NonZeroU16>) -> usize {
    limit_with_budget(bulk, mss, &BUDGET)
}

fn limit_with_budget(bulk: bool, mss: Option<NonZeroU16>, budget: &Budget) -> usize {
    if bulk && let Some(segment) = mss {
        let size = usize::from(segment.get());
        if budget.remaining() < DIRECTIONS - 2 {
            return size;
        }
        return BULK_SIZE / size * size;
    }
    BULK_SIZE
}

fn large_segment(value: i32) -> Option<NonZeroU16> {
    let size = NonZeroU16::new(u16::try_from(value).ok()?)?;
    (usize::from(size.get()) > TCP_BUFFERS.size).then_some(size)
}

#[allow(unsafe_code)]
fn send_segment(socket: &TcpStream) -> Option<NonZeroU16> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{IPPROTO_TCP, SOCKET, TCP_MAXSEG, getsockopt};
    use windows::core::PSTR;

    let mut value = 0i32;
    let mut length = size_of::<i32>() as i32;
    // SAFETY: the borrowed socket and both writable integers outlive the
    // synchronous call. TCP_MAXSEG returns a native int and retains no pointers.
    let result = unsafe {
        getsockopt(
            SOCKET(socket.as_raw_socket() as usize),
            IPPROTO_TCP.0,
            TCP_MAXSEG,
            PSTR((&raw mut value).cast()),
            &mut length,
        )
    };
    if result != 0 || length != size_of::<i32>() as i32 {
        return None;
    }
    large_segment(value)
}

#[derive(Default)]
pub(super) struct ReceiveWindows {
    queues: [Window; 2],
    both_loopback: bool,
}

#[derive(Default)]
enum Window {
    Eligible(u64),
    Enlarged {
        original: Option<usize>,
        quiet_at: Instant,
        _permit: Permit,
    },
    #[default]
    Unchanged,
}

impl Window {
    fn deadline(&self, dir: &super::super::Direction) -> Option<Instant> {
        match self {
            Self::Enlarged {
                original: Some(_),
                quiet_at,
                ..
            } if dir.pending.is_none() => Some(*quiet_at),
            _ => None,
        }
    }

    fn restore(&mut self, transferred: u64, set_size: impl FnOnce(usize) -> std::io::Result<()>) {
        if let Self::Enlarged { original, .. } = self
            && let Some(size) = original.take()
            && set_size(size).is_ok()
        {
            *self = Self::Eligible(transferred.saturating_add(THRESHOLD));
        }
    }
}

impl ReceiveWindows {
    // Use only the addresses from accept and the successful dial. This also
    // avoids issuing getpeername from a shared worker on each budget retry.
    pub(super) fn new(peers: [IpAddr; 2]) -> Self {
        let local = peers.map(|peer| peer.to_canonical().is_loopback());
        Self {
            queues: local.map(|eligible| {
                if eligible {
                    Window::Eligible(THRESHOLD)
                } else {
                    Window::Unchanged
                }
            }),
            both_loopback: local == [true, true],
        }
    }

    pub(super) fn update(
        &mut self,
        sockets: &[TcpStream; 2],
        duplex: &mut Duplex,
        before: [u64; 2],
    ) {
        for (i, window) in self.queues.iter_mut().enumerate() {
            let direction = &mut duplex.directions[i];
            if direction.transferred == before[i] {
                continue;
            }
            let quiet = duplex.idle - duplex.idle_timeout + QUIET;
            if let Window::Enlarged { quiet_at, .. } = window {
                *quiet_at = quiet;
                continue;
            }
            if let Window::Eligible(threshold) = *window
                && direction.transferred >= threshold
                && !direction.eof
            {
                *window = reserve(&sockets[i], &BUDGET, direction.transferred, quiet);
                if self.both_loopback && matches!(window, Window::Enlarged { .. }) {
                    direction.loopback_mss = send_segment(&sockets[1 - i]);
                }
            }
        }
    }

    // A long download must not pin an idle upload queue. Each active writer
    // gets its own quiet period, and a blocked writer must drain first.
    pub(super) fn reclaim_at(&self, duplex: &Duplex) -> Option<Instant> {
        self.queues
            .iter()
            .zip(&duplex.directions)
            .filter_map(|(window, dir)| window.deadline(dir))
            .min()
    }

    pub(super) fn reclaim(&mut self, sockets: &[TcpStream; 2], duplex: &mut Duplex, now: Instant) {
        for (i, window) in self.queues.iter_mut().enumerate() {
            let direction = &mut duplex.directions[i];
            if window.deadline(direction).is_some_and(|at| at <= now) {
                window.restore(direction.transferred, |size| {
                    SockRef::from(&sockets[i]).set_recv_buffer_size(size)
                });
                if !matches!(window, Window::Enlarged { .. }) {
                    direction.loopback_mss = None;
                }
            }
        }
    }
}

fn reserve(
    socket: &TcpStream,
    budget: &'static Budget,
    transferred: u64,
    quiet_at: Instant,
) -> Window {
    let Some(permit) = budget.acquire() else {
        return Window::Eligible(transferred.saturating_add(RETRY_BYTES));
    };
    let socket = SockRef::from(socket);
    let Ok(original) = socket.recv_buffer_size() else {
        return Window::Unchanged;
    };
    let target = if budget.remaining() < DIRECTIONS - 2 {
        SHARED_QUEUE_SIZE
    } else {
        QUEUE_SIZE
    };
    if original == 0 || original >= target {
        return Window::Unchanged;
    }
    if socket.set_recv_buffer_size(target).is_err() {
        return Window::Unchanged;
    }
    Window::Enlarged {
        original: Some(original),
        quiet_at,
        _permit: permit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    fn reserve_for_test(socket: &TcpStream, budget: &'static Budget, transferred: u64) -> Window {
        reserve(socket, budget, transferred, Instant::now() + QUIET)
    }

    fn pair() -> [TcpStream; 2] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        for socket in [&client, &server] {
            SockRef::from(socket)
                .set_recv_buffer_size(64 * 1024)
                .unwrap();
        }
        [client, server]
    }

    #[test]
    fn loopback_bulk_reads_align_to_send_segments_and_share_busy_workers() {
        static POOL: Budget = Budget::new(DIRECTIONS);
        let segment = large_segment(65495);
        let _up = POOL.acquire().unwrap();
        let _down = POOL.acquire().unwrap();
        assert_eq!(limit_with_budget(true, segment, &POOL), 130990);
        assert_eq!(limit_with_budget(true, large_segment(65475), &POOL), 130950);
        let third = POOL.acquire().unwrap();
        assert_eq!(limit_with_budget(false, segment, &POOL), BULK_SIZE);
        assert_eq!(limit_with_budget(true, segment, &POOL), 65495);
        assert_eq!(limit_with_budget(true, large_segment(65475), &POOL), 65475);
        for value in [-1, 0, 1460, 32768, 65536, i32::MAX] {
            assert_eq!(large_segment(value), None);
            assert_eq!(
                limit_with_budget(true, large_segment(value), &POOL),
                BULK_SIZE
            );
        }
        drop(third);
        assert_eq!(limit_with_budget(true, segment, &POOL), 130990);
    }

    #[test]
    fn only_loopback_transport_peers_are_eligible() {
        for local in ["127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            for remote in [
                "0.0.0.0",
                "::",
                "::ffff:10.0.0.1",
                "192.168.1.1",
                "2001:db8::1",
            ] {
                let peers = [local.parse().unwrap(), remote.parse().unwrap()];
                let queues = ReceiveWindows::new(peers);
                assert!(!queues.both_loopback);
                assert!(matches!(
                    queues.queues,
                    [Window::Eligible(THRESHOLD), Window::Unchanged]
                ));
            }
        }
        assert!(matches!(
            ReceiveWindows::default().queues,
            [Window::Unchanged, Window::Unchanged]
        ));
    }

    #[test]
    fn an_ineligible_source_keeps_its_buffer_during_sustained_traffic() {
        let sockets = pair();
        let mut duplex = Duplex::new(Duration::from_secs(1), Default::default());
        let mut queues =
            ReceiveWindows::new(["192.0.2.7".parse().unwrap(), Ipv4Addr::LOCALHOST.into()]);
        let original = SockRef::from(&sockets[0]).recv_buffer_size().unwrap();
        for direction in &mut duplex.directions {
            direction.transferred = THRESHOLD + 2 * RETRY_BYTES;
        }
        queues.update(&sockets, &mut duplex, [0; 2]);
        assert!(
            duplex
                .directions
                .iter()
                .all(|dir| dir.loopback_mss.is_none())
        );
        assert_eq!(
            SockRef::from(&sockets[0]).recv_buffer_size().unwrap(),
            original
        );
        assert!(SockRef::from(&sockets[1]).recv_buffer_size().unwrap() >= QUEUE_SIZE);
        assert!(matches!(
            queues.queues,
            [Window::Unchanged, Window::Enlarged { .. }]
        ));
    }

    #[test]
    fn bounded_queues_preserve_existing_larger_buffers() {
        static ONE: Budget = Budget::new(1);
        let [a, b] = pair();
        let other = SockRef::from(&b);
        let initial = other.recv_buffer_size().unwrap();
        let permit = reserve_for_test(&a, &ONE, THRESHOLD);
        assert!(matches!(permit, Window::Enlarged { .. }));
        assert!(SockRef::from(&a).recv_buffer_size().unwrap() >= QUEUE_SIZE);
        assert!(
            matches!(reserve_for_test(&b, &ONE, THRESHOLD), Window::Eligible(next) if next == THRESHOLD + RETRY_BYTES)
        );
        assert_eq!(other.recv_buffer_size().unwrap(), initial);
        drop(a);
        drop(permit);
        other.set_recv_buffer_size(2 * QUEUE_SIZE).unwrap();
        let large = other.recv_buffer_size().unwrap();
        assert!(matches!(
            reserve_for_test(&b, &ONE, THRESHOLD),
            Window::Unchanged
        ));
        assert_eq!(other.recv_buffer_size().unwrap(), large);
        assert!(ONE.acquire().is_some());
    }

    #[test]
    fn a_failed_restore_disarms_the_timer_but_keeps_the_permit_until_close() {
        static ONE: Budget = Budget::new(1);
        let duplex = Duplex::new(Duration::from_secs(1), Default::default());
        let mut queues = ReceiveWindows {
            queues: [
                Window::Enlarged {
                    original: Some(65536),
                    quiet_at: duplex.idle,
                    _permit: ONE.acquire().unwrap(),
                },
                Window::Unchanged,
            ],
            ..Default::default()
        };
        assert!(queues.reclaim_at(&duplex).is_some());
        queues.queues[0].restore(THRESHOLD, |size| {
            assert_eq!(size, 65536);
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(queues.reclaim_at(&duplex), None);
        queues.queues[0].restore(THRESHOLD, |_| panic!("restore retried"));
        assert!(ONE.acquire().is_none());
        drop(queues);
        assert!(ONE.acquire().is_some());
    }

    #[test]
    fn blocked_write_defers_reclamation_and_a_later_source_can_retry() {
        use super::super::super::Pending;

        static ONE: Budget = Budget::new(1);
        let sockets = pair();
        let mut duplex = Duplex::new(Duration::from_secs(1), Default::default());
        let mut queues = ReceiveWindows {
            queues: [
                reserve_for_test(&sockets[0], &ONE, THRESHOLD),
                reserve_for_test(&sockets[1], &ONE, THRESHOLD),
            ],
            ..Default::default()
        };
        assert!(matches!(queues.queues[0], Window::Enlarged { .. }));
        assert!(matches!(queues.queues[1], Window::Eligible(_)));
        let at = queues.reclaim_at(&duplex).unwrap();
        duplex.directions[0].pending = Some(Pending {
            buf: TCP_BUFFERS.borrow(),
            offset: 0,
            end: 1,
            deadline: duplex.idle,
            #[cfg(feature = "relay-diagnostics")]
            started: Instant::now(),
        });
        assert_eq!(queues.reclaim_at(&duplex), None);
        queues.reclaim(&sockets, &mut duplex, at);
        assert!(ONE.acquire().is_none());
        duplex.directions[0].pending = None;
        queues.reclaim(&sockets, &mut duplex, at);
        assert!(matches!(
            reserve_for_test(&sockets[1], &ONE, THRESHOLD + RETRY_BYTES),
            Window::Enlarged { .. }
        ));
    }

    #[test]
    fn extra_loopback_queues_stay_within_the_process_budget() {
        static POOL: Budget = Budget::new(DIRECTIONS);
        let [first, second] = pair();
        let [third, spare] = pair();
        let sizes = [&first, &second, &third];
        let queues = sizes.map(|socket| reserve_for_test(socket, &POOL, THRESHOLD));
        assert_eq!(POOL.remaining(), DIRECTIONS - 3);
        assert_eq!(
            sizes.map(|s| SockRef::from(s).recv_buffer_size().unwrap()),
            [QUEUE_SIZE, QUEUE_SIZE, SHARED_QUEUE_SIZE]
        );
        let rest: Vec<_> = (3..DIRECTIONS).map(|_| POOL.acquire().unwrap()).collect();
        let initial = SockRef::from(&spare).recv_buffer_size().unwrap();
        assert!(matches!(
            reserve_for_test(&spare, &POOL, THRESHOLD),
            Window::Eligible(_)
        ));
        assert_eq!(SockRef::from(&spare).recv_buffer_size().unwrap(), initial);
        drop((first, second, third, queues, rest));
        assert_eq!(POOL.remaining(), DIRECTIONS);
    }

    #[test]
    fn a_continuous_download_releases_the_quiet_upload_queue() {
        let sockets = pair();
        let mut queues = ReceiveWindows::new([Ipv4Addr::LOCALHOST.into(); 2]);
        let mut duplex = Duplex::new(Duration::from_secs(1), Default::default());
        let sizes = || {
            sockets
                .each_ref()
                .map(|s| SockRef::from(s).recv_buffer_size().unwrap())
        };
        let initial = sizes();
        for direction in &mut duplex.directions {
            direction.transferred = THRESHOLD;
        }
        queues.update(&sockets, &mut duplex, [0; 2]);
        let first = queues.reclaim_at(&duplex).unwrap();
        duplex.idle += QUIET / 2;
        duplex.directions[1].transferred += 65536;
        queues.update(&sockets, &mut duplex, [THRESHOLD; 2]);
        assert_eq!(queues.reclaim_at(&duplex), Some(first));
        queues.reclaim(&sockets, &mut duplex, first);
        assert_eq!(sizes()[0], initial[0]);
        assert!(sizes()[1] >= QUEUE_SIZE);
        assert_eq!(queues.reclaim_at(&duplex), Some(first + QUIET / 2));
        queues.reclaim(&sockets, &mut duplex, first + QUIET / 2);
        assert_eq!(sizes(), initial);
        assert_eq!(queues.reclaim_at(&duplex), None);
    }

    #[test]
    fn only_the_active_source_grows_when_crossing_the_threshold() {
        let mut queues = ReceiveWindows::new([Ipv4Addr::LOCALHOST.into(); 2]);
        let mut duplex = Duplex::new(Duration::from_secs(1), Default::default());
        let sockets = pair();
        let sizes = || {
            sockets
                .each_ref()
                .map(|s| SockRef::from(s).recv_buffer_size().unwrap())
        };
        let initial = sizes();
        duplex.directions[0].transferred = THRESHOLD - 1;
        queues.update(&sockets, &mut duplex, [0; 2]);
        assert_eq!(sizes(), initial);
        duplex.directions[0].transferred = THRESHOLD;
        duplex.directions[1].transferred = THRESHOLD;
        duplex.directions[1].eof = true;
        queues.update(&sockets, &mut duplex, [0; 2]);
        assert_eq!(duplex.directions[0].loopback_mss, send_segment(&sockets[1]));
        assert_eq!(duplex.directions[1].loopback_mss, None);
        assert!(sizes()[0] >= QUEUE_SIZE);
        assert_eq!(sizes()[1], initial[1]);
        let last = duplex.idle - duplex.idle_timeout;
        assert_eq!(queues.reclaim_at(&duplex), Some(last + QUIET));
        queues.reclaim(&sockets, &mut duplex, last + QUIET / 2);
        assert!(sizes()[0] >= QUEUE_SIZE);
        queues.reclaim(&sockets, &mut duplex, last + QUIET);
        assert_eq!(duplex.directions[0].loopback_mss, None);
        assert_eq!(sizes(), initial);
        assert_eq!(queues.reclaim_at(&duplex), None);
        duplex.directions[0].transferred += THRESHOLD - 1;
        queues.update(&sockets, &mut duplex, [0; 2]);
        assert_eq!(sizes(), initial);
        duplex.directions[0].transferred += 1;
        queues.update(&sockets, &mut duplex, [0; 2]);
        assert!(sizes()[0] >= QUEUE_SIZE);
    }
}
