//! UDP paths share the session and its IP sequence, with independent feedback.
use super::{Result, path_socket};
use crate::common::driver_wake::DriverWake;
use std::io::{Error, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::ops::{Deref, DerefMut};
use std::time::{Duration, Instant};

#[cfg(any(unix, windows))]
pub(super) type Poll = crate::common::readiness::PollSet;
#[cfg(not(any(unix, windows)))]
#[derive(Default)]
pub(super) struct Poll;

pub(super) const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const HEALTH_INTERVAL: Duration = Duration::from_secs(6);

pub(super) struct Path {
    pub socket: UdpSocket,
    pub heard: Option<Instant>,
    pub probe_due: Instant,
    pub reported: Instant,
    pub highest: u64,
    pub arrival: Instant,
    pub packets: u64,
    pub bytes: u64,
    probe: Option<(u64, Instant)>,
    rtt: Option<Duration>,
}

impl Path {
    fn new(socket: UdpSocket, primary: bool, now: Instant) -> Self {
        Self {
            socket,
            heard: primary.then_some(now),
            probe_due: now,
            reported: now,
            highest: 0,
            arrival: now,
            packets: 0,
            bytes: 0,
            probe: None,
            rtt: None,
        }
    }

    pub(super) fn probe_sent(&mut self, packet: &[u8], now: Instant) {
        let counter = u64::from_be_bytes(packet[4..12].try_into().unwrap());
        self.probe = Some((counter, now));
        self.probe_due = now + PROBE_INTERVAL;
    }

    pub(super) fn report(&mut self, value: &[u8], now: Instant) {
        let Some((counter, sent)) = self.probe else {
            return;
        };
        if counter != u64::from_be_bytes(value[1..9].try_into().unwrap()) {
            return;
        }
        let held =
            Duration::from_micros(u32::from_be_bytes(value[33..37].try_into().unwrap()).into());
        let elapsed = now.duration_since(sent);
        self.probe = None;
        if elapsed >= held && elapsed <= HEALTH_INTERVAL {
            let sample = (elapsed - held).max(Duration::from_micros(1));
            self.rtt = Some(self.rtt.map_or(sample, |old| (old * 7 + sample) / 8));
        }
    }

    pub(super) fn record(&mut self, counter: u64, bytes: usize, now: Instant) {
        self.heard = Some(now);
        self.packets += 1;
        self.bytes += bytes as u64;
        if counter >= self.highest {
            self.highest = counter;
            self.arrival = now;
        }
    }

    fn healthy(&self, now: Instant) -> bool {
        self.heard
            .is_some_and(|last| now.duration_since(last) < HEALTH_INTERVAL)
    }
}

pub(super) struct Paths {
    paths: Box<[Path]>,
    next: usize,
}

impl Paths {
    pub(super) fn open(primary: UdpSocket, peer: SocketAddr, count: usize) -> Result<Self> {
        let now = Instant::now();
        let mut paths = Vec::with_capacity(count);
        if count > 1 {
            primary.set_nonblocking(true)?;
        }
        paths.push(Path::new(primary, true, now));
        for _ in 1..count {
            let socket = path_socket(peer)?;
            socket.set_nonblocking(true)?;
            paths.push(Path::new(socket, false, now));
        }
        Ok(Self {
            paths: paths.into_boxed_slice(),
            next: 0,
        })
    }

    pub(super) fn select(&mut self, now: Instant) -> Option<usize> {
        if self.len() == 1 {
            return Some(0);
        }
        let best = self
            .iter()
            .filter(|path| path.healthy(now))
            .filter_map(|path| path.rtt)
            .min();
        let limit = best.map(|rtt| rtt + (rtt / 8).max(Duration::from_millis(2)));
        let paths = self.len();
        for offset in 0..paths {
            let i = (self.next + offset) % paths;
            let path = &self[i];
            if path.healthy(now)
                && limit.is_none_or(|limit| path.rtt.is_some_and(|rtt| rtt <= limit))
            {
                self.next = (i + 1) % paths;
                return Some(i);
            }
        }
        None
    }

    pub(super) fn wait(&self, wake: &DriverWake, poll: &mut Poll, delay: Duration) -> Result<u16> {
        if self.len() == 1 {
            return wake
                .readable(&self[0].socket, delay)
                .map(u16::from)
                .map_err(Into::into);
        }
        #[cfg(any(unix, windows))]
        return Ok(wake.readable_paths(poll, self.iter().map(|path| &path.socket), delay)?);
        #[cfg(not(any(unix, windows)))]
        {
            let _ = poll;
            std::thread::sleep(delay.min(super::POLL));
            Ok(u16::MAX)
        }
    }
}

impl Deref for Paths {
    type Target = [Path];

    fn deref(&self) -> &Self::Target {
        &self.paths
    }
}

impl DerefMut for Paths {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.paths
    }
}

pub(super) fn unreachable(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NetworkDown
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_datagram_paths_require_authenticated_feedback_and_recover_after_silence() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = peer.local_addr().unwrap();
        let mut paths = Paths::open(path_socket(remote).unwrap(), remote, 2).unwrap();
        let now = Instant::now();
        assert_ne!(
            paths[0].socket.local_addr().unwrap(),
            paths[1].socket.local_addr().unwrap()
        );
        assert_eq!(paths.select(now), Some(0));
        paths[1].record(1 << 56, 100, now);
        assert_eq!(paths.select(now), Some(1));
        assert_eq!(paths.select(now), Some(0));
        let later = now + HEALTH_INTERVAL;
        paths[1].record((1 << 56) + 1, 100, later);
        assert_eq!(paths.select(later), Some(1));
        assert_eq!(paths.select(later + HEALTH_INTERVAL), None);
        paths[0].record(0, 100, later);
        assert_eq!(paths.select(later), Some(0));
    }
}
