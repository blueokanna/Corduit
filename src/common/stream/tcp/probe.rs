//! Opt-in Windows relay counters for diagnostic runs.

use parking_lot::Mutex;
use std::sync::LazyLock;
use std::time::Instant;

static ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("CORDUIT_RELAY_IO_STATS").is_some_and(|value| value == "1"));
static TOTAL: Mutex<WindowsRelayIoStats> = Mutex::new(WindowsRelayIoStats::ZERO);

#[derive(Clone, Copy, Debug, nextjson::NsonSerialize)]
pub struct WindowsRelayIoStats {
    pub read_calls: u64,
    pub write_calls: u64,
    pub written_bytes: u64,
    pub short_writes: u64,
    pub blocked_writes: u64,
    pub bulk_buffer_misses: u64,
    pub ready_samples: u64,
    pub ready_total_ns: u64,
    pub ready_max_ns: u64,
    pub backlog_drained: u64,
    pub backlog_total_ns: u64,
    pub backlog_max_ns: u64,
    pub poll_waits: u64,
    pub notification_waits: u64,
}

impl WindowsRelayIoStats {
    const ZERO: Self = Self {
        read_calls: 0,
        write_calls: 0,
        written_bytes: 0,
        short_writes: 0,
        blocked_writes: 0,
        bulk_buffer_misses: 0,
        ready_samples: 0,
        ready_total_ns: 0,
        ready_max_ns: 0,
        backlog_drained: 0,
        backlog_total_ns: 0,
        backlog_max_ns: 0,
        poll_waits: 0,
        notification_waits: 0,
    };

    pub(super) fn ready(&mut self, observed: Option<Instant>) {
        if let Some(observed) = observed {
            let ns = observed.elapsed().as_nanos() as u64;
            self.ready_samples += 1;
            self.ready_total_ns += ns;
            self.ready_max_ns = self.ready_max_ns.max(ns);
        }
    }

    pub(super) fn drained(&mut self, started: Instant) {
        let ns = started.elapsed().as_nanos() as u64;
        self.backlog_drained += 1;
        self.backlog_total_ns += ns;
        self.backlog_max_ns = self.backlog_max_ns.max(ns);
    }

    pub(super) fn write(&mut self, result: &std::io::Result<usize>, offered: usize) {
        self.write_calls += 1;
        match result {
            Ok(n) => {
                self.written_bytes += *n as u64;
                self.short_writes += u64::from(*n < offered);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                self.blocked_writes += 1
            }
            _ => (),
        }
    }
}

pub(super) struct Probe {
    pub(super) stats: Option<WindowsRelayIoStats>,
    pub(super) observed: Option<Instant>,
}

impl Default for Probe {
    fn default() -> Self {
        Self {
            stats: (*ENABLED).then_some(WindowsRelayIoStats::ZERO),
            observed: None,
        }
    }
}

impl Probe {
    pub(in super::super) fn ready_after_wait(&mut self, notification: bool) {
        if let Some(stats) = &mut self.stats {
            self.observed = Some(Instant::now());
            if notification {
                stats.notification_waits += 1;
            } else {
                stats.poll_waits += 1;
            }
        }
    }

    pub(super) fn flush(&mut self) {
        let Some(stats) = &mut self.stats else {
            return;
        };
        let sample = std::mem::replace(stats, WindowsRelayIoStats::ZERO);
        let mut total = TOTAL.lock();
        total.read_calls += sample.read_calls;
        total.write_calls += sample.write_calls;
        total.written_bytes += sample.written_bytes;
        total.short_writes += sample.short_writes;
        total.blocked_writes += sample.blocked_writes;
        total.bulk_buffer_misses += sample.bulk_buffer_misses;
        total.ready_samples += sample.ready_samples;
        total.ready_total_ns += sample.ready_total_ns;
        total.ready_max_ns = total.ready_max_ns.max(sample.ready_max_ns);
        total.backlog_drained += sample.backlog_drained;
        total.backlog_total_ns += sample.backlog_total_ns;
        total.backlog_max_ns = total.backlog_max_ns.max(sample.backlog_max_ns);
        total.poll_waits += sample.poll_waits;
        total.notification_waits += sample.notification_waits;
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Counters are cumulative for the process and collected only when the probe is enabled.
pub fn windows_relay_io_stats() -> Option<WindowsRelayIoStats> {
    (*ENABLED).then(|| *TOTAL.lock())
}
