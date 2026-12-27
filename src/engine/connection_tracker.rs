//! Real-time connection tracking for Corduit
//! Tracks active connections with traffic statistics

use crate::common::cancel::CancellationToken;
use dashmap::DashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

// IDs stay unique across managers so a stale ID cannot close an unrelated flow.
static CONNECTION_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generate a unique connection ID
pub fn generate_connection_id() -> String {
    let id = CONNECTION_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("conn-{}", id)
}

/// Represents an active connection
#[derive(Debug)]
pub struct TrackedConnection {
    pub id: String,
    pub inbound_tag: String,
    pub outbound_tag: String,
    pub host: String,
    destination_ip: parking_lot::RwLock<Option<String>>,
    pub destination_port: u16,
    pub protocol: String,
    pub network: String,
    upload_bytes: AtomicU64,
    download_bytes: AtomicU64,
    pub start_time: Instant,
    pub start_timestamp: u64,
    pub rule: String,
    pub rule_payload: String,
    pub process_name: Option<String>,
    cancel: CancellationToken,
    // The table owns every active row. A strong back-reference would keep both alive.
    owner: Option<(Weak<TrackerState>, Arc<RelayTimeouts>)>,
}

impl TrackedConnection {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inbound_tag: String,
        outbound_tag: String,
        host: String,
        destination_port: u16,
        protocol: String,
        network: String,
        rule: String,
        rule_payload: String,
    ) -> Self {
        Self::new_with_ip(
            inbound_tag,
            outbound_tag,
            host,
            None,
            destination_port,
            protocol,
            network,
            rule,
            rule_payload,
        )
    }

    /// Create a new tracked connection with destination IP address
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_ip(
        inbound_tag: String,
        outbound_tag: String,
        host: String,
        destination_ip: Option<String>,
        destination_port: u16,
        protocol: String,
        network: String,
        rule: String,
        rule_payload: String,
    ) -> Self {
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Self {
            id: generate_connection_id(),
            inbound_tag,
            outbound_tag,
            host,
            owner: None,
            destination_ip: parking_lot::RwLock::new(destination_ip),
            destination_port,
            protocol,
            network,
            upload_bytes: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            start_time: Instant::now(),
            start_timestamp: start,
            rule,
            rule_payload,
            process_name: None,
            cancel: CancellationToken::new(),
        }
    }

    /// The accounting table this connection was registered with. Only legacy
    /// callers that never registered a connection use the default table.
    pub fn tracker(&self) -> Arc<ConnectionTracker> {
        match &self.owner {
            None => global_tracker(),
            Some((owner, timeouts)) => Arc::new(ConnectionTracker {
                state: owner.upgrade().unwrap_or_default(),
                timeouts: timeouts.clone(),
            }),
        }
    }

    /// The token that must be handed to every relay serving this connection.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// The address the connection list shows, once it is known.
    pub fn destination_ip(&self) -> Option<String> {
        self.destination_ip.read().clone()
    }

    /// Record an address learned while dialing, without an extra DNS query.
    pub fn set_destination_ip(&self, address: Option<String>) {
        *self.destination_ip.write() = address;
    }

    pub fn add_upload(&self, bytes: u64) {
        self.upload_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_download(&self, bytes: u64) {
        self.download_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn get_upload(&self) -> u64 {
        self.upload_bytes.load(Ordering::Relaxed)
    }

    pub fn get_download(&self) -> u64 {
        self.download_bytes.load(Ordering::Relaxed)
    }

    pub fn duration_secs(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }
}

/// A manager's active connections, traffic totals and transfer rates.
pub struct ConnectionTracker {
    state: Arc<TrackerState>,
    timeouts: Arc<RelayTimeouts>,
}

#[derive(Debug)]
struct RelayTimeouts {
    tcp_secs: AtomicU32,
    udp_secs: AtomicU32,
}

impl Default for RelayTimeouts {
    fn default() -> Self {
        Self {
            tcp_secs: AtomicU32::new(super::config::default_tcp_idle_timeout_secs()),
            udp_secs: AtomicU32::new(super::config::default_udp_idle_timeout_secs()),
        }
    }
}

struct TrackerState {
    connections: DashMap<String, Arc<TrackedConnection>>,
    total_connections: AtomicU64,
    direct_upload: AtomicU64,
    direct_download: AtomicU64,
    proxy_upload: AtomicU64,
    proxy_download: AtomicU64,
    clock_start: Instant,
    next_sample_ms: AtomicU64,
    speed_sample: parking_lot::Mutex<SpeedSample>,
    upload_speed: AtomicU64,
    download_speed: AtomicU64,
}

const SPEED_SAMPLE_INTERVAL_MS: u64 = 500;
const SPEED_SAMPLE_INTERVAL: Duration = Duration::from_millis(SPEED_SAMPLE_INTERVAL_MS);

struct SpeedSample {
    time: Instant,
    upload: u64,
    download: u64,
}

impl Default for TrackerState {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            connections: DashMap::new(),
            total_connections: AtomicU64::new(0),
            direct_upload: AtomicU64::new(0),
            direct_download: AtomicU64::new(0),
            proxy_upload: AtomicU64::new(0),
            proxy_download: AtomicU64::new(0),
            clock_start: now,
            next_sample_ms: AtomicU64::new(SPEED_SAMPLE_INTERVAL_MS),
            speed_sample: parking_lot::Mutex::new(SpeedSample {
                time: now,
                upload: 0,
                download: 0,
            }),
            upload_speed: AtomicU64::new(0),
            download_speed: AtomicU64::new(0),
        }
    }
}

impl ConnectionTracker {
    pub fn new() -> Self {
        Self {
            state: Arc::default(),
            timeouts: Arc::default(),
        }
    }

    pub(super) fn with_profile_timeouts(&self) -> Self {
        Self {
            state: self.state.clone(),
            timeouts: Arc::default(),
        }
    }

    pub(super) fn set_relay_timeouts(&self, general: &super::config::GeneralConfig) {
        self.timeouts
            .tcp_secs
            .store(general.tcp_idle_timeout_secs, Ordering::Relaxed);
        self.timeouts
            .udp_secs
            .store(general.udp_idle_timeout_secs, Ordering::Relaxed);
    }

    pub(crate) fn tcp_idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.timeouts.tcp_secs.load(Ordering::Relaxed)))
    }

    pub(crate) fn udp_idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.timeouts.udp_secs.load(Ordering::Relaxed)))
    }

    /// Record bytes uploaded through a proxy on this tracker.
    pub fn add_global_upload(&self, bytes: u64) {
        self.state.proxy_upload.fetch_add(bytes, Ordering::Relaxed);
        self.maybe_update_speed();
    }

    pub fn add_direct_upload(&self, bytes: u64) {
        self.state.direct_upload.fetch_add(bytes, Ordering::Relaxed);
        self.maybe_update_speed();
    }

    /// Record bytes downloaded through a proxy on this tracker.
    pub fn add_global_download(&self, bytes: u64) {
        self.state
            .proxy_download
            .fetch_add(bytes, Ordering::Relaxed);
        self.maybe_update_speed();
    }

    pub fn add_direct_download(&self, bytes: u64) {
        self.state
            .direct_download
            .fetch_add(bytes, Ordering::Relaxed);
        self.maybe_update_speed();
    }

    /// Update speed calculation if enough time has passed
    fn maybe_update_speed(&self) {
        if self.state.clock_start.elapsed().as_millis()
            < u128::from(self.state.next_sample_ms.load(Ordering::Relaxed))
        {
            return;
        }
        if let Some(mut sample) = self.state.speed_sample.try_lock() {
            let now = Instant::now();
            if now.duration_since(sample.time) >= SPEED_SAMPLE_INTERVAL {
                self.sample_speed(&mut sample, now);
            }
        }
    }

    /// Force update speed calculation (called periodically from FFI)
    pub fn update_speed(&self) {
        let mut sample = self.state.speed_sample.lock();
        self.sample_speed(&mut sample, Instant::now());
    }

    fn sample_speed(&self, sample: &mut SpeedSample, now: Instant) {
        let elapsed = now.duration_since(sample.time);
        if elapsed.is_zero() {
            return;
        }
        // Read cumulative route counters. Transferring a byte only needs to
        // increment one shared counter, and sampling never clears that total.
        let upload = self.total_upload();
        let download = self.total_download();
        let seconds = elapsed.as_secs_f64();
        self.state.upload_speed.store(
            (upload.wrapping_sub(sample.upload) as f64 / seconds) as u64,
            Ordering::Relaxed,
        );
        self.state.download_speed.store(
            (download.wrapping_sub(sample.download) as f64 / seconds) as u64,
            Ordering::Relaxed,
        );
        *sample = SpeedSample {
            time: now,
            upload,
            download,
        };
        self.schedule_sample(now);
    }

    fn schedule_sample(&self, now: Instant) {
        let elapsed = now.duration_since(self.state.clock_start).as_millis();
        let next = u64::try_from(elapsed)
            .unwrap_or(u64::MAX)
            .saturating_add(SPEED_SAMPLE_INTERVAL_MS);
        self.state.next_sample_ms.store(next, Ordering::Relaxed);
    }

    /// Get current upload speed in bytes/sec
    pub fn upload_speed(&self) -> u64 {
        self.state.upload_speed.load(Ordering::Relaxed)
    }

    /// Get current download speed in bytes/sec
    pub fn download_speed(&self) -> u64 {
        self.state.download_speed.load(Ordering::Relaxed)
    }

    /// Start tracking a new connection
    pub fn track(&self, mut conn: TrackedConnection) -> Arc<TrackedConnection> {
        conn.owner = Some((Arc::downgrade(&self.state), self.timeouts.clone()));
        let id = conn.id.clone();
        let conn_arc = Arc::new(conn);
        self.state.connections.insert(id, Arc::clone(&conn_arc));
        self.state.total_connections.fetch_add(1, Ordering::Relaxed);
        conn_arc
    }

    /// Remove a connection from tracking
    pub fn untrack(&self, id: &str) {
        self.state.connections.remove(id);
    }

    /// Get a connection by ID
    pub fn get(&self, id: &str) -> Option<Arc<TrackedConnection>> {
        self.state.connections.get(id).map(|c| Arc::clone(&c))
    }

    /// Get all active connections
    pub fn get_all(&self) -> Vec<Arc<TrackedConnection>> {
        self.state
            .connections
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect()
    }

    /// Get active connection count
    pub fn active_count(&self) -> usize {
        self.state.connections.len()
    }

    /// Get total connection count (including closed)
    pub fn total_count(&self) -> u64 {
        self.state.total_connections.load(Ordering::Relaxed)
    }

    /// Get total upload bytes
    pub fn total_upload(&self) -> u64 {
        self.state
            .direct_upload
            .load(Ordering::Relaxed)
            .wrapping_add(self.state.proxy_upload.load(Ordering::Relaxed))
    }

    /// Get total download bytes
    pub fn total_download(&self) -> u64 {
        self.state
            .direct_download
            .load(Ordering::Relaxed)
            .wrapping_add(self.state.proxy_download.load(Ordering::Relaxed))
    }

    /// Payload bytes at the actual leaf outbound, including closed flows.
    /// A direct exit is a transport classification, not a country assertion.
    pub fn route_totals(&self) -> (u64, u64, u64, u64) {
        (
            self.state.direct_upload.load(Ordering::Relaxed),
            self.state.direct_download.load(Ordering::Relaxed),
            self.state.proxy_upload.load(Ordering::Relaxed),
            self.state.proxy_download.load(Ordering::Relaxed),
        )
    }

    /// Close a connection by ID
    ///
    /// Cancels the connection's token first: removing the entry only hides it
    /// from the list, while the token is what actually tears the relay down
    /// and frees its sockets.
    pub fn close_connection(&self, id: &str) -> bool {
        let Some((_, conn)) = self.state.connections.remove(id) else {
            return false;
        };
        conn.cancellation_token().cancel();
        true
    }

    /// Close all connections
    pub fn close_all(&self) {
        let ids: Vec<String> = self
            .state
            .connections
            .iter()
            .map(|e| e.key().clone())
            .collect();
        for id in ids {
            self.close_connection(&id);
        }
    }

    /// Reset all statistics (called when service restarts)
    pub fn reset(&self) {
        self.close_all();
        self.state.connections.clear();
        let mut sample = self.state.speed_sample.lock();
        self.state.total_connections.store(0, Ordering::Relaxed);
        self.state.direct_upload.store(0, Ordering::Relaxed);
        self.state.direct_download.store(0, Ordering::Relaxed);
        self.state.proxy_upload.store(0, Ordering::Relaxed);
        self.state.proxy_download.store(0, Ordering::Relaxed);
        self.state.upload_speed.store(0, Ordering::Relaxed);
        self.state.download_speed.store(0, Ordering::Relaxed);
        let now = Instant::now();
        *sample = SpeedSample {
            time: now,
            upload: 0,
            download: 0,
        };
        self.schedule_sample(now);
    }
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Compatibility entry point for callers supplying a literal. A remote proxy
/// may resolve a domain privately, so never ask a local resolver for display.
pub fn fill_destination_ip_in_background(
    connection: Arc<TrackedConnection>,
    host: String,
    _port: u16,
) {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        connection.set_destination_ip(Some(ip.to_string()));
    }
}

/// Connection handle that auto-untracks when dropped
pub struct ConnectionHandle {
    tracker: Arc<ConnectionTracker>,
    connection: Arc<TrackedConnection>,
}

impl ConnectionHandle {
    pub fn new(tracker: Arc<ConnectionTracker>, connection: Arc<TrackedConnection>) -> Self {
        Self {
            tracker,
            connection,
        }
    }

    pub fn id(&self) -> &str {
        &self.connection.id
    }

    pub fn add_upload(&self, bytes: u64) {
        self.connection.add_upload(bytes);
    }

    pub fn add_download(&self, bytes: u64) {
        self.connection.add_download(bytes);
    }

    pub fn connection(&self) -> &TrackedConnection {
        &self.connection
    }
}

impl Drop for ConnectionHandle {
    fn drop(&mut self) {
        self.tracker.untrack(&self.connection.id);
    }
}

// Global tracker instance
static GLOBAL_TRACKER: std::sync::LazyLock<Arc<ConnectionTracker>> =
    std::sync::LazyLock::new(|| Arc::new(ConnectionTracker::new()));

/// Get the global connection tracker
pub fn global_tracker() -> Arc<ConnectionTracker> {
    Arc::clone(&GLOBAL_TRACKER)
}

/// The token a relay should watch for the given tracked connection.
///
/// An untracked relay still needs a token, and a fresh one is never
/// cancelled: same behaviour as before tracking existed.
pub fn cancellation_for(connection: Option<&Arc<TrackedConnection>>) -> CancellationToken {
    connection
        .map(|conn| conn.cancellation_token())
        .unwrap_or_default()
}

/// A UDP peer can receive the packet while the sending worker is still
/// returning from send(). Only successful sends are charged to the tracker.
#[cfg(test)]
#[track_caller]
pub(super) fn assert_udp_counters<T: Eq + std::fmt::Debug>(expected: T, read: impl Fn() -> T) {
    use std::time::Duration;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut actual = read();
    while actual != expected && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
        actual = read();
    }
    assert_eq!(actual, expected);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speed_windows_use_both_route_counters_and_restart_after_reset() {
        let tracker = ConnectionTracker::new();
        let sample_one_second = |tracker: &ConnectionTracker, record: fn(&ConnectionTracker)| {
            let mut sample = tracker.state.speed_sample.lock();
            record(tracker);
            let end = sample.time + Duration::from_secs(1);
            tracker.sample_speed(&mut sample, end);
        };
        sample_one_second(&tracker, |tracker| {
            tracker.add_direct_upload(32);
            tracker.add_global_upload(64);
            tracker.add_direct_download(128);
            tracker.add_global_download(256);
        });
        assert_eq!(
            (tracker.upload_speed(), tracker.download_speed()),
            (96, 384)
        );

        sample_one_second(&tracker, |tracker| tracker.add_global_download(75));
        assert_eq!((tracker.upload_speed(), tracker.download_speed()), (0, 75));
        assert_eq!(tracker.route_totals(), (32, 128, 64, 331));

        tracker.reset();
        sample_one_second(&tracker, |tracker| tracker.add_direct_upload(8));
        assert_eq!((tracker.upload_speed(), tracker.download_speed()), (8, 0));
        assert_eq!(tracker.route_totals(), (8, 0, 0, 0));
    }

    #[test]
    fn detached_rows_release_the_table_and_do_not_fall_back_to_the_singleton() {
        let tracker = ConnectionTracker::new();
        let state = Arc::downgrade(&tracker.state);
        let connection = tracker.track(TrackedConnection::new(
            "mixed".into(),
            "proxy".into(),
            "example.org".into(),
            443,
            "HTTPS".into(),
            "tcp".into(),
            "MATCH".into(),
            String::new(),
        ));
        drop(tracker);
        assert!(state.upgrade().is_none());
        assert!(!Arc::ptr_eq(
            &connection.tracker().state,
            &global_tracker().state
        ));
    }

    #[test]
    fn the_display_address_is_writable_after_tracking() {
        let tracker = ConnectionTracker::new();
        let conn = TrackedConnection::new_with_ip(
            "mixed".to_string(),
            "proxy".to_string(),
            "example.com".to_string(),
            None,
            443,
            "HTTPS".to_string(),
            "tcp".to_string(),
            "MATCH".to_string(),
            "MATCH".to_string(),
        );
        let tracked = tracker.track(conn);
        assert_eq!(tracked.destination_ip(), None);

        tracked.set_destination_ip(Some("203.0.113.10".to_string()));
        assert_eq!(tracked.destination_ip().as_deref(), Some("203.0.113.10"));
    }

    #[test]
    fn display_only_accepts_observed_addresses() {
        let tracker = ConnectionTracker::new();
        let conn = TrackedConnection::new_with_ip(
            "mixed".to_string(),
            "proxy".to_string(),
            "203.0.113.7".to_string(),
            None,
            443,
            "HTTPS".to_string(),
            "tcp".to_string(),
            "MATCH".to_string(),
            "MATCH".to_string(),
        );
        let tracked = tracker.track(conn);
        fill_destination_ip_in_background(Arc::clone(&tracked), "localhost".into(), 443);
        assert_eq!(tracked.destination_ip(), None);
        fill_destination_ip_in_background(Arc::clone(&tracked), "203.0.113.7".to_string(), 443);
        assert_eq!(tracked.destination_ip().as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn active_count_includes_real_bursts_but_not_closed_handles() {
        let tracker = Arc::new(ConnectionTracker::new());
        let mut handles = Vec::new();
        for index in 0..4096 {
            let network = if index % 2 == 0 { "udp" } else { "tcp" };
            let entry = tracker.track(TrackedConnection::new(
                "tun".into(),
                "proxy".into(),
                "example.test".into(),
                443,
                "HTTPS".into(),
                network.into(),
                "MATCH".into(),
                String::new(),
            ));
            handles.push(ConnectionHandle::new(tracker.clone(), entry));
        }
        assert_eq!(tracker.active_count(), 4096);
        handles.truncate(7);
        assert_eq!(tracker.active_count(), tracker.get_all().len());
        assert_eq!(tracker.active_count(), 7);
        tracker.close_all();
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.total_count(), 4096);
    }

    #[test]
    fn test_connection_tracking() {
        let tracker = ConnectionTracker::new();

        let conn = TrackedConnection::new(
            "mixed".to_string(),
            "proxy".to_string(),
            "example.com".to_string(),
            443,
            "HTTPS".to_string(),
            "tcp".to_string(),
            "DOMAIN-SUFFIX".to_string(),
            "example.com".to_string(),
        );

        let id = conn.id.clone();
        let tracked = tracker.track(conn);

        assert_eq!(tracker.active_count(), 1);

        tracked.add_upload(1024);
        tracked.add_download(2048);

        assert_eq!(tracked.get_upload(), 1024);
        assert_eq!(tracked.get_download(), 2048);

        tracker.add_global_upload(1024);
        tracker.add_global_download(2048);

        tracker.untrack(&id);
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.total_upload(), 1024);
        assert_eq!(tracker.total_download(), 2048);
    }
}
