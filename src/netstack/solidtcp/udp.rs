use super::stats::StackStats;
use crate::netstack::solidtcp::error::{Result, SolidTcpError};
use crate::netstack::solidtcp::nat::NatKey;
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use tracing::{debug, trace};

#[derive(Debug, Clone)]
pub struct UdpConfig {
    pub session_timeout: Duration,
    pub max_sessions: usize,
    pub buffer_size: usize,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            session_timeout: Duration::from_secs(300),
            max_sessions: 65536,
            buffer_size: 65535,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSessionState {
    Active,
    Closing,
    Closed,
}

pub struct UdpSession {
    pub key: NatKey,
    state: UdpSessionState,
    last_activity: Instant,
    bytes_sent: u64,
    bytes_recv: u64,
    packets_sent: u64,
    packets_recv: u64,
    pub domain: Option<String>,
    proxy_tx: Option<mpsc::Sender<(Vec<u8>, SocketAddr)>>,
}

impl UdpSession {
    pub fn new(key: NatKey, domain: Option<String>) -> Self {
        let now = Instant::now();
        Self {
            key,
            state: UdpSessionState::Active,
            last_activity: now,
            bytes_sent: 0,
            bytes_recv: 0,
            packets_sent: 0,
            packets_recv: 0,
            domain,
            proxy_tx: None,
        }
    }

    pub fn state(&self) -> UdpSessionState {
        self.state
    }
    pub fn is_active(&self) -> bool {
        self.state == UdpSessionState::Active
    }

    pub fn set_proxy_tx(&mut self, tx: mpsc::Sender<(Vec<u8>, SocketAddr)>) {
        self.proxy_tx = Some(tx);
    }

    pub fn record_sent(&mut self, bytes: usize) {
        self.bytes_sent += bytes as u64;
        self.packets_sent += 1;
        self.last_activity = Instant::now();
    }

    pub fn record_recv(&mut self, bytes: usize) {
        self.bytes_recv += bytes as u64;
        self.packets_recv += 1;
        self.last_activity = Instant::now();
    }

    pub fn is_timed_out(&self, timeout: Duration) -> bool {
        self.last_activity.elapsed() > timeout
    }

    pub fn close(&mut self) {
        self.state = UdpSessionState::Closed;
        self.proxy_tx.take();
    }

    pub fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.bytes_sent,
            self.bytes_recv,
            self.packets_sent,
            self.packets_recv,
        )
    }

    pub fn proxy_tx(&self) -> Option<&mpsc::Sender<(Vec<u8>, SocketAddr)>> {
        self.proxy_tx.as_ref()
    }
}

#[derive(Debug, Default)]
pub struct UdpManagerStats {
    pub sessions_created: AtomicU64,
    pub sessions_closed: AtomicU64,
    pub datagrams_received: AtomicU64,
    pub datagrams_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub bytes_sent: AtomicU64,
}

pub struct UdpManager {
    stack_stats: Arc<StackStats>,
    admission: parking_lot::Mutex<()>,
    sessions: DashMap<NatKey, Arc<parking_lot::RwLock<UdpSession>>>,
    config: UdpConfig,
    stats: UdpManagerStats,
}

impl UdpManager {
    pub fn new() -> Self {
        Self::with_config(UdpConfig::default())
    }

    pub fn with_config(config: UdpConfig) -> Self {
        Self::with_stats(config, Arc::default())
    }

    pub(super) fn with_stats(config: UdpConfig, stack_stats: Arc<StackStats>) -> Self {
        Self {
            stack_stats,
            admission: parking_lot::Mutex::new(()),
            sessions: DashMap::new(),
            config,
            stats: UdpManagerStats::default(),
        }
    }

    pub fn get_or_create_session(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        domain: Option<String>,
    ) -> Result<Arc<parking_lot::RwLock<UdpSession>>> {
        let key = NatKey::new(src, dst);

        let _guard = self.admission.lock();
        if let Some(session) = self.get_session(src, dst) {
            let mut current = session.write();
            if current.is_active() && !current.is_timed_out(self.config.session_timeout) {
                drop(current);
                return Ok(session);
            }
            current.close();
            drop(current);
            self.remove_if_current(key, &session);
        }
        if self.sessions.len() >= self.config.max_sessions {
            return Err(SolidTcpError::UdpError(format!(
                "Max sessions reached: {}",
                self.config.max_sessions
            )));
        }

        let session = UdpSession::new(key, domain);
        let session = Arc::new(parking_lot::RwLock::new(session));
        self.stack_stats.record_udp_session();
        self.sessions.insert(key, session.clone());
        self.stats.sessions_created.fetch_add(1, Ordering::Relaxed);

        debug!("UDP session created: {} -> {}", src, dst);
        Ok(session)
    }

    pub fn get_session(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<Arc<parking_lot::RwLock<UdpSession>>> {
        let key = NatKey::new(src, dst);
        self.sessions.get(&key).map(|s| s.clone())
    }

    pub fn remove_session(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<Arc<parking_lot::RwLock<UdpSession>>> {
        let key = NatKey::new(src, dst);
        let session = self.get_session(src, dst)?;
        self.remove_if_current(key, &session).then_some(session)
    }

    pub(super) fn remove_if_current(
        &self,
        key: NatKey,
        expected: &Arc<parking_lot::RwLock<UdpSession>>,
    ) -> bool {
        // Finish any in-flight delivery before another sender can see a vacant key.
        // Never wait for a session while holding the map's shard lock.
        expected.write().close();
        let removed = self
            .sessions
            .remove_if(&key, |_, candidate| Arc::ptr_eq(candidate, expected))
            .is_some();
        if removed {
            self.count_closed();
        }
        removed
    }

    fn count_closed(&self) {
        self.stack_stats.record_udp_closed();
        self.stats.sessions_closed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub(super) fn close_all(&self) {
        let keys: Vec<_> = self.sessions.iter().map(|entry| *entry.key()).collect();
        for key in keys {
            self.remove_session(key.src, key.dst);
        }
    }

    pub fn cleanup(&self) {
        let timeout = self.config.session_timeout;
        self.sessions.retain(|key, entry| {
            let Some(mut session) = entry.try_write() else {
                return true;
            };
            if session.is_active() && !session.is_timed_out(timeout) {
                return true;
            }
            session.close();
            self.count_closed();
            trace!("UDP session cleaned up: {:?}", key);
            false
        });
    }

    pub fn record_sent(&self, src: SocketAddr, dst: SocketAddr, bytes: usize) {
        if let Some(session) = self.get_session(src, dst) {
            let mut session = session.write();
            if session.is_active() {
                session.record_sent(bytes);
            }
        }
        self.count_sent(bytes);
    }

    pub(super) fn count_sent(&self, bytes: usize) {
        self.stats.datagrams_sent.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_sent
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_recv(&self, src: SocketAddr, dst: SocketAddr, bytes: usize) {
        if let Some(session) = self.get_session(src, dst) {
            let mut session = session.write();
            if session.is_active() {
                session.record_recv(bytes);
            }
        }
        self.count_recv(bytes);
    }

    pub(super) fn count_recv(&self, bytes: usize) {
        self.stats
            .datagrams_received
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_received
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn stats(&self) -> &UdpManagerStats {
        &self.stats
    }
    pub fn iter(&self) -> impl Iterator<Item = Arc<parking_lot::RwLock<UdpSession>>> + '_ {
        self.sessions.iter().map(|e| e.clone())
    }
}

impl Default for UdpManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_and_closed_sessions_release_their_slot_before_the_next_sweep() {
        let manager = UdpManager::with_config(UdpConfig {
            session_timeout: Duration::from_millis(100),
            max_sessions: 1,
            ..Default::default()
        });
        let key = NatKey::new(
            "192.0.2.1:1024".parse().unwrap(),
            "203.0.113.9:443".parse().unwrap(),
        );
        let open = || {
            manager
                .get_or_create_session(key.src, key.dst, None)
                .unwrap()
        };
        let first = open();
        first.write().last_activity -= Duration::from_secs(1);
        let second = open();
        assert!(!first.read().is_active());
        second.write().close();
        let third = open();
        manager.remove_if_current(key, &first);
        manager.remove_if_current(key, &second);
        assert!(third.read().is_active());
        assert!(Arc::ptr_eq(
            &third,
            &manager.get_session(key.src, key.dst).unwrap()
        ));
        assert_eq!(manager.stack_stats.snapshot().udp_sessions_active, 1);
        let mut busy = third.write();
        busy.last_activity -= Duration::from_secs(1);
        manager.cleanup();
        assert_eq!(manager.session_count(), 1);
        drop(busy);
        manager.cleanup();
        assert!(!third.read().is_active());
        assert_eq!(manager.session_count(), 0);
        manager.close_all();
        assert_eq!(manager.stack_stats.snapshot().udp_sessions_active, 0);
    }
}
