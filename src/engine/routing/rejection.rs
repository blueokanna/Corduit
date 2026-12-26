//! Bounded rejection feedback for one installed rule table.
use super::PreRejection;
use crate::common::lru::LruCache;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const DESTINATIONS: usize = 1024;
const REQUESTS: usize = 50;
const RESETS: usize = 100;

#[derive(Default)]
struct Window(VecDeque<Instant>);

impl Window {
    fn allow(&mut self, now: Instant, period: Duration, limit: usize) -> bool {
        while self
            .0
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= period)
        {
            self.0.pop_front();
        }
        if self.0.len() == limit {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

#[derive(Default)]
pub(super) struct Protection {
    hosts: OnceLock<Mutex<LruCache<String, Window>>>,
    resets: Mutex<Window>,
}

impl Protection {
    pub(super) fn action(
        &self,
        drop: Option<bool>,
        domain: Option<&str>,
        ip: Option<IpAddr>,
    ) -> PreRejection {
        match drop {
            Some(true) => return PreRejection::Drop,
            Some(false) => return PreRejection::NoDrop,
            None => {}
        }
        let owned;
        let key = if let Some(host) = domain.filter(|s| !s.is_empty() && s.len() <= 255) {
            let host = host.trim_end_matches('.');
            if host.bytes().any(|b| b.is_ascii_uppercase()) {
                owned = host.to_ascii_lowercase();
                owned.as_str()
            } else {
                host
            }
        } else if let Some(ip) = ip {
            owned = ip.to_canonical().to_string();
            owned.as_str()
        } else {
            return PreRejection::Reject;
        };
        let mut hosts = self
            .hosts
            .get_or_init(|| Mutex::new(LruCache::new(NonZeroUsize::new(DESTINATIONS).unwrap())))
            .lock();
        let window = match hosts.get_mut(key) {
            Some(window) => window,
            None => {
                hosts.put(key.to_owned(), Window::default());
                hosts.get_mut(key).unwrap()
            }
        };
        if window.allow(Instant::now(), Duration::from_secs(30), REQUESTS) {
            PreRejection::Reject
        } else {
            PreRejection::Drop
        }
    }

    pub(super) fn syn(&self, action: PreRejection) -> PreRejection {
        if action == PreRejection::Drop
            || !self
                .resets
                .lock()
                .allow(Instant::now(), Duration::from_secs(3), RESETS)
        {
            PreRejection::Drop
        } else {
            action
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PreRejection::*;

    #[test]
    fn rolling_windows_expire_individual_replies_and_never_grow_on_denial() {
        let mut w = Window::default();
        let start = Instant::now();
        let mut allow = |t| w.allow(start + Duration::from_secs(t), Duration::from_secs(30), 2);
        assert!(allow(0));
        assert!(allow(10));
        assert!(!allow(29));
        assert!(allow(30));
        assert!(!allow(39));
        assert!(allow(40));
        assert_eq!(w.0.len(), 2);
    }

    #[test]
    fn explicit_policies_bypass_host_limits_but_resets_remain_bounded() {
        let p = Protection::default();
        let host = Some("example.test");
        for _ in 0..50 {
            assert_eq!(p.action(None, host, None), Reject);
        }
        assert_eq!(p.action(None, Some("EXAMPLE.TEST."), None), Drop);
        assert_eq!(p.action(None, Some("other.test"), None), Reject);
        assert_eq!(p.action(Some(false), host, None), NoDrop);
        assert_eq!(p.action(Some(true), host, None), Drop);
        for _ in 0..100 {
            assert_eq!(p.syn(Drop), Drop);
            assert_eq!(p.syn(NoDrop), NoDrop);
        }
        assert_eq!(p.syn(NoDrop), Drop);
        assert_eq!(Protection::default().action(None, host, None), Reject);
        for i in 0..=DESTINATIONS {
            p.action(None, Some(&format!("test-{i}")), None);
        }
        assert_eq!(p.hosts.get().unwrap().lock().len(), DESTINATIONS);
    }
}
