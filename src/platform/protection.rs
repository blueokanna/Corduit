//! Mobile VPN registration and outbound socket policy.

use parking_lot::RwLock;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use tracing::{debug, warn};

type ProtectCallback = dyn Fn(i32) -> bool + Send + Sync;

// The atomics are also exposed by the public host API. Serialize changes with
// callback registration so a dial sees one VPN session and exemption policy.
pub(super) struct Protection<'a> {
    vpn_fd: &'a AtomicI32,
    process_protected: Option<&'a AtomicBool>,
    callback: RwLock<Option<Box<ProtectCallback>>>,
}

impl<'a> Protection<'a> {
    pub(super) const fn new(
        vpn_fd: &'a AtomicI32,
        process_protected: Option<&'a AtomicBool>,
    ) -> Self {
        Self {
            vpn_fd,
            process_protected,
            callback: RwLock::new(None),
        }
    }

    pub(super) fn set_fd(&self, fd: i32) {
        let _guard = self.callback.write();
        // OHOS may exempt the process before the first descriptor arrives.
        if let Some(protected) = self.process_protected
            && self.vpn_fd.load(Ordering::SeqCst) >= 0
        {
            protected.store(false, Ordering::SeqCst);
        }
        self.vpn_fd.store(fd, Ordering::SeqCst);
    }

    pub(super) fn clear_fd(&self) -> bool {
        let _guard = self.callback.write();
        let protected = self
            .process_protected
            .is_some_and(|flag| flag.swap(false, Ordering::SeqCst));
        self.vpn_fd.swap(-1, Ordering::SeqCst) >= 0 || protected
    }

    #[cfg(any(target_env = "ohos", test))]
    pub(super) fn set_process_protected(&self, protected: bool) -> bool {
        let _guard = self.callback.write();
        self.process_protected
            .is_some_and(|flag| flag.swap(protected, Ordering::SeqCst) != protected)
    }

    pub(super) fn replace(&self, callback: Option<Box<ProtectCallback>>) {
        // The old callback's captures can run arbitrary destructors on drop.
        let old = std::mem::replace(&mut *self.callback.write(), callback);
        drop(old);
    }

    pub(super) fn has_callback(&self) -> bool {
        self.callback.read().is_some()
    }

    pub(super) fn protect_socket(&self, fd: i32) -> bool {
        invoke(self.callback.read().as_deref(), fd)
    }

    pub(super) fn protect_outbound_fd(&self, fd: i32) -> io::Result<()> {
        // Keep the read guard through the synchronous call. A host may unload
        // its function pointer once unregistration has returned.
        let callback = self.callback.read();
        if self
            .process_protected
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
            || (self.vpn_fd.load(Ordering::SeqCst) < 0 && callback.is_none())
            || invoke(callback.as_deref(), fd)
        {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VPN refused outbound socket protection",
            ))
        }
    }
}

fn invoke(callback: Option<&ProtectCallback>, fd: i32) -> bool {
    let Some(callback) = callback else {
        warn!(fd, "No VPN socket protection callback registered");
        return false;
    };
    if callback(fd) {
        debug!(fd, "Socket protected");
        true
    } else {
        warn!(fd, "VPN refused socket protection");
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_requires_a_successful_callback_when_registered_or_active() {
        let fd = AtomicI32::new(-1);
        let vpn = Protection::new(&fd, None);
        let denied = || {
            assert_eq!(
                vpn.protect_outbound_fd(7).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            )
        };
        assert!(!vpn.protect_socket(7));
        vpn.protect_outbound_fd(7).unwrap();
        vpn.replace(Some(Box::new(|_| false)));
        denied();
        vpn.set_fd(0);
        denied();
        vpn.replace(Some(Box::new(|fd| fd == 7)));
        assert!(vpn.has_callback());
        vpn.protect_outbound_fd(7).unwrap();
        vpn.replace(None);
        denied();
        assert!(vpn.clear_fd());
        vpn.protect_outbound_fd(7).unwrap();
    }

    #[test]
    fn unregister_waits_for_an_in_flight_host_call() {
        use std::sync::mpsc;
        use std::time::Duration;

        let fd = AtomicI32::new(3);
        let vpn = Protection::new(&fd, None);
        let (entered, started) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let resume = parking_lot::Mutex::new(resume);
        let timeout = Duration::from_secs(3);
        vpn.replace(Some(Box::new(move |_| {
            entered.send(()).unwrap();
            resume.lock().recv_timeout(timeout).is_ok()
        })));

        let (cleared, done) = mpsc::channel();
        std::thread::scope(|scope| {
            let dial = scope.spawn(|| vpn.protect_outbound_fd(7));
            started.recv_timeout(timeout).unwrap();
            scope.spawn(|| {
                vpn.replace(None);
                cleared.send(()).unwrap();
            });
            let early = done.recv_timeout(Duration::from_millis(30));
            release.send(()).unwrap();
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            dial.join().unwrap().unwrap();
        });
        done.try_recv().unwrap();
        assert!(vpn.protect_outbound_fd(7).is_err());
    }

    #[test]
    fn process_exemption_applies_to_one_session_even_when_reported_before_the_fd() {
        let fd = AtomicI32::new(-1);
        let protected = AtomicBool::new(false);
        let vpn = Protection::new(&fd, Some(&protected));
        vpn.replace(Some(Box::new(|_| false)));
        assert!(vpn.set_process_protected(true));
        vpn.set_fd(3);
        vpn.protect_outbound_fd(7).unwrap();
        vpn.set_fd(3);
        assert!(vpn.protect_outbound_fd(7).is_err());
        assert!(vpn.set_process_protected(true));
        assert!(vpn.clear_fd());
        assert!(vpn.protect_outbound_fd(7).is_err());
    }
}
