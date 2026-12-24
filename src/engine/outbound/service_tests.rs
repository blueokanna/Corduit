use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct Service {
    gate: parking_lot::Mutex<Option<Arc<AtomicBool>>>,
    stopped: AtomicUsize,
    fail: bool,
}

impl Service {
    fn active(&self) -> bool {
        self.gate
            .lock()
            .as_ref()
            .is_some_and(|gate| gate.load(Ordering::Acquire))
    }
}

impl ManagedService for Service {
    fn prepare_service(&self, _: DialContext, gate: Arc<AtomicBool>) -> Result<()> {
        assert!(!gate.load(Ordering::Acquire));
        *self.gate.lock() = Some(gate);
        if self.fail {
            return Err(Error::network("service preparation failed"));
        }
        Ok(())
    }
}

impl OutboundProxy for Service {
    fn connect(&self) -> Result<()> {
        Ok(())
    }
    fn disconnect(&self) -> Result<()> {
        assert!(!self.active());
        self.stopped.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn tag(&self) -> &str {
        "service"
    }
    fn test_http_latency(&self, _: &str, _: std::time::Duration) -> Result<std::time::Duration> {
        panic!("service activation must not initiate a probe")
    }
}

#[test]
fn failed_service_replacement_keeps_the_live_generation_and_cleans_partial_workers() {
    let manager = OutboundManager::new_isolated(
        Arc::default(),
        vec![],
        Arc::new(ConnectionTracker::new()),
        DialContext::new(None, false),
    )
    .unwrap();
    let stage = |service: &Arc<Service>| {
        let mut next = manager
            .build_outbounds(&Config::default(), vec![], None)
            .unwrap();
        next.bindings.services.push(service.clone());
        next.proxy_list.push(service.clone());
        next
    };
    let first = Arc::new(Service::default());
    manager.install_outbounds(stage(&first), || {}).unwrap();
    assert!(first.gate.lock().is_none());
    manager.start_with(|| assert!(!first.active())).unwrap();
    assert!(first.active());

    let next = Arc::new(Service::default());
    let broken = Arc::new(Service {
        fail: true,
        ..Service::default()
    });
    let mut bad = stage(&next);
    bad.bindings.services.push(broken.clone());
    assert!(
        manager
            .install_outbounds(bad, || panic!("failed stage published"))
            .is_err()
    );
    assert!(first.active());
    for service in [&next, &broken] {
        assert!(!service.active());
        assert_eq!(service.stopped.load(Ordering::Relaxed), 1);
    }
    manager
        .install_outbounds(stage(&next), || {
            assert!(!first.active() && !next.active());
        })
        .unwrap();
    assert_eq!(first.stopped.load(Ordering::Relaxed), 1);
    assert!(next.active());
    manager.stop().unwrap();
    assert_eq!(next.stopped.load(Ordering::Relaxed), 2);
    manager.start().unwrap();
    assert!(next.active());
    drop(manager);
    assert!(!next.active());
    assert_eq!(next.stopped.load(Ordering::Relaxed), 3);
}
