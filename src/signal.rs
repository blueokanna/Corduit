//! Cancellation and egress notifications shared by platform and socket code.
#![deny(unsafe_code)]

pub mod cancel;

use cancel::{CancelRegistration, CancellationToken};
use parking_lot::Mutex;
use std::sync::OnceLock;

/// Release a caught panic without letting a custom payload's destructor unwind
/// across the same boundary.
pub(crate) fn drop_panic_payload(payload: Box<dyn std::any::Any + Send>) {
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload))) {
        std::mem::forget(payload);
    }
}

/// Generation checks protect buffered data. In-flight socket reads and full
/// queues also need an event to release them when there is no more traffic.
#[derive(Default)]
pub(crate) struct NetworkChanges {
    current: Mutex<Option<CancellationToken>>,
    initial: OnceLock<u64>,
}

pub(crate) static NETWORK_CHANGES: NetworkChanges = NetworkChanges {
    current: Mutex::new(None),
    initial: OnceLock::new(),
};

impl NetworkChanges {
    /// Capture the generation before the first handover, even if a consumer
    /// first asks for it after several path changes.
    pub(crate) fn initial_generation(&self) -> u64 {
        *self
            .initial
            .get_or_init(courierust::courierust_net::outbound::generation)
    }

    pub(crate) fn watch(&self, operation: CancellationToken) -> Option<CancelRegistration> {
        self.current
            .lock()
            .get_or_insert_with(CancellationToken::new)
            .on_cancel_scoped(move || operation.cancel())
    }

    pub(crate) fn rotate(&self, advance: impl FnOnce()) {
        // No registration can attach to the previous generation after the
        // transition. Run shutdown callbacks outside the registration lock.
        let old = {
            let mut current = self.current.lock();
            self.initial_generation();
            advance();
            current.take()
        };
        if let Some(token) = old {
            token.cancel();
        }
    }
}

/// Notify transports after changing the process-wide egress path. Pending
/// operations that depend on that path are interrupted without idle polling.
pub fn network_changed() {
    NETWORK_CHANGES.rotate(courierust::courierust_net::outbound::network_changed);
}
