//! Nonblocking admission for process-wide resources. A permit follows the
//! resource even when its original caller has stopped waiting.
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct Budget(AtomicUsize);
pub(super) struct Permit(&'static AtomicUsize);

impl Budget {
    pub(super) const fn new(limit: usize) -> Self {
        Self(AtomicUsize::new(limit))
    }

    /// Advisory only. Admission always goes through `acquire`.
    #[cfg(windows)]
    pub(super) fn remaining(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    pub(super) fn acquire(&'static self) -> Option<Permit> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .ok()?;
        Some(Permit(&self.0))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_is_immediate_and_drop_restores_one_slot() {
        static BUDGET: Budget = Budget::new(2);
        let first = BUDGET.acquire().unwrap();
        let _second = BUDGET.acquire().unwrap();
        assert!(BUDGET.acquire().is_none());
        drop(first);
        let _third = BUDGET.acquire().unwrap();
        assert!(BUDGET.acquire().is_none());
    }
}
