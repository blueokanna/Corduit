//! Configuration validation precedes dispatch. Embedders may also replace a
//! member between those two steps. Bound the actual synchronous call path for
//! TCP, UDP, endpoint inspection and HTTP probes, including manual selectors.
use super::{Error, GroupOutbound, Result};
use crate::engine::config::group_options::MAX_GROUP_DEPTH;
use std::cell::RefCell;
use std::marker::PhantomData;

thread_local! {
    #[cfg_attr(target_os = "android", expect(clippy::missing_const_for_thread_local,
        reason = "Android's std expands const thread locals through a generated initializer function"))]
    static PATH: RefCell<([usize; MAX_GROUP_DEPTH], usize)> = const {
        RefCell::new(([0; MAX_GROUP_DEPTH], 0))
    };
}

// The entry belongs to the current thread. Dropping a guard on another
// thread would corrupt both paths, so keep the guard !Send and !Sync.
pub(super) struct DispatchGuard(PhantomData<*const ()>);

impl DispatchGuard {
    pub(super) fn enter(group: &GroupOutbound) -> Result<Self> {
        PATH.with_borrow_mut(|(path, depth)| {
            let key = std::ptr::from_ref(group).addr();
            if *depth == path.len() || path[..*depth].contains(&key) {
                return Err(Error::config("Cyclic or excessively nested proxy group"));
            }
            path[*depth] = key;
            *depth += 1;
            Ok(Self(PhantomData))
        })
    }
}

impl Drop for DispatchGuard {
    fn drop(&mut self) {
        PATH.with_borrow_mut(|(_, depth)| *depth -= 1);
    }
}
