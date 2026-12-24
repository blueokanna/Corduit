//! Separate replay windows for each authenticated packet sequence.
#[derive(Clone, Copy, Default)]
pub(super) struct Window {
    highest: u32,
    received: u128,
}

impl Window {
    /// Stage the update. Only an authenticated packet may advance the window.
    pub(super) fn accepting(mut self, id: u32) -> Option<Self> {
        if id == 0 {
            return None;
        }
        if id > self.highest {
            self.received = self.received.checked_shl(id - self.highest).unwrap_or(0);
            self.highest = id;
        }
        let mask = 1u128.checked_shl(self.highest - id)?;
        if self.received & mask != 0 {
            return None;
        }
        self.received |= mask;
        Some(self)
    }
}
