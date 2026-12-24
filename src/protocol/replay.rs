//! Sliding window for authenticated, monotonically numbered packets. Callers
//! commit a number only after validating the message and the session binding.

pub(super) struct Window<const WORDS: usize, const MAX: u64> {
    highest: u64,
    bits: [u64; WORDS],
}

impl<const WORDS: usize, const MAX: u64> Window<WORDS, MAX> {
    pub(super) fn new() -> Self {
        const { assert!(WORDS >= 2) }
        Self {
            highest: 0,
            bits: [0; WORDS],
        }
    }

    pub(super) fn check_and_record(&mut self, number: u64) -> bool {
        // One spare word keeps the partially covered ends from aliasing.
        let width = (WORDS as u64 - 1) * 64;
        if number > MAX || self.highest.saturating_sub(number) >= width {
            return false;
        }
        let word = number / 64;
        let slot = |i: u64| (i % WORDS as u64) as usize;
        if number > self.highest {
            let advanced = word - self.highest / 64;
            for i in 0..advanced.min(WORDS as u64) {
                self.bits[slot(word - i)] = 0;
            }
            self.highest = number;
        }
        let entry = &mut self.bits[slot(word)];
        let bit = 1 << (number % 64);
        let fresh = *entry & bit == 0;
        *entry |= bit;
        fresh
    }
}
