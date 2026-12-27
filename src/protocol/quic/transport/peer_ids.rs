use super::{QuicError, Result};
use std::collections::BTreeMap;

// RFC 9000 uses two active peer IDs if no limit is advertised.
const ACTIVE_LIMIT: usize = 2;
const RETIRE_LIMIT: usize = 64;

struct Entry {
    cid: Vec<u8>,
    token: Option<[u8; 16]>,
}

pub(super) struct PeerIds {
    active: BTreeMap<u64, Entry>,
    current: u64,
    current_used: bool,
    retire_prior_to: u64,
    // Keep unacknowledged retirements charged even while a packet carries them.
    retirements: BTreeMap<u64, bool>,
}

impl PeerIds {
    pub(super) fn new(cid: Vec<u8>, token: Option<[u8; 16]>, used: bool) -> Self {
        Self {
            active: BTreeMap::from([(0, Entry { cid, token })]),
            current: 0,
            current_used: used,
            retire_prior_to: 0,
            retirements: BTreeMap::new(),
        }
    }

    pub(super) fn current(&self) -> &[u8] {
        &self.active[&self.current].cid
    }

    pub(super) fn stateless_reset(&self, packet: &[u8]) -> bool {
        self.current_used
            && packet.len() >= 21
            && self.active[&self.current].token.is_some_and(|token| {
                crate::crypto::util::ct_eq(&token, &packet[packet.len() - token.len()..])
            })
    }

    pub(super) fn mark_used(&mut self) {
        self.current_used = true;
    }

    pub(super) fn receive(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        cid: Vec<u8>,
        token: [u8; 16],
    ) -> Result<()> {
        if retire_prior_to > sequence
            || cid.is_empty()
            || cid.len() > 20
            || self.current().is_empty()
        {
            return Err(QuicError::Protocol(
                "invalid NEW_CONNECTION_ID frame".into(),
            ));
        }
        if sequence < self.retire_prior_to {
            return self.retire(sequence);
        }
        if let Some(entry) = self.active.get(&sequence) {
            if entry.cid != cid || entry.token != Some(token) {
                return Err(QuicError::Protocol(
                    "inconsistent peer connection ID sequence".into(),
                ));
            }
        } else {
            if self
                .active
                .values()
                .any(|entry| entry.cid == cid || entry.token == Some(token))
            {
                return Err(QuicError::Protocol(
                    "peer reused a connection ID or reset token".into(),
                ));
            }
            self.active.insert(
                sequence,
                Entry {
                    cid,
                    token: Some(token),
                },
            );
        }
        self.retire_prior_to = self.retire_prior_to.max(retire_prior_to);
        while self
            .active
            .first_key_value()
            .is_some_and(|(&id, _)| id < self.retire_prior_to)
        {
            let (id, _) = self.active.pop_first().expect("a peer ID to retire");
            if id == self.current {
                self.current = *self
                    .active
                    .range(self.retire_prior_to..)
                    .next()
                    .expect("new peer ID remains active")
                    .0;
                self.current_used = false;
            }
            self.retire(id)?;
        }
        if self.active.len() > ACTIVE_LIMIT {
            return Err(QuicError::Protocol(
                "peer exceeded the active connection ID limit".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn take_retirement(&mut self) -> Option<u64> {
        let (&sequence, sent) = self.retirements.iter_mut().find(|(_, sent)| !**sent)?;
        *sent = true;
        Some(sequence)
    }

    pub(super) fn lost_retirement(&mut self, sequence: u64) {
        if let Some(sent) = self.retirements.get_mut(&sequence) {
            *sent = false;
        }
    }

    pub(super) fn acknowledged_retirement(&mut self, sequence: u64) {
        self.retirements.remove(&sequence);
    }

    fn retire(&mut self, sequence: u64) -> Result<()> {
        if self.retirements.len() >= RETIRE_LIMIT && !self.retirements.contains_key(&sequence) {
            return Err(QuicError::Protocol(
                "too many pending connection ID retirements".into(),
            ));
        }
        self.retirements.entry(sequence).or_insert(false);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_retires_the_old_id_and_activates_only_a_used_reset_token() {
        let mut ids = PeerIds::new(vec![0], Some([0; 16]), true);
        let reset = |token| {
            let mut packet = [0x40; 21];
            packet[5..].fill(token);
            packet
        };
        ids.receive(1, 0, vec![1], [1; 16]).unwrap();
        assert!(ids.stateless_reset(&reset(0)));
        assert!(!ids.stateless_reset(&reset(1)));
        ids.receive(2, 2, vec![2], [2; 16]).unwrap();
        assert_eq!(ids.current(), &[2]);
        assert!(!ids.stateless_reset(&reset(2)));
        ids.mark_used();
        assert!(ids.stateless_reset(&reset(2)));
        assert!(!ids.stateless_reset(&reset(0)));
        for sequence in [0, 1] {
            assert_eq!(ids.take_retirement(), Some(sequence));
        }
        ids.lost_retirement(1);
        ids.acknowledged_retirement(0);
        ids.lost_retirement(0);
        assert_eq!(ids.take_retirement(), Some(1));
        assert_eq!(ids.take_retirement(), None);
    }
}
