//! QUIC 1-RTT key updates (RFC 9001 §6). Packet numbers and header
//! protection continue across updates. Only authenticated packets advance
//! the receive phase, including when both endpoints update concurrently.
use super::{Duration, Instant, PacketKey, QuicError, Result, Space};

// Use the AES-GCM confidentiality bound for every supported suite. Leave
// headroom while waiting for handshake confirmation or an acknowledgement.
const PACKET_LIMIT: u64 = 1 << 23;
const UPDATE_AT: u64 = PACKET_LIMIT / 2;

#[derive(Default)]
pub(super) struct KeyPhase {
    read: bool,
    write: bool,
    first_sent: u64,
    write_acked: bool,
    first_received: Option<u64>,
    previous_largest: Option<u64>,
    ack_required: bool,
    previous: Option<(PacketKey, Instant)>,
    next: Option<PacketKey>,
}

impl KeyPhase {
    pub(super) fn write_bit(&self) -> bool {
        self.write
    }

    pub(super) fn expiry(&self) -> Option<Instant> {
        self.previous.as_ref().map(|(_, expires)| *expires)
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if self.expiry().is_some_and(|end| now >= end) {
            self.previous = None;
        }
    }

    pub(super) fn ack_required(&self) -> bool {
        self.ack_required
    }

    pub(super) fn ack_sent(&mut self) {
        self.ack_required = false;
    }

    pub(super) fn acknowledge(&mut self, pn: u64, largest: u64) -> Result<()> {
        if largest >= self.first_sent {
            if self.read != self.write || self.first_received.is_some_and(|first| pn < first) {
                return Err(QuicError::Protocol("QUIC ACK in an older key phase".into()));
            }
            self.write_acked = true;
        }
        Ok(())
    }

    fn advance_write(&mut self, space: &mut Space) -> Result<()> {
        let key = space.write_key.as_mut().ok_or(QuicError::Closed)?;
        *key = key.next_key_phase()?;
        self.write = !self.write;
        self.first_sent = space.next_pn;
        self.write_acked = false;
        Ok(())
    }

    pub(super) fn prepare_write(&mut self, space: &mut Space, confirmed: bool) -> Result<()> {
        let count = space.next_pn - self.first_sent;
        if count >= UPDATE_AT
            && confirmed
            && self.write_acked
            && self.read == self.write
            && self.previous.is_none()
            && !self.ack_required
        {
            self.advance_write(space)?;
        } else if count >= PACKET_LIMIT {
            return Err(QuicError::Protocol("QUIC key usage limit reached".into()));
        }
        Ok(())
    }

    pub(super) fn open(
        &mut self,
        space: &mut Space,
        pn: u64,
        header: &[u8],
        body: &[u8],
        pto: Duration,
    ) -> Result<Option<Vec<u8>>> {
        let bit = header[0] & 0x04 != 0;
        let current = space.key.as_ref().ok_or(QuicError::Closed)?;
        if bit == self.read {
            let Ok(plain) = current.open(pn, header, body) else {
                return Ok(None);
            };
            if self.previous_largest.is_some_and(|old| pn <= old) {
                return Err(QuicError::Protocol("overlapping QUIC key phases".into()));
            }
            self.first_received = Some(self.first_received.map_or(pn, |first| first.min(pn)));
            return Ok(Some(plain));
        }

        let now = Instant::now();
        self.expire(now);
        if self.first_received.is_some_and(|first| pn < first) {
            let Some((old, _)) = &self.previous else {
                return Ok(None);
            };
            let Ok(plain) = old.open(pn, header, body) else {
                return Ok(None);
            };
            self.previous_largest = Some(self.previous_largest.map_or(pn, |last| last.max(pn)));
            return Ok(Some(plain));
        }
        if self.first_received.is_some() && pn <= space.largest_recv_pn {
            return Ok(None);
        }

        // Cache one candidate so a failed authentication cannot force a new
        // derivation for every datagram. The write key stays untouched.
        if self.next.is_none() {
            self.next = Some(current.next_key_phase()?);
        }
        let next = self.next.as_ref().expect("candidate prepared");
        let Ok(plain) = next.open(pn, header, body) else {
            return Ok(None);
        };
        if self.ack_required {
            return Err(QuicError::Protocol("unacknowledged QUIC key update".into()));
        }
        if bit != self.write {
            self.advance_write(space)?;
        }
        let old = space
            .key
            .replace(self.next.take().expect("authenticated candidate"));
        self.previous = old.map(|key| (key, now + pto * 3));
        self.previous_largest = self.first_received.map(|_| space.largest_recv_pn);
        self.first_received = Some(pn);
        self.read = bit;
        self.ack_required = true;
        Ok(Some(plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use courierust::courierust_quic::{packet, protection::TLS_AES_128_GCM_SHA256};

    fn space() -> Space {
        let mut space = Space::new();
        space.key = Some(PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[1; 32]).unwrap());
        space.write_key = Some(PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[2; 32]).unwrap());
        space.next_pn = 10;
        space
    }

    fn receive(
        phase: &mut KeyPhase,
        space: &mut Space,
        key: &PacketKey,
        pn: u64,
        bit: bool,
    ) -> Result<bool> {
        let header = packet::encode_short(b"cid", pn, 2, bit).unwrap();
        let data = key.seal(pn, &header, b"data").unwrap();
        let Some(data) = phase.open(space, pn, &header, &data, Duration::from_secs(1))? else {
            return Ok(false);
        };
        assert_eq!(data, b"data");
        space.largest_recv_pn = space.largest_recv_pn.max(pn);
        Ok(true)
    }

    #[test]
    fn peer_update_requires_authentication_and_expires_reordered_packets() {
        let mut phase = KeyPhase::default();
        let mut space = space();
        let first = space.key.clone().unwrap();
        let next = first.next_key_phase().unwrap();
        let write = space.write_key.as_ref().unwrap().next_key_phase().unwrap();
        assert!(receive(&mut phase, &mut space, &first, 4, false).unwrap());
        assert!(!receive(&mut phase, &mut space, &first, 9, true).unwrap());
        assert!(!phase.write_bit() && phase.expiry().is_none());
        assert!(receive(&mut phase, &mut space, &next, 9, true).unwrap());
        assert!(phase.write_bit() && phase.ack_required());
        assert_eq!(space.next_pn, 10);
        let bytes = space
            .write_key
            .as_ref()
            .unwrap()
            .seal(10, b"hdr", b"ack")
            .unwrap();
        assert_eq!(write.open(10, b"hdr", &bytes).unwrap(), b"ack");
        phase.ack_sent();
        assert!(receive(&mut phase, &mut space, &first, 6, false).unwrap());
        assert!(phase.acknowledge(6, 9).is_ok());
        assert!(phase.acknowledge(6, 10).is_err());
        assert!(receive(&mut phase, &mut space, &next, 8, true).unwrap());
        assert!(phase.write_bit() && !phase.ack_required());
        phase.expire(phase.expiry().unwrap());
        assert!(!receive(&mut phase, &mut space, &first, 7, false).unwrap());
        let third = next.next_key_phase().unwrap();
        assert!(receive(&mut phase, &mut space, &third, 11, false).unwrap());
        assert!(!phase.write_bit());
        assert!(receive(&mut phase, &mut space, &next, 10, true).unwrap());
    }

    #[test]
    fn local_update_waits_for_confirmation_and_never_advances_twice() {
        let mut phase = KeyPhase::default();
        let mut space = space();
        let read = space.key.clone().unwrap();
        space.next_pn = UPDATE_AT;
        phase.prepare_write(&mut space, true).unwrap();
        assert!(!phase.write_bit());
        phase.acknowledge(4, 1).unwrap();
        phase.prepare_write(&mut space, false).unwrap();
        assert!(!phase.write_bit());
        phase.prepare_write(&mut space, true).unwrap();
        assert!(phase.write_bit());
        space.next_pn += 1;
        assert!(receive(&mut phase, &mut space, &read, 5, false).unwrap());
        assert!(phase.acknowledge(5, UPDATE_AT).is_err());
        let next = read.next_key_phase().unwrap();
        assert!(receive(&mut phase, &mut space, &next, 6, true).unwrap());
        assert!(phase.write_bit());
        assert_eq!(phase.first_sent, UPDATE_AT);
        phase.acknowledge(6, UPDATE_AT).unwrap();
        assert!(
            receive(
                &mut phase,
                &mut space,
                &next.next_key_phase().unwrap(),
                7,
                false
            )
            .is_err()
        );
        assert!(phase.write_bit());
        space.next_pn = phase.first_sent + PACKET_LIMIT;
        assert!(phase.prepare_write(&mut space, true).is_err());
    }
}
