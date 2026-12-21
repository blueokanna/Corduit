//! EasyTier secure-mode datagram session: per-direction, per-epoch AEAD
//! keys derived from the Noise-delivered root key, with the 12-byte
//! `epoch || seq` nonce carried in the AES-GCM tail.

use std::collections::HashMap;
use std::time::Instant;

use crate::crypto::hash::Sha256;
use crate::crypto::kdf::Hkdf;
use crate::protocol::ProtocolError;

use super::crypto::{EncryptionAlgorithm, PacketCipher};

const ROTATE_AFTER_PACKETS: u64 = 1_000_000;
const ROTATE_AFTER: std::time::Duration = std::time::Duration::from_secs(600);
const FLAG_ENCRYPTED: u8 = super::proto::FLAG_ENCRYPTED;

struct ReplayWindow {
    started: bool,
    highest: u64,
    bits: [u64; 4],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            started: false,
            highest: 0,
            bits: [0; 4],
        }
    }

    fn accepts(&self, seq: u64) -> bool {
        if !self.started || seq > self.highest {
            return true;
        }
        let delta = (self.highest - seq) as usize;
        if delta >= 256 {
            return false;
        }
        self.bits[delta / 64] & (1u64 << (delta % 64)) == 0
    }

    fn commit(&mut self, seq: u64) {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.bits = [0; 4];
            self.bits[0] |= 1;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 256 {
                self.bits = [0; 4];
            } else {
                let word = (shift / 64) as usize;
                let bit = (shift % 64) as u32;
                let old = self.bits;
                let mut shifted = [0u64; 4];
                for index in (0..4).rev() {
                    if index < word {
                        continue;
                    }
                    let source = index - word;
                    shifted[index] |= old[source] << bit;
                    if bit != 0 && source > 0 {
                        shifted[index] |= old[source - 1] >> (64 - bit);
                    }
                }
                self.bits = shifted;
            }
            self.highest = seq;
            self.bits[0] |= 1;
        } else {
            let delta = (self.highest - seq) as usize;
            self.bits[delta / 64] |= 1u64 << (delta % 64);
        }
    }
}

/// Per-peer secure-mode traffic session.
pub struct SecureSession {
    root_key: [u8; 32],
    generation: u32,
    send_epoch: u32,
    send_seq: [u64; 2],
    send_started: Instant,
    send_packets: u64,
    send_algorithm: EncryptionAlgorithm,
    recv_algorithm: EncryptionAlgorithm,
    send_ciphers: HashMap<(u8, u32), PacketCipher>,
    recv_ciphers: HashMap<(u8, u32), PacketCipher>,
    replay: HashMap<(u8, u32), ReplayWindow>,
}

impl std::fmt::Debug for SecureSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureSession")
            .field("generation", &self.generation)
            .field("send_epoch", &self.send_epoch)
            .finish()
    }
}

impl SecureSession {
    pub fn new(
        root_key: [u8; 32],
        generation: u32,
        initial_epoch: u32,
        send_algorithm: &str,
        recv_algorithm: &str,
    ) -> Result<Self, ProtocolError> {
        let parse = |name: &str| -> Result<EncryptionAlgorithm, ProtocolError> {
            match EncryptionAlgorithm::parse(name) {
                Some(EncryptionAlgorithm::Xor) | None => Err(ProtocolError::Protocol(format!(
                    "unsupported EasyTier secure-mode encryption algorithm '{name}'"
                ))),
                Some(algorithm) => Ok(algorithm),
            }
        };
        Ok(Self {
            root_key,
            generation,
            send_epoch: initial_epoch,
            send_seq: [0; 2],
            send_started: Instant::now(),
            send_packets: 0,
            send_algorithm: parse(send_algorithm)?,
            recv_algorithm: parse(recv_algorithm)?,
            send_ciphers: HashMap::new(),
            recv_ciphers: HashMap::new(),
            replay: HashMap::new(),
        })
    }

    fn traffic_key(&self, epoch: u32, dir: u8) -> Result<[u8; 32], ProtocolError> {
        let mut info = alloc::vec::Vec::with_capacity(14);
        info.extend_from_slice(b"et-traffic");
        info.extend_from_slice(&epoch.to_be_bytes());
        info.push(dir);
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&[0u8; 32]), &self.root_key)
            .expand(&info, &mut key)
            .map_err(|_| ProtocolError::Crypto("EasyTier traffic key HKDF failed".into()))?;
        Ok(key)
    }

    fn direction(from_peer_id: u32, to_peer_id: u32) -> Result<u8, ProtocolError> {
        if from_peer_id == to_peer_id {
            return Err(ProtocolError::Protocol(
                "EasyTier frame has identical source and destination peer ids".into(),
            ));
        }
        Ok(if from_peer_id < to_peer_id { 0 } else { 1 })
    }

    fn rotate_if_needed(&mut self) {
        self.send_packets += 1;
        if self.send_packets < ROTATE_AFTER_PACKETS && self.send_started.elapsed() < ROTATE_AFTER {
            return;
        }
        self.send_epoch = self.send_epoch.wrapping_add(1);
        self.send_seq = [0; 2];
        self.send_packets = 0;
        self.send_started = Instant::now();
    }

    pub fn encrypt_payload(
        &mut self,
        from_peer_id: u32,
        to_peer_id: u32,
        flags: &mut u8,
        payload: &mut alloc::vec::Vec<u8>,
    ) -> Result<(), ProtocolError> {
        let dir = Self::direction(from_peer_id, to_peer_id)?;
        if *flags & FLAG_ENCRYPTED != 0 {
            return Err(ProtocolError::Protocol(
                "EasyTier frame is already encrypted".into(),
            ));
        }
        self.rotate_if_needed();
        let epoch = self.send_epoch;
        let seq = self.send_seq[dir as usize];
        self.send_seq[dir as usize] = seq
            .checked_add(1)
            .ok_or_else(|| ProtocolError::Crypto("EasyTier send sequence overflow".into()))?;
        let key = self.traffic_key(epoch, dir)?;
        let algorithm = self.send_algorithm;
        let cipher = self
            .send_ciphers
            .entry((dir, epoch))
            .or_insert_with(|| PacketCipher::from_traffic_key(algorithm, key));
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&epoch.to_be_bytes());
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        cipher.encrypt_with_nonce(flags, payload, nonce)?;
        if *flags & FLAG_ENCRYPTED == 0 {
            return Err(ProtocolError::Crypto(
                "EasyTier secure-mode encryption did not mark frame encrypted".into(),
            ));
        }
        // Keep only recent send epochs.
        if self.send_ciphers.len() > 8 {
            let keep_epoch = self.send_epoch;
            self.send_ciphers
                .retain(|(_, epoch), _| *epoch == keep_epoch || epoch.wrapping_add(2) > keep_epoch);
        }
        Ok(())
    }

    pub fn decrypt_payload(
        &mut self,
        from_peer_id: u32,
        to_peer_id: u32,
        flags: &mut u8,
        payload: &mut alloc::vec::Vec<u8>,
    ) -> Result<(), ProtocolError> {
        let dir = Self::direction(from_peer_id, to_peer_id)?;
        if *flags & FLAG_ENCRYPTED == 0 {
            return Err(ProtocolError::Protocol(
                "EasyTier secure-mode frame is not encrypted".into(),
            ));
        }
        if payload.len() < 28 {
            return Err(ProtocolError::Crypto(
                "EasyTier secure-mode frame is too short".into(),
            ));
        }
        let nonce_offset = payload.len() - 12;
        let epoch = u32::from_be_bytes(payload[nonce_offset..nonce_offset + 4].try_into().unwrap());
        let seq = u64::from_be_bytes(
            payload[nonce_offset + 4..nonce_offset + 12]
                .try_into()
                .unwrap(),
        );
        let key = (dir, epoch);
        {
            let window = self.replay.entry(key).or_insert_with(ReplayWindow::new);
            if !window.accepts(seq) {
                return Err(ProtocolError::Crypto(
                    "EasyTier secure-mode replay rejected".into(),
                ));
            }
        }
        let traffic_key = self.traffic_key(epoch, dir)?;
        let algorithm = self.recv_algorithm;
        let cipher = self
            .recv_ciphers
            .entry(key)
            .or_insert_with(|| PacketCipher::from_traffic_key(algorithm, traffic_key));
        cipher.decrypt(flags, payload)?;
        if let Some(window) = self.replay.get_mut(&key) {
            window.commit(seq);
        }
        // Bound the number of cached receive epochs/windows.
        if self.recv_ciphers.len() > 16 {
            let cutoff = epoch.saturating_sub(4);
            self.recv_ciphers
                .retain(|(_, cached_epoch), _| *cached_epoch >= cutoff);
            self.replay
                .retain(|(_, cached_epoch), _| *cached_epoch >= cutoff);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_session_roundtrips_and_rejects_replay() {
        let root = [7u8; 32];
        let mut a = SecureSession::new(root, 1, 3, "aes-gcm", "aes-256-gcm").unwrap();
        let mut b = SecureSession::new(root, 1, 3, "aes-256-gcm", "aes-gcm").unwrap();
        let mut packet = alloc::vec![b'h', b'e', b'l', b'l', b'o'];
        let mut flags = 0u8;
        a.encrypt_payload(10, 20, &mut flags, &mut packet).unwrap();
        let encrypted = packet.clone();
        b.decrypt_payload(10, 20, &mut flags, &mut packet).unwrap();
        assert_eq!(packet, b"hello");
        assert_eq!(flags & FLAG_ENCRYPTED, 0);
        let mut replay_flags = FLAG_ENCRYPTED;
        let mut replay = encrypted;
        assert!(
            b.decrypt_payload(10, 20, &mut replay_flags, &mut replay)
                .is_err()
        );
    }
}
