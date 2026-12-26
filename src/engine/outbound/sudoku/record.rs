//! A record is a length, a 96-bit authenticated epoch/sequence header, and sealed data.
use crate::crypto::{hash::Sha256, mac::Hmac, util::zeroize};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::io;

pub(super) const MAX_WRITE: usize = 16_384;

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid Sudoku record or handshake",
    )
}

pub(super) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("Sudoku entropy unavailable"))?;
    Ok(bytes)
}

pub(super) struct Traffic {
    base: [u8; 32],
    aes: bool,
    key: Option<LessSafeKey>,
    counter: Option<(u32, u64)>,
    sent: usize,
}

impl Drop for Traffic {
    fn drop(&mut self) {
        zeroize(&mut self.base);
    }
}

impl Traffic {
    pub fn new(prk: &[u8; 32], label: &[u8], aes: bool) -> Self {
        // A single SHA-256 block of HKDF-Expand (RFC 5869 §2.3).
        let mut expand = Hmac::<Sha256>::new(prk);
        expand.update(label);
        expand.update(&[1]);
        let mut base = [0; 32];
        expand.finalize_into(&mut base);
        Self {
            base,
            aes,
            key: None,
            counter: None,
            sent: 0,
        }
    }

    fn install(&mut self, epoch: u32) -> io::Result<()> {
        let mut mac = Hmac::<Sha256>::new(&self.base);
        mac.update(b"sudoku-record:");
        let algorithm = if self.aes {
            mac.update(b"aes-128-gcm");
            &aead::AES_128_GCM
        } else {
            mac.update(b"chacha20-poly1305");
            &aead::CHACHA20_POLY1305
        };
        mac.update(&epoch.to_be_bytes());
        let mut bytes = [0; 32];
        mac.finalize_into(&mut bytes);
        let key = UnboundKey::new(algorithm, &bytes[..algorithm.key_len()]);
        zeroize(&mut bytes);
        self.key = Some(LessSafeKey::new(key.map_err(|_| invalid())?));
        Ok(())
    }

    /// The optional datagram header is part of the sealed payload. Account
    /// for it in both the wire length and the key rotation threshold.
    pub fn seal(&mut self, prefix: &[u8], data: &[u8], frame: &mut Vec<u8>) -> io::Result<()> {
        let size = prefix
            .len()
            .checked_add(data.len())
            .filter(|&n| (1..=MAX_WRITE).contains(&n))
            .ok_or_else(invalid)?;
        let length = (size + 28) as u16;
        let (epoch, seq) = match self.counter {
            Some((epoch, seq)) if self.sent + size < 32 << 20 && seq != u64::MAX => (epoch, seq),
            previous => {
                let epoch = match previous {
                    Some((last, _)) => last.checked_add(1).ok_or_else(invalid)?,
                    None => u32::from_be_bytes(random()?).clamp(1, u32::MAX - 1),
                };
                self.install(epoch)?;
                self.sent = 0;
                (epoch, u64::from_be_bytes(random()?).clamp(1, u64::MAX - 1))
            }
        };
        frame.clear();
        frame.reserve(usize::from(length) + 2);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&epoch.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        let nonce: [u8; 12] = frame[2..14].try_into().unwrap();
        frame.extend_from_slice(prefix);
        frame.extend_from_slice(data);
        let tag = self
            .key
            .as_ref()
            .ok_or_else(invalid)?
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(nonce),
                &mut frame[14..],
            )
            .map_err(|_| invalid())?;
        frame.extend_from_slice(tag.as_ref());
        self.counter = Some((epoch, seq + 1));
        self.sent += size;
        Ok(())
    }

    pub fn open<'a>(&mut self, body: &'a mut [u8]) -> io::Result<&'a [u8]> {
        if body.len() <= 28 {
            return Err(invalid());
        }
        let nonce: [u8; 12] = body[..12].try_into().unwrap();
        let epoch = u32::from_be_bytes(nonce[..4].try_into().unwrap());
        let seq = u64::from_be_bytes(nonce[4..].try_into().unwrap());
        let next = seq.checked_add(1).ok_or_else(invalid)?;
        match self.counter {
            Some((last, want)) if last == epoch => {
                if seq != want {
                    return Err(invalid());
                }
            }
            Some((last, _)) if epoch < last || epoch - last > 8 => return Err(invalid()),
            _ => self.install(epoch)?,
        }
        let plain = self
            .key
            .as_ref()
            .ok_or_else(invalid)?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(nonce),
                &mut body[12..],
            )
            .map_err(|_| invalid())?;
        self.counter = Some((epoch, next));
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticates_epoch_sequence_and_payload() {
        for aes in [false, true] {
            let traffic = || Traffic::new(&[7; 32], b"sudoku-session-c2s", aes);
            let (mut tx, mut rx) = (traffic(), traffic());
            let mut frame = Vec::new();
            tx.seal(&[], b"first", &mut frame).unwrap();
            for i in [2, 8, 14, frame.len() - 1] {
                let mut bad = frame.clone();
                bad[i] ^= 1;
                assert!(traffic().open(&mut bad[2..]).is_err());
            }
            let mut old = frame.clone();
            assert_eq!(rx.open(&mut frame[2..]).unwrap(), b"first");
            assert!(rx.open(&mut old[2..]).is_err());
            tx.sent = (32 << 20) - 6;
            tx.seal(b"sec", b"ond", &mut frame).unwrap();
            assert_eq!(tx.sent, 6);
            assert_eq!(rx.open(&mut frame[2..]).unwrap(), b"second");
            assert!(rx.open(&mut old[2..]).is_err());
        }
    }

    #[test]
    fn datagram_prefix_is_sealed_in_the_first_record_only() {
        for aes in [true, false] {
            let traffic = || Traffic::new(&[9; 32], b"sudoku-session-c2s", aes);
            let (mut tx, mut rx) = (traffic(), traffic());
            let mut frame = Vec::new();
            let prefix = [7; 263];
            let payload = [8; 16_384];
            assert!(tx.seal(&prefix, &payload, &mut frame).is_err());
            assert!(tx.seal(&[], &[], &mut frame).is_err());
            assert!(frame.is_empty() && tx.counter.is_none());
            let split = payload.len() - prefix.len();
            tx.seal(&prefix, &payload[..split], &mut frame).unwrap();
            assert_eq!(frame.len(), 16_384 + 30);
            let clear = rx.open(&mut frame[2..]).unwrap();
            assert_eq!(
                clear.split_at(prefix.len()),
                (&prefix[..], &payload[..split])
            );
            tx.seal(&[], &payload[split..], &mut frame).unwrap();
            assert_eq!(rx.open(&mut frame[2..]).unwrap(), &payload[split..]);
            tx.seal(&prefix, &[], &mut frame).unwrap();
            assert_eq!(rx.open(&mut frame[2..]).unwrap(), prefix);
        }
    }
}
