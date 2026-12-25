//! Portable key derivation and low-entropy framing for Mieru v3 TCP records.

use crate::crypto::{hash::Sha256, mac::Hmac, util::zeroize};

/// Round Unix seconds to the nearest two-minute epoch.
pub fn key_epoch(seconds: u64) -> u64 {
    (seconds / 120 + u64::from(seconds % 120 >= 60)) * 120
}

/// PBKDF2-HMAC-SHA256 for the Mieru TCP transport. `password_hash` is
/// SHA-256 of the password, a zero byte, and the username in that order.
/// Pass the timestamp rounded by [`key_epoch`].
pub fn tcp_key(password_hash: &[u8; 32], epoch: u64) -> [u8; 32] {
    let salt = Sha256::digest(&epoch.to_be_bytes());
    let base = Hmac::<Sha256>::new(password_hash);
    let mut first = base.clone();
    first.update(&salt);
    first.update(&1u32.to_be_bytes());
    let mut block = [0; 32];
    first.finalize_into(&mut block);
    let mut output = block;
    for _ in 1..64 {
        let mut iteration = base.clone();
        iteration.update(&block);
        iteration.finalize_into(&mut block);
        for (byte, next) in output.iter_mut().zip(block) {
            *byte ^= next;
        }
    }
    zeroize(&mut block);
    output
}

/// The number of ciphertext bits carried by each 64-bit wire chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LowEntropyMode {
    Bits32 = 1,
    Bits40 = 2,
    Bits48 = 3,
    Bits56 = 4,
}

impl LowEntropyMode {
    fn capacity(self) -> usize {
        self as usize + 3
    }

    /// Decode the authenticated mode byte of a TCP record.
    pub fn from_wire(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Bits32,
            2 => Self::Bits40,
            3 => Self::Bits48,
            4 => Self::Bits56,
            _ => return None,
        })
    }

    /// Maximum plaintext fragment whose expanded length fits in the header.
    pub fn max_fragment(self) -> usize {
        (usize::from(u16::MAX) / 8 * self.capacity()).min(32768)
    }

    pub(crate) fn mask_ones(self) -> usize {
        self.capacity() * 4
    }

    fn encoded_len(self, len: usize) -> Option<usize> {
        (len <= self.max_fragment()).then(|| len.div_ceil(self.capacity()) * 8)
    }
}

/// A validated TCP record layout. Payload tags are outside this transform.
#[derive(Clone, Copy)]
pub struct LowEntropy {
    mode: LowEntropyMode,
    mask: u64,
    right: u32,
}

impl LowEntropy {
    /// Validate the wire rotation and the number of selected bits in the mask.
    pub fn new(mode: LowEntropyMode, half_mask: u32, rotation: u8) -> Option<Self> {
        if half_mask.count_ones() as usize != mode.mask_ones() {
            return None;
        }
        let right = match (rotation >> 4, rotation & 15) {
            (0, right) => u32::from(right),
            (left, 0) => 64 - u32::from(left),
            _ => return None,
        };
        let half = u64::from(half_mask);
        Some(Self {
            mode,
            mask: (half << 32) | half,
            right,
        })
    }

    /// Check the authenticated wire length before reading a record body.
    pub fn encoded_len(self, len: usize) -> Option<usize> {
        self.mode.encoded_len(len)
    }

    /// Expand the first `len` bytes into the buffer. The buffer must be exactly
    /// the encoded length. The caller supplies the padding polarity.
    pub fn encode(self, buffer: &mut [u8], len: usize, ones: bool) -> bool {
        if self.encoded_len(len) != Some(buffer.len()) {
            return false;
        }
        let capacity = self.mode.capacity();
        for i in (0..len.div_ceil(capacity)).rev() {
            let start = i * capacity;
            let size = capacity.min(len - start);
            let mask = self.mask.rotate_right(self.right * i as u32);
            let mut plain = [0; 8];
            plain[8 - size..].copy_from_slice(&buffer[start..start + size]);
            let mut chunk = deposit(u64::from_be_bytes(plain), mask);
            if ones {
                chunk |= !data_mask(mask, size, capacity);
            }
            buffer[i * 8..][..8].copy_from_slice(&chunk.to_be_bytes());
        }
        true
    }

    /// Compact the body to its first `len` bytes, checking all padding bits.
    /// The caller must authenticate the compacted ciphertext before using it.
    /// On failure the buffer can contain a partially compacted body.
    pub fn decode(self, buffer: &mut [u8], len: usize) -> bool {
        if self.encoded_len(len) != Some(buffer.len()) {
            return false;
        }
        let capacity = self.mode.capacity();
        let mut polarity = None;
        for i in 0..len.div_ceil(capacity) {
            let start = i * capacity;
            let size = capacity.min(len - start);
            let mask = self.mask.rotate_right(self.right * i as u32);
            let chunk = u64::from_be_bytes(buffer[i * 8..][..8].try_into().unwrap());
            let padding_mask = !data_mask(mask, size, capacity);
            let padding = chunk & padding_mask;
            let ones = padding == padding_mask;
            if (padding != 0 && !ones) || polarity.is_some_and(|last| last != ones) {
                return false;
            }
            polarity = Some(ones);
            let plain = extract(chunk & mask, mask).to_be_bytes();
            buffer[start..start + size].copy_from_slice(&plain[8 - size..]);
        }
        true
    }
}

fn data_mask(mask: u64, len: usize, capacity: usize) -> u64 {
    if len == capacity {
        mask
    } else {
        deposit((1u64 << (8 * len)) - 1, mask)
    }
}

fn deposit(mut value: u64, mask: u64) -> u64 {
    let mut holes = !mask;
    while holes != 0 {
        let low = (holes & holes.wrapping_neg()) - 1;
        value = (value & low) | ((value & !low) << 1);
        holes &= holes - 1;
    }
    value
}

fn extract(mut value: u64, mask: u64) -> u64 {
    let mut holes = !mask;
    while holes != 0 {
        let low = (holes & holes.wrapping_neg()) - 1;
        value = (value & low) | ((value >> 1) & !low);
        holes = (holes & (holes - 1)) >> 1;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn official_wire_vector_and_uniform_padding() {
        let codec = LowEntropy::new(LowEntropyMode::Bits32, 0x0f0f_0f0f, 0).unwrap();
        let mut bytes = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];
        assert!(codec.encode(&mut bytes, 4, true));
        assert_eq!(bytes, [0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8]);
        let mut bad = bytes;
        bad[3] ^= 0x80;
        assert!(!codec.decode(&mut bad, 4));
        assert!(codec.decode(&mut bytes, 4));
        assert_eq!(&bytes[..4], &[0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn every_rotation_handles_partial_chunks_and_fragment_limits() {
        for mode in [
            LowEntropyMode::Bits32,
            LowEntropyMode::Bits40,
            LowEntropyMode::Bits48,
            LowEntropyMode::Bits56,
        ] {
            let mask = u32::MAX << (32 - mode.capacity() * 4);
            for rotation in 0u8..=255 {
                let profile = LowEntropy::new(mode, mask, rotation);
                if rotation & 15 != 0 && rotation >> 4 != 0 {
                    assert!(profile.is_none());
                    continue;
                }
                let profile = profile.unwrap();
                for len in 0..=17 {
                    for ones in [false, true] {
                        let mut wire = vec![0; profile.encoded_len(len).unwrap()];
                        let input: Vec<_> = (0..len).map(|i| (i * 89) as u8).collect();
                        wire[..len].copy_from_slice(&input);
                        assert!(profile.encode(&mut wire, len, ones));
                        assert!(profile.decode(&mut wire, len));
                        assert_eq!(&wire[..len], &input);
                    }
                }
                assert!(profile.encoded_len(mode.max_fragment()).unwrap() <= usize::from(u16::MAX));
                assert!(profile.encoded_len(mode.max_fragment() + 1).is_none());
            }
        }
    }
}
