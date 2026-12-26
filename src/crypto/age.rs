//! age X25519 and hybrid identities, and OpenSSH Ed25519 keys for agessh.
//! Secret exports are unencrypted. Keep them out of logs and profiles.
mod mlkem;
use super::{
    dh,
    hash::{Sha3, Sha3_256},
    util::zeroize,
};
use alloc::{string::String, vec::Vec};

/// Formats accepted by age and its SSH adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// Classic age identity.
    X25519,
    /// Standard post-quantum age identity.
    MlKem768X25519,
    /// OpenSSH key, usable through age's SSH support.
    Ed25519,
}

/// A key pair with an unencrypted private identity. No Debug or Clone.
pub struct KeyPair {
    recipient: String,
    identity: String,
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        zeroize(&mut core::mem::take(&mut self.identity).into_bytes());
    }
}

impl KeyPair {
    /// Public recipient, safe to share.
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    /// Private age identity or an unencrypted OpenSSH PEM document.
    pub fn expose_identity(&self) -> &str {
        &self.identity
    }

    /// Supply a board CSPRNG that fills all 32 bytes or returns an error.
    pub fn generate_with<E>(
        algorithm: Algorithm,
        entropy: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut seed = [0; 32];
        let result = entropy(&mut seed).map(|()| Self::from_seed(algorithm, &seed));
        zeroize(&mut seed);
        result
    }

    /// Derive an identity from 32 uniformly random bytes. Never use passwords
    /// or reuse a seed between algorithms. The caller owns and clears the seed.
    pub fn from_seed(algorithm: Algorithm, seed: &[u8; 32]) -> Self {
        match algorithm {
            Algorithm::X25519 => Self {
                recipient: bech32("age", &dh::public_key(seed)),
                identity: bech32("AGE-SECRET-KEY-", seed),
            },
            Algorithm::MlKem768X25519 => {
                // HPKE MLKEM768-X25519 expands the seed to d || z || skX.
                let mut keys = [0; 96];
                Sha3::shake256(seed, &mut keys);
                let mut ek = [0; 1216];
                mlkem::public(&keys[..32], &mut ek[..1184]);
                ek[1184..].copy_from_slice(&dh::public_key(keys[64..].try_into().unwrap()));
                zeroize(&mut keys);
                Self {
                    recipient: bech32("age1pq", &ek),
                    identity: bech32("AGE-SECRET-KEY-PQ-", seed),
                }
            }
            Algorithm::Ed25519 => openssh(seed),
        }
    }

    /// Parse a canonical native age identity. SSH keys use a different format.
    pub fn parse_native(identity: &str) -> Option<Self> {
        let (algorithm, raw) = if let Some(raw) = identity.strip_prefix("AGE-SECRET-KEY-PQ-1") {
            (Algorithm::MlKem768X25519, raw)
        } else {
            (
                Algorithm::X25519,
                identity.strip_prefix("AGE-SECRET-KEY-1")?,
            )
        };
        if raw.len() != 58 || !raw.is_ascii() {
            return None;
        }
        let mut seed = [0; 32];
        let mut bits = 0u16;
        let mut n = 0;
        for (i, c) in raw.bytes().take(52).enumerate() {
            let Some(v) = ALPHABET.iter().position(|b| b.to_ascii_uppercase() == c) else {
                zeroize(&mut seed);
                return None;
            };
            bits = (bits << 5) | v as u16;
            n += 5;
            if n >= 8 {
                n -= 8;
                seed[i * 5 / 8] = (bits >> n) as u8;
            }
        }
        let pair = Self::from_seed(algorithm, &seed);
        zeroize(&mut seed);
        // Re-encoding checks case, zero padding and the entire checksum.
        (pair.identity == identity).then_some(pair)
    }
}

const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32(hrp: &str, data: &[u8]) -> String {
    fn step(state: u32, v: u8) -> u32 {
        let top = state >> 25;
        let mut next = ((state & 0x1ffffff) << 5) ^ u32::from(v);
        for (i, g) in [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
            .into_iter()
            .enumerate()
        {
            next ^= g & ((top >> i) & 1).wrapping_neg();
        }
        next
    }
    let mut out = String::with_capacity(hrp.len() + 7 + (data.len() * 8).div_ceil(5));
    out.push_str(hrp);
    out.push('1');
    let mut state = 1;
    for b in hrp.bytes() {
        state = step(state, b.to_ascii_lowercase() >> 5);
    }
    state = step(state, 0);
    for b in hrp.bytes() {
        state = step(state, b & 31);
    }
    let mut bits = 0u16;
    let mut n = 0;
    for &b in data {
        bits = (bits << 8) | u16::from(b);
        n += 8;
        while n >= 5 {
            n -= 5;
            let v = ((bits >> n) & 31) as u8;
            state = step(state, v);
            out.push(ALPHABET[v as usize] as char);
        }
    }
    if n > 0 {
        let v = ((bits << (5 - n)) & 31) as u8;
        state = step(state, v);
        out.push(ALPHABET[v as usize] as char);
    }
    for _ in 0..6 {
        state = step(state, 0);
    }
    state ^= 1;
    for i in (0..6).rev() {
        out.push(ALPHABET[((state >> (5 * i)) & 31) as usize] as char);
    }
    if hrp.as_bytes()[0].is_ascii_uppercase() {
        out.make_ascii_uppercase();
    }
    out
}

// The SSH wire fields are multiples of three bytes, so no padding is needed.
fn ssh_base64(bytes: &[u8], out: &mut String, wrap: bool) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    debug_assert!(bytes.len().is_multiple_of(3));
    for (i, &[a, b, c]) in bytes.as_chunks::<3>().0.iter().enumerate() {
        let bits = u32::from_be_bytes([0, a, b, c]);
        for j in 0..4 {
            out.push(TABLE[((bits >> (18 - 6 * j)) & 63) as usize] as char);
            if wrap && (4 * i + j + 1).is_multiple_of(70) {
                out.push('\n');
            }
        }
    }
}

fn openssh(seed: &[u8; 32]) -> KeyPair {
    fn field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let pk = dh::ed25519_public(seed);
    let mut blob = Vec::with_capacity(51);
    field(&mut blob, b"ssh-ed25519");
    field(&mut blob, &pk);
    let mut recipient = String::from("ssh-ed25519 ");
    ssh_base64(&blob, &mut recipient, false);
    let mut raw = Vec::with_capacity(234);
    raw.extend_from_slice(b"openssh-key-v1\0");
    field(&mut raw, b"none");
    field(&mut raw, b"none");
    field(&mut raw, b"");
    raw.extend_from_slice(&1u32.to_be_bytes());
    field(&mut raw, &blob);
    raw.extend_from_slice(&136u32.to_be_bytes());
    let mut check = Sha3_256::digest(seed);
    raw.extend_from_slice(&check[..4]);
    raw.extend_from_slice(&check[..4]);
    zeroize(&mut check);
    raw.extend_from_slice(&blob);
    raw.extend_from_slice(&64u32.to_be_bytes());
    raw.extend_from_slice(seed);
    raw.extend_from_slice(&pk);
    field(&mut raw, b"");
    raw.extend_from_slice(&[1, 2, 3, 4, 5]);
    let mut identity = String::with_capacity(400);
    identity.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    ssh_base64(&raw, &mut identity, true);
    zeroize(&mut raw);
    identity.push_str("\n-----END OPENSSH PRIVATE KEY-----\n");
    KeyPair {
        recipient,
        identity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    #[test]
    #[ignore = "build tests/age_peer and set CORDUIT_AGE_PEER"]
    fn age_keys_with_go_peer() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut peer = Command::new(std::env::var_os("CORDUIT_AGE_PEER").unwrap())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = peer.stdin.take().unwrap();
        for _ in 0..16 {
            for (id, kind) in [
                Algorithm::X25519,
                Algorithm::MlKem768X25519,
                Algorithm::Ed25519,
            ]
            .into_iter()
            .enumerate()
            {
                let key = KeyPair::generate_with(kind, |s| getrandom::fill(s)).unwrap();
                pipe.write_all(&[id as u8]).unwrap();
                for field in [key.recipient(), key.expose_identity()] {
                    pipe.write_all(&(field.len() as u32).to_be_bytes()).unwrap();
                    pipe.write_all(field.as_bytes()).unwrap();
                }
            }
        }
        drop(pipe);
        assert!(peer.wait().unwrap().success());
    }
    #[test]
    fn age_identities_reject_noncanonical_inputs_and_failed_entropy() {
        for kind in [Algorithm::X25519, Algorithm::MlKem768X25519] {
            let key = KeyPair::from_seed(kind, &[23; 32]);
            assert_eq!(
                KeyPair::parse_native(&key.identity).unwrap().recipient,
                key.recipient
            );
            let mut bad = key.identity.clone();
            let c = bad.pop().unwrap();
            bad.push(if c == 'Q' { 'P' } else { 'Q' });
            assert!(KeyPair::parse_native(&bad).is_none());
            assert!(KeyPair::parse_native(&key.identity.to_ascii_lowercase()).is_none());
            assert!(
                KeyPair::generate_with(kind, |buf| {
                    buf[0] = 1;
                    Err(())
                })
                .is_err()
            );
        }
    }
    #[test]
    fn ed25519_rfc8032_first_key() {
        use crate::crypto::codec::{hex_decode, hex_encode};
        let seed = hex_decode(b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        assert_eq!(
            hex_encode(&dh::ed25519_public(seed.as_slice().try_into().unwrap())),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }
}
