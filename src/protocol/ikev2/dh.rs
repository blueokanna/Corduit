//! IKEv2 Diffie-Hellman groups: MODP groups 2/14 (RFC 7296 Appendix B,
//! RFC 3526) and Curve25519 group 31 (RFC 6954).

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto::dh::{public_key as x25519_public, x25519};
use crate::crypto::util::ct_eq;
use crate::protocol::error::{ProtocolError, Result};
use crate::protocol::random::EntropySource;

pub const GROUP_MODP_1024: u16 = 2;
pub const GROUP_MODP_2048: u16 = 14;
pub const GROUP_CURVE_25519: u16 = 31;

const MODP_1024_PRIME: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381\
FFFFFFFFFFFFFFFF";

const MODP_2048_PRIME: &str = "\
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D\
C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F\
83655D23DCA3AD961C62F356208552BB9ED529077096966D\
670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9\
DE2BCBF6955817183995497CEA956AE515D2261898FA0510\
15728E5A8AACAA68FFFFFFFFFFFFFFFF";

fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn decode_hex(text: &str) -> Vec<u8> {
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (hex_digit(pair[0]) << 4) | hex_digit(pair[1]))
        .collect()
}

/// Whether this build supports the given DH group.
pub fn supports_group(group: u16) -> bool {
    matches!(group, GROUP_MODP_1024 | GROUP_MODP_2048 | GROUP_CURVE_25519)
}

/// Generate a key pair for `group`, returning `(private, public)`.
pub fn generate(group: u16) -> Result<(Vec<u8>, Vec<u8>)> {
    generate_inner(group, &mut |bytes| crate::protocol::random::fill(bytes))
}

/// Generate a DH key pair with caller-provided entropy.
pub fn generate_with<R: EntropySource>(group: u16, random: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    generate_inner(group, &mut |bytes| random.fill_bytes(bytes))
}

fn generate_inner(
    group: u16,
    fill: &mut impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    match group {
        GROUP_MODP_1024 | GROUP_MODP_2048 => {
            let prime = modp_prime(group)?;
            let mut private = vec![0u8; prime.len()];
            fill(&mut private)?;
            // Clear the top bit so private is below p-1 and the least
            // significant bit so the exponent is never zero.
            private[0] &= 0x7f;
            private[prime.len() - 1] |= 1;
            let modulus = BigUint::from_be_bytes(&prime);
            let public = mod_pow(
                &BigUint::from_u32(2),
                &BigUint::from_be_bytes(&private),
                &modulus,
            );
            Ok((private, public.to_be_bytes_padded(prime.len())))
        }
        GROUP_CURVE_25519 => {
            let mut private = [0u8; 32];
            fill(&mut private)?;
            private[0] &= 248;
            private[31] &= 127;
            private[31] |= 64;
            let public = x25519_public(&private);
            Ok((private.to_vec(), public.to_vec()))
        }
        _ => Err(ProtocolError::Protocol(format!(
            "unsupported IKEv2 DH group {group}"
        ))),
    }
}

/// Compute the shared secret, returning it big-endian zero-padded to the
/// modulus length (RFC 7296 §2.14).
pub fn shared_secret(group: u16, private: &[u8], peer_public: &[u8]) -> Result<Vec<u8>> {
    match group {
        GROUP_MODP_1024 | GROUP_MODP_2048 => {
            let prime = modp_prime(group)?;
            if peer_public.is_empty() || peer_public.len() > prime.len() + 1 {
                return Err(ProtocolError::Protocol(
                    "invalid MODP public value length".into(),
                ));
            }
            let p = BigUint::from_be_bytes(&prime);
            let peer = BigUint::from_be_bytes(peer_public);
            let p_minus_one = p.sub(&BigUint::from_u32(1));
            // RFC 7296 §2.14 / RFC 5996: validate 1 < peer < p-1.
            if peer <= BigUint::from_u32(1) || peer >= p_minus_one {
                return Err(ProtocolError::Protocol("invalid MODP public value".into()));
            }
            let secret = mod_pow(&peer, &BigUint::from_be_bytes(private), &p);
            if secret == BigUint::from_u32(0) || secret == BigUint::from_u32(1) {
                return Err(ProtocolError::Protocol(
                    "degenerate DH shared secret".into(),
                ));
            }
            Ok(secret.to_be_bytes_padded(prime.len()))
        }
        GROUP_CURVE_25519 => {
            let private: &[u8; 32] = private
                .try_into()
                .map_err(|_| ProtocolError::Protocol("invalid X25519 private key".into()))?;
            let peer: &[u8; 32] = peer_public
                .try_into()
                .map_err(|_| ProtocolError::Protocol("invalid X25519 public key".into()))?;
            let shared = x25519(private, peer);
            if ct_eq(&shared, &[0u8; 32]) {
                return Err(ProtocolError::Protocol("invalid X25519 public key".into()));
            }
            Ok(shared.to_vec())
        }
        _ => Err(ProtocolError::Protocol(format!(
            "unsupported IKEv2 DH group {group}"
        ))),
    }
}

fn modp_prime(group: u16) -> Result<Vec<u8>> {
    match group {
        GROUP_MODP_1024 => Ok(decode_hex(MODP_1024_PRIME)),
        GROUP_MODP_2048 => Ok(decode_hex(MODP_2048_PRIME)),
        _ => Err(ProtocolError::Protocol(format!(
            "unsupported MODP group {group}"
        ))),
    }
}

/// Minimal unsigned big integer used only for MODP Diffie-Hellman.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    /// Little-endian 64-bit limbs without trailing zero limbs.
    limbs: Vec<u64>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u32(value: u32) -> Self {
        if value == 0 {
            Self::zero()
        } else {
            Self {
                limbs: vec![value as u64],
            }
        }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::zero();
        for &byte in bytes {
            for shift in (0..8).rev() {
                out.shl1();
                if (byte >> shift) & 1 != 0 {
                    if out.limbs.is_empty() {
                        out.limbs.push(1);
                    } else {
                        out.limbs[0] |= 1;
                    }
                }
            }
        }
        out.trim();
        out
    }

    fn from_le_limbs(mut limbs: Vec<u64>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Self { limbs }
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        self.limbs.last().map_or(0, |top| {
            (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize)
        })
    }

    fn bit(&self, index: usize) -> bool {
        let limb = index / 64;
        limb < self.limbs.len() && (self.limbs[limb] >> (index % 64)) & 1 != 0
    }

    fn shl1(&mut self) {
        let mut carry = 0u64;
        for limb in &mut self.limbs {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            match a.cmp(b) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    /// `self - other`, requiring `self >= other`.
    fn sub(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0u128;
        for (i, limb) in self.limbs.iter().enumerate() {
            let a = *limb as u128;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u128 + borrow;
            if a >= b {
                out.push((a - b) as u64);
                borrow = 0;
            } else {
                out.push(((1u128 << 64) + a - b) as u64);
                borrow = 1;
            }
        }
        debug_assert_eq!(borrow, 0);
        Self::from_le_limbs(out)
    }

    /// Remainder by binary long division (moduli are 1024/2048 bits, only
    /// used to build the Montgomery context).
    fn rem(&self, modulus: &Self) -> Self {
        let mut remainder = Self::zero();
        for index in (0..self.bit_len()).rev() {
            remainder.shl1();
            if self.bit(index) {
                if remainder.limbs.is_empty() {
                    remainder.limbs.push(1);
                } else {
                    remainder.limbs[0] |= 1;
                }
            }
            if remainder >= *modulus {
                remainder = remainder.sub(modulus);
            }
        }
        remainder
    }

    fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            let limb = i / 8;
            let shift = (i % 8) * 8;
            if limb < self.limbs.len() {
                *byte = (self.limbs[limb] >> shift) as u8;
            }
        }
        out
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(Ord::cmp(self, other))
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        BigUint::cmp(self, other)
    }
}

/// Montgomery multiplication context for an odd modulus.
#[allow(dead_code)]
struct Mont {
    modulus: Vec<u64>,
    n0inv: u64,
    r2: Vec<u64>,
}

#[allow(dead_code)]
impl Mont {
    fn new(modulus: &BigUint) -> Self {
        let n = modulus.limbs.len();
        let m = modulus.limbs.clone();
        // n0inv = -m[0]^{-1} mod 2^64 via Newton iteration.
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
        }
        let n0inv = inv.wrapping_neg();
        let mut r2 = BigUint::from_u32(1);
        for _ in 0..(128 * n) {
            r2.shl1();
            if r2 >= *modulus {
                r2 = r2.sub(modulus);
            }
        }
        let mut r2_limbs = r2.limbs;
        r2_limbs.resize(n, 0);
        Self {
            modulus: m,
            n0inv,
            r2: r2_limbs,
        }
    }

    fn n(&self) -> usize {
        self.modulus.len()
    }

    fn mont_mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let n = self.n();
        // Full 2n-limb product plus one carry limb.
        let mut t = vec![0u64; 2 * n + 2];
        for i in 0..n {
            let mut carry = 0u128;
            for j in 0..n {
                let sum = t[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
                t[i + j] = sum as u64;
                carry = sum >> 64;
            }
            let mut k = i + n;
            while carry != 0 {
                let sum = t[k] as u128 + carry;
                t[k] = sum as u64;
                carry = sum >> 64;
                k += 1;
            }
        }
        // Montgomery reduction: add q*m*B^i with q = t[i] * (-m^-1) mod B,
        // making t[i] zero on each step.
        for i in 0..n {
            let q = t[i].wrapping_mul(self.n0inv) as u128;
            if q == 0 {
                continue;
            }
            let mut carry = 0u128;
            for j in 0..n {
                let sum = t[i + j] as u128 + q * self.modulus[j] as u128 + carry;
                t[i + j] = sum as u64;
                carry = sum >> 64;
            }
            let mut k = i + n;
            while carry != 0 {
                let sum = t[k] as u128 + carry;
                t[k] = sum as u64;
                carry = sum >> 64;
                k += 1;
            }
        }
        let mut out = t[n..2 * n].to_vec();
        let mut high = t[2 * n];
        loop {
            let mut ge = high != 0;
            if !ge {
                for i in (0..n).rev() {
                    match out[i].cmp(&self.modulus[i]) {
                        core::cmp::Ordering::Greater => {
                            ge = true;
                            break;
                        }
                        core::cmp::Ordering::Less => break,
                        core::cmp::Ordering::Equal if i == 0 => {
                            ge = true;
                        }
                        core::cmp::Ordering::Equal => {}
                    }
                }
            }
            if !ge {
                break;
            }
            let mut borrow = 0u64;
            for (i, value) in out.iter_mut().enumerate() {
                let (diff, b1) = value.overflowing_sub(self.modulus[i]);
                let (diff, b2) = diff.overflowing_sub(borrow);
                *value = diff;
                borrow = u64::from(b1 || b2);
            }
            if high > 0 {
                high -= 1;
            } else if borrow != 0 {
                break;
            }
        }
        out
    }

    fn to_mont(&self, value: &BigUint) -> Vec<u64> {
        let mut v = value.limbs.clone();
        v.resize(self.n(), 0);
        self.mont_mul(&v, &self.r2)
    }

    fn mont_to_biguint(&self, value: &[u64]) -> BigUint {
        let mut one = vec![0u64; self.n()];
        one[0] = 1;
        BigUint::from_le_limbs(self.mont_mul(value, &one))
    }

    fn r_mod(&self) -> Vec<u64> {
        let mut limbs = vec![0u64; self.n()];
        let modulus = BigUint::from_le_limbs(self.modulus.clone());
        let mut r = BigUint::from_u32(1);
        for _ in 0..(64 * self.n()) {
            r.shl1();
            if r >= modulus {
                r = r.sub(&modulus);
            }
        }
        let mut out = r.limbs;
        out.resize(self.n(), 0);
        limbs.copy_from_slice(&out);
        limbs
    }
}

fn mod_pow(base: &BigUint, exponent: &BigUint, modulus: &BigUint) -> BigUint {
    if modulus.is_zero() {
        return BigUint::zero();
    }
    let ctx = Mont::new(modulus);
    let base = {
        let mut b = base.clone();
        while b >= *modulus {
            b = b.rem(modulus);
        }
        b
    };
    let mut result = ctx.r_mod();
    let mut base_mont = ctx.to_mont(&base);
    for index in 0..exponent.bit_len() {
        if exponent.bit(index) {
            result = ctx.mont_mul(&result, &base_mont);
        }
        base_mont = ctx.mont_mul(&base_mont, &base_mont);
    }
    ctx.mont_to_biguint(&result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modp_groups_agree_and_validate() {
        for group in [GROUP_MODP_1024, GROUP_MODP_2048, GROUP_CURVE_25519] {
            let (a_priv, a_pub) = generate(group).unwrap();
            let (b_priv, b_pub) = generate(group).unwrap();
            let ab = shared_secret(group, &a_priv, &b_pub).unwrap();
            let ba = shared_secret(group, &b_priv, &a_pub).unwrap();
            assert_eq!(ab, ba);
            if group != GROUP_CURVE_25519 {
                assert_eq!(ab.len(), if group == 14 { 256 } else { 128 });
            }
            assert!(shared_secret(group, &a_priv, &[0u8; 4]).is_err());
        }
    }

    #[test]
    fn modp_2048_matches_small_exponent_reference() {
        let prime = BigUint::from_be_bytes(&modp_prime(GROUP_MODP_2048).unwrap());
        let g = BigUint::from_u32(2);
        let expected = BigUint::from_u32(32);
        assert_eq!(mod_pow(&g, &BigUint::from_u32(5), &prime), expected);
    }

    #[test]
    fn x25519_known_vector_rfc7748() {
        let private: [u8; 32] =
            decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let priv_vec = private.to_vec();
        let pub_vec =
            decode_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(x25519_public(&private), pub_vec.as_slice());
        let shared = shared_secret(GROUP_CURVE_25519, &priv_vec, &pub_vec).unwrap();
        assert_ne!(shared, vec![0u8; 32]);
    }
}
