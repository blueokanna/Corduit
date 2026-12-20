use super::WireGuardError;
use crate::crypto::aead::{Aead, ChaCha20Poly1305};
use crate::crypto::dh::{public_key, x25519};
use crate::crypto::digest::Digest;
use crate::crypto::hash::Blake2s;
use crate::crypto::mac::Hmac;
use crate::crypto::util::ct_eq;

pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub const REKEY_AFTER_TIME: u64 = 120;
pub const REJECT_AFTER_TIME: u64 = 180;
pub const REKEY_TIMEOUT: u64 = 5;
pub const KEEPALIVE_TIMEOUT: u64 = 10;

pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    // Noise HKDF uses HMAC. WireGuard's MAC1 uses keyed BLAKE2s below.
    let mut tag = [0; 32];
    Hmac::<Blake2s>::mac_into(key, data, &mut tag);
    tag
}

pub fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = Blake2s::with_params(16, key).expect("BLAKE2s accepts any key size");
    mac.update(data);
    let d = mac.finalize();
    d[..16].try_into().expect("16 bytes")
}

pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let prk = hmac(key, input);
    hmac(&prk, &[0x01])
}

pub fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x01]);
    let mut t1_input = t0.to_vec();
    t1_input.push(0x02);
    let t1 = hmac(&prk, &t1_input);
    (t0, t1)
}

pub fn kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x01]);
    let mut t1_input = t0.to_vec();
    t1_input.push(0x02);
    let t1 = hmac(&prk, &t1_input);
    let mut t2_input = t1.to_vec();
    t2_input.push(0x03);
    let t2 = hmac(&prk, &t2_input);
    (t0, t1, t2)
}

pub fn dh(private_key: &[u8; 32], public_key: &[u8; 32]) -> Result<[u8; 32], WireGuardError> {
    let shared = x25519(private_key, public_key);
    if ct_eq(&shared, &[0; 32]) {
        return Err(WireGuardError::Handshake("Invalid peer key".into()));
    }
    Ok(shared)
}

pub fn public_key_from_private(private_key: &[u8; 32]) -> [u8; 32] {
    public_key(private_key)
}

pub fn aead_encrypt(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(&nonce, plaintext, aad)
        .expect("Encryption failed")
}

pub fn aead_decrypt(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher.decrypt(&nonce, ciphertext, aad).ok()
}

pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut secret_bytes).expect("Failed to generate random bytes");
    let pub_bytes = public_key(&secret_bytes);
    (secret_bytes, pub_bytes)
}

pub fn timestamp() -> [u8; 12] {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards");

    let secs = now.as_secs();
    let nanos = now.subsec_nanos();

    let mut tai64n = [0u8; 12];
    tai64n[0..8].copy_from_slice(&(secs + 4611686018427387914u64).to_be_bytes());
    tai64n[8..12].copy_from_slice(&nanos.to_be_bytes());
    tai64n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash() {
        let data = b"test data";
        let h1 = hash(data);
        let h2 = hash(data);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn test_hmac() {
        let key = b"test key";
        let data = b"test data";
        let h1 = hmac(key, data);
        assert_eq!(
            h1.as_slice(),
            crate::crypto::codec::hex_decode(
                b"a479e99613a7effc017ee3df0b24a069875129c1eabc08eb00d7d0931500f4b4"
            )
            .unwrap()
        );
        assert_eq!(
            hmac(&[0; 32], &[]).as_slice(),
            crate::crypto::codec::hex_decode(
                b"eaf4bb25938f4d20e72656bbbc7a9bf63c0c18537333c35bdb67db1402661acd"
            )
            .unwrap()
        );
    }

    #[test]
    fn test_kdf() {
        let key = [0u8; 32];
        let input = b"test input";
        let k1 = kdf1(&key, input);
        assert_eq!(k1.len(), 32);

        let (k2a, k2b) = kdf2(&key, input);
        assert_eq!(k2a.len(), 32);
        assert_eq!(k2b.len(), 32);
        assert_ne!(k2a, k2b);
    }

    #[test]
    fn test_dh() {
        let (priv1, pub1) = generate_keypair();
        let (priv2, pub2) = generate_keypair();

        let shared1 = dh(&priv1, &pub2).unwrap();
        let shared2 = dh(&priv2, &pub1).unwrap();
        assert!(dh(&priv1, &[0; 32]).is_err());

        assert_eq!(shared1, shared2);
    }

    #[test]
    fn test_aead_roundtrip() {
        let key = [0u8; 32];
        let plaintext = b"hello world";
        let aad = b"additional data";

        let ciphertext = aead_encrypt(&key, 0, plaintext, aad);
        let decrypted = aead_decrypt(&key, 0, &ciphertext, aad).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }
}
