//! XSalsa20-Poly1305 (NaCl `crypto_secretbox`): 32-byte key, 24-byte nonce,
//! 16-byte Poly1305 tag.
//!
//! Used by Tailscale's DERP relay handshake (`crypto_box`) where the
//! authenticated encryption construction is fixed by the protocol.

use crate::crypto::mac::Poly1305;
use crate::crypto::stream::{Salsa20, hsalsa20};
use crate::crypto::util::ct_eq;

fn subkey(key: &[u8; 32], nonce: &[u8; 24]) -> ([u8; 32], [u8; 8]) {
    let prefix: [u8; 16] = nonce[..16].try_into().expect("16");
    let suffix: [u8; 8] = nonce[16..].try_into().expect("8");
    (hsalsa20(key, &prefix), suffix)
}

fn stream(key: &[u8; 32], nonce: &[u8; 24]) -> (Salsa20, [u8; 32]) {
    let (subkey, suffix) = subkey(key, nonce);
    let mut salsa = Salsa20::new(&subkey, &suffix, 0);
    let mut poly_key = [0u8; 32];
    salsa.apply_keystream(&mut poly_key);
    (salsa, poly_key)
}

/// Encrypt and authenticate `plaintext`; returns NaCl's `tag || ciphertext`.
pub fn seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> alloc::vec::Vec<u8> {
    let (mut salsa, poly_key) = stream(key, nonce);
    let mut ciphertext = plaintext.to_vec();
    salsa.apply_keystream(&mut ciphertext);
    let mut mac = Poly1305::new(&poly_key);
    mac.update(&ciphertext);
    let tag = mac.finalize();
    let mut out = alloc::vec::Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    out
}

/// Verify and decrypt NaCl's `tag || ciphertext`.
pub fn open(key: &[u8; 32], nonce: &[u8; 24], sealed: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let (tag, ciphertext) = sealed.split_at(16);
    let (mut salsa, poly_key) = stream(key, nonce);
    let mut mac = Poly1305::new(&poly_key);
    mac.update(ciphertext);
    let expected = mac.finalize();
    if !ct_eq(&expected, tag) {
        return None;
    }
    let mut out = ciphertext.to_vec();
    salsa.apply_keystream(&mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_go_nacl_secretbox_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut nonce = [0u8; 24];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let sealed = seal(&key, &nonce, b"tailscale derp relay test message");
        let expected = crate::crypto::codec::hex_decode(
            b"e4172b9d7bea860f5bc54ca1ffdc9d5f7f4dff44733e4616606791bad38bcfe757651eb179e339da86845a5ade3bacdc29",
        )
        .unwrap();
        assert_eq!(sealed, expected);
        assert_eq!(
            open(&key, &nonce, &expected).as_deref(),
            Some(&b"tailscale derp relay test message"[..])
        );
    }

    #[test]
    fn roundtrip_and_tamper_rejection() {
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let message = b"tailscale derp relay test message";
        let sealed = seal(&key, &nonce, message);
        assert_eq!(sealed.len(), message.len() + 16);
        assert_eq!(open(&key, &nonce, &sealed).as_deref(), Some(&message[..]));
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&key, &nonce, &tampered).is_none());
        let mut bad_tag = sealed.clone();
        bad_tag[0] ^= 1;
        assert!(open(&key, &nonce, &bad_tag).is_none());
    }
}
