//! NaCl `crypto_box` (Curve25519 + XSalsa20-Poly1305) used by DERP.

use alloc::vec::Vec;

use super::key::shared_secret;
use crate::crypto::aead::xsalsa20poly1305;
use crate::crypto::stream::hsalsa20;
use crate::protocol::ProtocolError;

/// Precompute the shared symmetric key for a (private, peer public) pair,
/// matching `crypto_box_beforenm`.
pub fn beforenm(private: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
    let shared = shared_secret(private, peer_public)?;
    Ok(hsalsa20(&shared, &[0u8; 16]))
}

/// Seal `plaintext` with a 24-byte nonce. Returns `ciphertext || tag` without
/// the nonce prefix.
pub fn seal_precomputed(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    xsalsa20poly1305::seal(key, nonce, plaintext)
}

/// Open `ciphertext || tag` with a 24-byte nonce.
pub fn open_precomputed(key: &[u8; 32], nonce: &[u8; 24], sealed: &[u8]) -> Option<Vec<u8>> {
    xsalsa20poly1305::open(key, nonce, sealed)
}

/// Seal a box with an explicit random nonce (the DERP framing carries the
/// 24-byte nonce separately).
pub fn seal(
    private: &[u8; 32],
    peer_public: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let key = beforenm(private, peer_public)?;
    Ok(seal_precomputed(&key, nonce, plaintext))
}

/// Open a box produced by [`seal`].
pub fn open(
    private: &[u8; 32],
    peer_public: &[u8; 32],
    nonce: &[u8; 24],
    sealed: &[u8],
) -> Result<Option<Vec<u8>>, ProtocolError> {
    let key = beforenm(private, peer_public)?;
    Ok(open_precomputed(&key, nonce, sealed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::codec::hex_decode;

    fn key(hex: &str) -> [u8; 32] {
        hex_decode(hex.as_bytes()).unwrap().try_into().unwrap()
    }

    #[test]
    fn matches_go_nacl_box_vector() {
        let alice_priv = key("46338d59083f774c084a666104c01db0f4d22b0657f187b448b978b7f0be41d2");
        let alice_pub = key("6df8f4554fc1764f4e9cfda4a6d83e4cbdbed72f35aeb73496279c24633ebe19");
        let bob_priv = key("02d02350bbbd96db4a7a5aff874beef3735a8ffb8e0403fe32b5b7810823b129");
        let bob_pub = key("f49537f43ae0fe710b1993d1ae3707862162a5fa61e8a36bd58c3923bf11f36f");
        let nonce: [u8; 24] = hex_decode(b"808182838485868788898a8b8c8d8e8f9091929394959697")
            .unwrap()
            .try_into()
            .unwrap();
        let expected = hex_decode(
            b"5674defd84da79ae894092397a378be2424a4cb84c61ca218ada117b5fe251f353e7ddf7bd7c9eca89f96f860c43231503",
        )
        .unwrap();
        let sealed = seal(
            &alice_priv,
            &bob_pub,
            &nonce,
            b"tailscale derp relay test message",
        )
        .unwrap();
        assert_eq!(sealed, expected);
        let opened = open(&bob_priv, &alice_pub, &nonce, &expected)
            .unwrap()
            .unwrap();
        assert_eq!(opened, b"tailscale derp relay test message");
        // Wrong key must fail authentication.
        assert!(
            open(&alice_priv, &alice_pub, &nonce, &expected)
                .unwrap()
                .is_none()
        );
    }
}
