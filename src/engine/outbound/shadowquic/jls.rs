//! JLS v3 hello authentication, as specified in JimmyHuang454/JLS, chapter 3.
//! The hash input includes the handshake type and length, without a TLS record header.

use crate::crypto::{
    Digest,
    aead::{AeadInPlace, Aes256Gcm},
    hash::Sha256,
    util::zeroize,
};
use crate::protocol::quic::{HelloAuth, QuicError, Result};

pub(super) struct Jls {
    pub(super) username: String,
    pub(super) password: String,
}

// 4-byte handshake header and 2-byte legacy_version precede Random.
const RANDOM: std::ops::Range<usize> = 6..38;

fn reserved(random: &[u8]) -> bool {
    matches!(
        &random[24..],
        b"DOWNGRD\x00" | b"DOWNGRD\x01" | b"\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"
    )
}

impl Jls {
    fn parameters(&self, hello: &[u8], kind: u8) -> Result<(Aes256Gcm, [u8; 32])> {
        if hello.len() < RANDOM.end
            || hello[0] != kind
            || hello[1..4] != ((hello.len() - 4) as u32).to_be_bytes()[1..]
        {
            return Err(QuicError::Tls("invalid JLS hello".into()));
        }
        let digest = |prefix: &str| {
            let mut hash = Sha256::new();
            hash.update(prefix.as_bytes());
            hash.update(&hello[..RANDOM.start]);
            hash.update(&[0; 32]);
            hash.update(&hello[RANDOM.end..]);
            hash.finalize()
        };
        let mut key = digest(&self.password);
        let cipher = Aes256Gcm::new(&key);
        zeroize(&mut key);
        Ok((cipher, digest(&self.username)))
    }

    fn seal(&self, hello: &[u8], mut plaintext: [u8; 16]) -> Result<[u8; 32]> {
        let (cipher, iv) = self.parameters(hello, 1)?;
        let mut tag = [0; 16];
        cipher
            .encrypt_in_place_detached(&iv, &[], &mut plaintext, &mut tag)
            .map_err(|_| QuicError::Tls("JLS ClientHello authentication failed".into()))?;
        let mut random = [0; 32];
        random[..16].copy_from_slice(&plaintext);
        random[16..].copy_from_slice(&tag);
        Ok(random)
    }
}

impl HelloAuth for Jls {
    fn client_random(&self, hello: &[u8]) -> Result<[u8; 32]> {
        loop {
            let random = self.seal(hello, crate::engine::random::bytes())?;
            if !reserved(&random) {
                return Ok(random);
            }
        }
    }

    fn verify_server_hello(&self, hello: &[u8]) -> Result<()> {
        let (cipher, iv) = self.parameters(hello, 2)?;
        let random = &hello[RANDOM];
        let mut ciphertext = [0; 16];
        ciphertext.copy_from_slice(&random[..16]);
        if reserved(random)
            || cipher
                .decrypt_in_place_detached(&iv, &[], &mut ciphertext, &random[16..])
                .is_err()
        {
            return Err(QuicError::Tls(
                "JLS ServerHello authentication failed".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::codec::{hex_decode, hex_encode};

    fn fixture() -> (Jls, Vec<u8>) {
        let auth = Jls {
            username: "alice".into(),
            password: "wire test".into(),
        };
        let mut hello = vec![1, 0, 0, 40, 3, 3];
        hello.extend_from_slice(&[0xa5; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 0]);
        (auth, hello)
    }

    #[test]
    fn client_hello_matches_independent_aes_gcm_vector() {
        let (auth, hello) = fixture();
        let random = auth.seal(&hello, *b"0123456789abcdef").unwrap();
        assert_eq!(
            hex_encode(&random),
            "777004277109940d6ba49d2c1018f7adf430de1654ece0a5dd11556b8d1d6836"
        );
        assert!(auth.verify_server_hello(&hello).is_err());
    }

    #[test]
    fn server_authentication_binds_hello_and_both_credentials() {
        let (mut auth, mut hello) = fixture();
        hello[0] = 2;
        hello[RANDOM].copy_from_slice(
            &hex_decode(b"e0553d4ac9e92594b56a1993a741fa5e4a50a929e91aa22b3cff11cd6f86713a")
                .unwrap(),
        );
        auth.verify_server_hello(&hello).unwrap();
        for i in 0..hello.len() {
            hello[i] ^= 1;
            assert!(auth.verify_server_hello(&hello).is_err());
            hello[i] ^= 1;
            assert!(auth.verify_server_hello(&hello[..i]).is_err());
        }
        auth.username.push('x');
        assert!(auth.verify_server_hello(&hello).is_err());
        auth.username.pop();
        auth.password.push('x');
        assert!(auth.verify_server_hello(&hello).is_err());
    }
}
