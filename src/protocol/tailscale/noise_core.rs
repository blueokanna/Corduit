//! no_std ts2021 Noise handshake and record codec.
//!
//! Sockets, HTTP upgrade handling and HTTP/2 stay in the desktop adapter. This
//! module owns the authenticated state machine and can run with only `alloc`.

use super::key::{self, shared_secret};
use crate::crypto::aead::{Aead, AeadInPlace, ChaCha20Poly1305};
use crate::crypto::digest::Digest;
use crate::crypto::hash::Blake2s;
use crate::crypto::kdf::Hkdf;
use crate::protocol::ProtocolError;
use crate::protocol::random::EntropySource;
use alloc::string::ToString;
use alloc::vec::Vec;

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROTOCOL_VERSION_PREFIX: &[u8] = b"Tailscale Control Protocol v";
const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_RECORD: u8 = 4;
const RESPONSE_LEN: usize = 51;
const HEADER_LEN: usize = 3;
const TAG_LEN: usize = 16;
const MAX_MESSAGE_SIZE: usize = 4096;
const MAX_PLAINTEXT: usize = MAX_MESSAGE_SIZE - HEADER_LEN - TAG_LEN;

fn hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s::new();
    hasher.update(data);
    hasher.finalize()
}

fn hkdf(ikm: &[u8], salt: &[u8; 32], output: &mut [u8]) -> Result<(), ProtocolError> {
    Hkdf::<Blake2s>::derive(Some(salt), ikm, &[], output)
        .map_err(|_| ProtocolError::Crypto("Tailscale Noise HKDF output too long".into()))
}

fn encrypt_with(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    ChaCha20Poly1305::new(key)
        .encrypt(&[0u8; 12], plaintext, aad)
        .map_err(|_| ProtocolError::Crypto("Tailscale Noise encryption failed".into()))
}

fn decrypt_with(key: &[u8; 32], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    ChaCha20Poly1305::new(key)
        .decrypt(&[0u8; 12], ciphertext, aad)
        .map_err(|_| ProtocolError::Crypto("Tailscale Noise authentication failed".into()))
}

fn prologue(version: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROTOCOL_VERSION_PREFIX.len() + 5);
    out.extend_from_slice(PROTOCOL_VERSION_PREFIX);
    out.extend_from_slice(version.to_string().as_bytes());
    out
}

struct SymmetricState {
    hash: [u8; 32],
    chaining_key: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let hash = hash(PROTOCOL_NAME);
        Self {
            hash,
            chaining_key: hash,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Blake2s::new();
        hasher.update(&self.hash);
        hasher.update(data);
        self.hash = hasher.finalize();
    }

    fn mix_dh(&mut self, private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
        let shared = shared_secret(private, public)?;
        let mut output = [0u8; 64];
        hkdf(&shared, &self.chaining_key, &mut output)?;
        self.chaining_key.copy_from_slice(&output[..32]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&output[32..]);
        Ok(key)
    }

    fn encrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        let ciphertext = encrypt_with(key, plaintext, &self.hash)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    fn decrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        let plaintext = decrypt_with(key, ciphertext, &self.hash)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    fn split(&self) -> Result<NoiseKeys, ProtocolError> {
        let mut output = [0u8; 64];
        hkdf(&[], &self.chaining_key, &mut output)?;
        let mut tx_key = [0u8; 32];
        let mut rx_key = [0u8; 32];
        tx_key.copy_from_slice(&output[..32]);
        rx_key.copy_from_slice(&output[32..]);
        Ok(NoiseKeys { tx_key, rx_key })
    }
}

#[derive(Clone)]
pub struct NoiseKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
}

pub struct ClientHandshake {
    state: SymmetricState,
    machine_private: [u8; 32],
    ephemeral_private: [u8; 32],
}

#[cfg(feature = "std")]
pub fn client_initiation(
    machine_private: &[u8; 32],
    control_public: &[u8; 32],
    version: u16,
) -> Result<(Vec<u8>, ClientHandshake), ProtocolError> {
    let mut random = crate::protocol::random::SystemEntropy;
    client_initiation_with_rng(machine_private, control_public, version, &mut random)
}

pub fn client_initiation_with_rng<R: EntropySource>(
    machine_private: &[u8; 32],
    control_public: &[u8; 32],
    version: u16,
    random: &mut R,
) -> Result<(Vec<u8>, ClientHandshake), ProtocolError> {
    let mut state = SymmetricState::new();
    state.mix_hash(&prologue(version));
    state.mix_hash(control_public);

    let mut ephemeral_private = [0u8; 32];
    random.fill_bytes(&mut ephemeral_private)?;
    ephemeral_private = key::clamp(ephemeral_private);
    let ephemeral_public = key::public_from_private(&ephemeral_private);
    let machine_public = key::public_from_private(machine_private);

    let mut message = Vec::with_capacity(101);
    message.extend_from_slice(&version.to_be_bytes());
    message.extend_from_slice(&[MSG_INITIATION, 0, 96]);
    message.extend_from_slice(&ephemeral_public);
    state.mix_hash(&ephemeral_public);
    let key = state.mix_dh(&ephemeral_private, control_public)?;
    let encrypted_machine = state.encrypt_and_hash(&key, &machine_public)?;
    if encrypted_machine.len() != 48 {
        return Err(ProtocolError::Crypto(
            "Tailscale Noise static key has wrong length".into(),
        ));
    }
    message.extend_from_slice(&encrypted_machine);
    let key = state.mix_dh(machine_private, control_public)?;
    let tag = state.encrypt_and_hash(&key, &[])?;
    message.extend_from_slice(&tag);
    if message.len() != 101 {
        return Err(ProtocolError::Protocol(
            "Tailscale Noise initiation has wrong length".into(),
        ));
    }
    Ok((
        message,
        ClientHandshake {
            state,
            machine_private: *machine_private,
            ephemeral_private,
        },
    ))
}

impl ClientHandshake {
    pub fn complete_response(mut self, response: &[u8]) -> Result<NoiseKeys, ProtocolError> {
        if response.len() != RESPONSE_LEN || response[..3] != [MSG_RESPONSE, 0, 48] {
            return Err(ProtocolError::Protocol(
                "invalid Tailscale Noise response".into(),
            ));
        }
        let server_ephemeral: [u8; 32] = response[3..35]
            .try_into()
            .expect("validated Noise response length");
        self.state.mix_hash(&server_ephemeral);
        let _ = self
            .state
            .mix_dh(&self.ephemeral_private, &server_ephemeral)?;
        let key = self
            .state
            .mix_dh(&self.machine_private, &server_ephemeral)?;
        let plaintext = self.state.decrypt_and_hash(&key, &response[35..])?;
        if !plaintext.is_empty() {
            return Err(ProtocolError::Protocol(
                "Tailscale Noise response carried a payload".into(),
            ));
        }
        self.state.split()
    }
}

pub struct NoiseRecordCodec {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
    rx_raw: Vec<u8>,
    rx_offset: usize,
}

impl NoiseRecordCodec {
    pub fn new(keys: NoiseKeys) -> Self {
        Self {
            tx_key: keys.tx_key,
            rx_key: keys.rx_key,
            tx_nonce: 0,
            rx_nonce: 0,
            rx_raw: Vec::new(),
            rx_offset: 0,
        }
    }

    pub fn encode(&mut self, plaintext: &[u8], output: &mut Vec<u8>) -> Result<(), ProtocolError> {
        for chunk in plaintext.chunks(MAX_PLAINTEXT) {
            if self.tx_nonce == u64::MAX {
                return Err(ProtocolError::Crypto(
                    "Tailscale Noise send cipher exhausted".into(),
                ));
            }
            let start = output.len();
            output.extend_from_slice(&[MSG_RECORD, 0, 0]);
            output.extend_from_slice(chunk);
            let mut tag = [0u8; TAG_LEN];
            let nonce = noise_nonce(self.tx_nonce);
            ChaCha20Poly1305::new(&self.tx_key)
                .encrypt_in_place_detached(&nonce, &[], &mut output[start + HEADER_LEN..], &mut tag)
                .map_err(|_| ProtocolError::Crypto("Tailscale Noise encryption failed".into()))?;
            output.extend_from_slice(&tag);
            let length = output.len() - start - HEADER_LEN;
            output[start + 1..start + HEADER_LEN].copy_from_slice(&(length as u16).to_be_bytes());
            self.tx_nonce += 1;
        }
        Ok(())
    }

    pub fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<(), ProtocolError> {
        self.compact();
        if input.len() > MAX_MESSAGE_SIZE * 2 {
            return Err(ProtocolError::Protocol(
                "Tailscale Noise input chunk is too large".into(),
            ));
        }
        self.rx_raw.extend_from_slice(input);
        loop {
            if self.rx_raw.len() - self.rx_offset < HEADER_LEN {
                break;
            }
            let start = self.rx_offset;
            if self.rx_raw[start] != MSG_RECORD {
                return Err(ProtocolError::Protocol(
                    "unexpected Tailscale Noise record type".into(),
                ));
            }
            let length =
                u16::from_be_bytes([self.rx_raw[start + 1], self.rx_raw[start + 2]]) as usize;
            if !(TAG_LEN..=MAX_MESSAGE_SIZE - HEADER_LEN).contains(&length) {
                return Err(ProtocolError::Protocol(
                    "Tailscale Noise record length out of range".into(),
                ));
            }
            if self.rx_raw.len() - start < HEADER_LEN + length {
                break;
            }
            if self.rx_nonce == u64::MAX {
                return Err(ProtocolError::Crypto(
                    "Tailscale Noise receive cipher exhausted".into(),
                ));
            }
            let ciphertext_start = start + HEADER_LEN;
            let ciphertext_end = ciphertext_start + length - TAG_LEN;
            let tag_end = start + HEADER_LEN + length;
            let mut plaintext = self.rx_raw[ciphertext_start..ciphertext_end].to_vec();
            ChaCha20Poly1305::new(&self.rx_key)
                .decrypt_in_place_detached(
                    &noise_nonce(self.rx_nonce),
                    &[],
                    &mut plaintext,
                    &self.rx_raw[ciphertext_end..tag_end],
                )
                .map_err(|_| ProtocolError::AuthFailed)?;
            output.extend_from_slice(&plaintext);
            self.rx_offset = tag_end;
            self.rx_nonce += 1;
        }
        Ok(())
    }

    fn compact(&mut self) {
        if self.rx_offset == 0 {
            return;
        }
        if self.rx_offset == self.rx_raw.len() {
            self.rx_raw.clear();
            self.rx_offset = 0;
            return;
        }
        self.rx_raw.copy_within(self.rx_offset.., 0);
        self.rx_raw.truncate(self.rx_raw.len() - self.rx_offset);
        self.rx_offset = 0;
    }
}

fn noise_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::random::EntropySource;

    struct TestEntropy(u8);

    impl EntropySource for TestEntropy {
        fn fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), ProtocolError> {
            for byte in bytes {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn record_codec_round_trips_chunked_input() {
        let keys = NoiseKeys {
            tx_key: [1; 32],
            rx_key: [2; 32],
        };
        let reverse = NoiseKeys {
            tx_key: [2; 32],
            rx_key: [1; 32],
        };
        let mut sender = NoiseRecordCodec::new(keys);
        let mut receiver = NoiseRecordCodec::new(reverse);
        let mut encoded = Vec::new();
        sender
            .encode(&vec![7; MAX_PLAINTEXT + 11], &mut encoded)
            .unwrap();
        let mut decoded = Vec::new();
        for chunk in encoded.chunks(17) {
            receiver.decode(chunk, &mut decoded).unwrap();
        }
        assert_eq!(decoded, vec![7; MAX_PLAINTEXT + 11]);
    }

    #[test]
    fn client_handshake_has_reference_lengths() {
        let machine = [3; 32];
        let control = [4; 32];
        let mut entropy = TestEntropy(9);
        let (message, _) =
            client_initiation_with_rng(&machine, &control, 154, &mut entropy).unwrap();
        assert_eq!(message.len(), 101);
        assert_eq!(&message[..3], &[0, 154, MSG_INITIATION]);
    }
}
