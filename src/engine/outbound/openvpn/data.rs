//! OpenVPN key method 2 and the authenticated P_DATA_V2 packet format.
//! <https://build.openvpn.net/doxygen/key_generation.html>
//! <https://build.openvpn.net/doxygen/group__data__crypto.html>

use crate::crypto::Digest;
use crate::crypto::aead::{AeadInPlace, AesGcm};
use crate::crypto::hash::{Md5, Sha1};
use crate::crypto::mac::Hmac;
use crate::crypto::util::zeroize;
use crate::engine::error::{Error, Result};

pub(super) const DATA_V2: u8 = 9 << 3;
pub(super) const PING: &[u8; 16] = &[
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];
const HEADER: usize = 8;
const TAG: usize = 16;
// End this key's lifetime well before the 32-bit packet counter can wrap.
const PACKET_LIMIT: u32 = 1 << 24;

#[derive(Clone, Copy)]
pub(super) enum Cipher {
    Aes128,
    Aes256,
}

// The traditional OpenVPN PRF uses RFC 2246 §5 independently of the TLS
// version on the control channel. Both expansion secrets are 48 bytes.
fn prf(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    fn xor_stream<H: Digest>(key: &[u8], seed: &[u8], out: &mut [u8]) {
        let mut a = vec![0; H::OUTPUT_LEN];
        let mut block = vec![0; H::OUTPUT_LEN];
        Hmac::<H>::mac_into(key, seed, &mut a);
        for part in out.chunks_mut(H::OUTPUT_LEN) {
            let mut mac = Hmac::<H>::new(key);
            mac.update(&a);
            mac.update(seed);
            mac.finalize_into(&mut block);
            for (byte, mask) in part.iter_mut().zip(&block) {
                *byte ^= mask;
            }
            let mut next = Hmac::<H>::new(key);
            next.update(&a);
            next.finalize_into(&mut a);
        }
        zeroize(&mut a);
        zeroize(&mut block);
    }
    out.fill(0);
    xor_stream::<Md5>(&secret[..24], seed, out);
    xor_stream::<Sha1>(&secret[24..], seed, out);
}

fn expand(client: &[u8; 112], server: &[u8; 64], sessions: &[u8; 16], keys: &mut [u8; 256]) {
    let mut master = [0; 48];
    let mut seed = [
        b"OpenVPN master secret".as_slice(),
        &client[48..80],
        &server[..32],
    ]
    .concat();
    prf(&client[..48], &seed, &mut master);
    zeroize(&mut seed);
    let mut seed = [
        b"OpenVPN key expansion".as_slice(),
        &client[80..],
        &server[32..],
        sessions,
    ]
    .concat();
    prf(&master, &seed, keys);
    zeroize(&mut master);
    zeroize(&mut seed);
}

struct Direction {
    cipher: AesGcm,
    suffix: [u8; 8],
}

impl Direction {
    fn new(cipher: Cipher, keys: &[u8]) -> Self {
        let len = match cipher {
            Cipher::Aes128 => 16,
            Cipher::Aes256 => 32,
        };
        Self {
            cipher: AesGcm::new(&keys[..len]).expect("fixed AES key size"),
            // The implicit IV starts at the HMAC slot, after 64 key bytes.
            suffix: keys[64..72].try_into().unwrap(),
        }
    }

    fn nonce(&self, id: u32) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&id.to_be_bytes());
        nonce[4..].copy_from_slice(&self.suffix);
        nonce
    }
}

pub(super) struct DataChannel {
    tx: Direction,
    rx: Direction,
    prefix: [u8; 4],
    sent: u32,
    replay: super::replay::Window,
}

impl DataChannel {
    pub(super) fn new(
        client: &[u8; 112],
        server: &[u8; 64],
        sessions: &[u8; 16],
        cipher: Cipher,
        peer_id: u32,
    ) -> Self {
        let mut keys = [0; 256];
        expand(client, server, sessions, &mut keys);
        let tx = Direction::new(cipher, &keys[..128]);
        let rx = Direction::new(cipher, &keys[128..]);
        zeroize(&mut keys);
        let mut prefix = peer_id.to_be_bytes();
        prefix[0] = DATA_V2;
        Self {
            tx,
            rx,
            prefix,
            sent: 0,
            replay: super::replay::Window::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn reverse(&mut self) {
        std::mem::swap(&mut self.tx, &mut self.rx);
    }

    pub(super) fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.sent >= PACKET_LIMIT {
            return Err(Error::protocol("OpenVPN data key expired"));
        }
        self.sent += 1;
        let mut packet = Vec::with_capacity(HEADER + TAG + payload.len());
        packet.extend_from_slice(&self.prefix);
        packet.extend_from_slice(&self.sent.to_be_bytes());
        packet.resize(HEADER + TAG, 0);
        packet.extend_from_slice(payload);
        let (aad, body) = packet.split_at_mut(HEADER);
        let (tag, body) = body.split_first_chunk_mut::<TAG>().unwrap();
        self.tx
            .cipher
            .encrypt_in_place_detached(&self.tx.nonce(self.sent), aad, body, tag)
            .map_err(|_| Error::protocol("OpenVPN encryption failed"))?;
        Ok(packet)
    }

    pub(super) fn open(&mut self, mut packet: Vec<u8>) -> Option<Vec<u8>> {
        if packet.len() <= HEADER + TAG || !packet.starts_with(&self.prefix) {
            return None;
        }
        let id = u32::from_be_bytes(packet[4..8].try_into().ok()?);
        let accepted = self.replay.accepting(id)?;
        let (aad, body) = packet.split_at_mut(HEADER);
        let (tag, body) = body.split_at_mut(TAG);
        self.rx
            .cipher
            .decrypt_in_place_detached(&self.rx.nonce(id), aad, body, tag)
            .ok()?;
        self.replay = accepted;
        packet.drain(..HEADER + TAG);
        Some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(cipher: Cipher) -> DataChannel {
        DataChannel::new(
            &std::array::from_fn(|i| i as u8),
            &std::array::from_fn(|i| (i + 112) as u8),
            &std::array::from_fn(|i| (i + 176) as u8),
            cipher,
            0x012345,
        )
    }

    #[test]
    fn independent_km2_gcm_vectors() {
        // Computed independently using Node's HMAC and AES-GCM APIs. The
        // input is the byte sequence 0..192 in client/server/session order.
        let mut client = channel(Cipher::Aes256);
        let mut server = channel(Cipher::Aes128);
        server.reverse();
        for (sender, expected) in [
            (
                &mut client,
                "4801234500000001cca4ccda4a39c8bf431e41f7a6cbf41d12e678493f409366cba05d8ee8285b4f8c18ced2",
            ),
            (
                &mut server,
                "4801234500000001280cd80341cf670fe34d145c1bae47431acc626066a507cd4439706c6a71eeedb646eceb",
            ),
        ] {
            let packet = sender.seal(b"OpenVPN data channel").unwrap();
            assert_eq!(crate::crypto::codec::hex_encode(&packet), expected);
        }
    }

    #[test]
    fn authenticated_window_accepts_reordering_once_and_never_wraps() {
        let mut client = channel(Cipher::Aes256);
        let mut peer = channel(Cipher::Aes256);
        peer.reverse();
        let first = peer.seal(b"first").unwrap();
        let second = peer.seal(b"second").unwrap();
        for index in [0, 3, 4, 8, 24] {
            let mut bad = first.clone();
            bad[index] ^= 1;
            assert!(client.open(bad).is_none());
        }
        assert_eq!(client.open(second.clone()).unwrap(), b"second");
        assert_eq!(client.open(first.clone()).unwrap(), b"first");
        assert!(client.open(second).is_none());
        let third = peer.seal(b"old").unwrap();
        peer.sent = PACKET_LIMIT - 1;
        assert_eq!(client.open(peer.seal(PING).unwrap()).unwrap(), PING);
        assert!(client.open(third).is_none());
        assert!(peer.seal(PING).is_err());
    }
}
