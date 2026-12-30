//! Tsubasa v2 full headers and authenticated key phases (PROTOCOL.md, v313.05).

use super::replay::Window;
use crate::crypto::{
    Digest,
    aead::{Aead, AeadInPlace, Aes256Gcm},
    dh::{public_key, x25519},
    hash::Sha256,
    kdf::{Argon2idParams, Hkdf, argon2id_cancellable},
    mac::Hmac,
};
use alloc::{vec, vec::Vec};
use zeroize::Zeroizing;

pub(crate) type Key = Zeroizing<[u8; 32]>;
const VERSION: u8 = 2;
const HEADER: usize = 12;
pub(crate) const OVERHEAD: usize = HEADER + 16;
pub(crate) const MAX_PATHS: usize = 16;
const TAG: usize = OVERHEAD - HEADER;
const CAP_POST_QUANTUM: u64 = 1;
pub(crate) const KEM: u8 = 0x0e;
// Bound a key's use well before exhaustion of the 56-bit path counter.
const MAX_PACKETS: u64 = 1 << 31;
const NUMBER_MASK: u64 = (1 << 56) - 1;

pub(crate) fn derive(password: &[u8], active: impl FnMut() -> bool) -> Option<Key> {
    let params = Argon2idParams {
        memory_kib: 65536,
        lanes: 4,
        iterations: 3,
        tag_len: 32,
    };
    let bytes = Zeroizing::new(argon2id_cancellable(
        password,
        b"tsubasa-psk-v1\0\0",
        params,
        active,
    )?);
    Some(Zeroizing::new(bytes.as_slice().try_into().ok()?))
}

fn handshake_cipher(psk: &Key, client: &[u8; 32], server: &[u8]) -> Aes256Gcm {
    // Single-block HKDF-Expand with the Argon2 result as PRK.
    let mut mac = Hmac::<Sha256>::new(&psk[..]);
    mac.update(b"tsubasa-handshake-v1|");
    mac.update(client);
    mac.update(server);
    mac.update(&[1]);
    let mut key = Zeroizing::new([0; 32]);
    mac.finalize_into(&mut key[..]);
    Aes256Gcm::new(&key)
}

pub(crate) struct Initiation {
    private: Key,
    public: [u8; 32],
    post_quantum: bool,
}

pub(crate) struct Handshake {
    pub session: Session,
    pub chain: Option<Key>,
}

impl Initiation {
    pub(crate) fn start(
        psk: &Key,
        now: u64,
        entropy: &[u8; 45],
        post_quantum: bool,
    ) -> Option<(Self, Vec<u8>)> {
        let private = Zeroizing::new(entropy[..32].try_into().ok()?);
        let public = public_key(&private);
        let mut packet = vec![0; 128 + usize::from(entropy[44]) % 153];
        packet[4..36].copy_from_slice(&public);
        packet[36..48].copy_from_slice(&entropy[32..44]);
        let (header, body) = packet.split_at_mut(48);
        let (text, tag) = body.split_at_mut(body.len() - TAG);
        text[..8].copy_from_slice(&now.to_be_bytes());
        text[8..14].copy_from_slice(&[1, 2, VERSION, VERSION, 2, 8]);
        text[14] = u8::from(post_quantum);
        handshake_cipher(psk, &public, &[])
            .encrypt_in_place_detached(&header[36..], &public, text, tag.try_into().ok()?)
            .ok()?;
        Some((
            Self {
                private,
                public,
                post_quantum,
            },
            packet,
        ))
    }

    pub(crate) fn finish(&self, psk: &Key, now: u64, packet: &[u8]) -> Option<Handshake> {
        if packet.len() < 128 {
            return None;
        }
        let server: &[u8; 32] = packet[..32].try_into().ok()?;
        let text = Zeroizing::new(
            handshake_cipher(psk, &self.public, server)
                .decrypt(&packet[32..44], &packet[44..], server)
                .ok()?,
        );
        let timestamp = u64::from_be_bytes(text[..8].try_into().ok()?);
        let id: [u8; 4] = text[8..12].try_into().ok()?;
        if id == [0; 4] || now.abs_diff(timestamp) > 120 {
            return None;
        }
        let mut fields = &text[12..];
        let mut version = None;
        let mut capabilities = None;
        while !fields.is_empty() && fields[0] != 0 {
            let (kind, value) = field(&mut fields)?;
            match kind {
                1 if version.is_none() && value == [VERSION] => version = Some(VERSION),
                2 if capabilities.is_none() => {
                    capabilities = Some(u64::from(*value.first().unwrap_or(&0)) & CAP_POST_QUANTUM);
                }
                1 | 2 | 5 => return None,
                _ => (),
            }
        }
        let version = version?;
        if self.post_quantum && capabilities != Some(CAP_POST_QUANTUM) {
            return None;
        }
        let secret = Zeroizing::new(x25519(&self.private, server));
        if *secret == [0; 32] {
            return None;
        }
        let schedule = Hkdf::<Sha256>::new(Some(&psk[..]), &secret[..]);
        let transcript = [&self.public[..], &server[..], &[version]].concat();
        let chain = if self.post_quantum {
            Some(expand(
                &schedule,
                &[
                    b"tsubasa chain v1|",
                    &transcript,
                    &CAP_POST_QUANTUM.to_le_bytes(),
                ],
            )?)
        } else {
            None
        };
        Some(Handshake {
            session: Session {
                id,
                send: Aes256Gcm::new(&*expand(&schedule, &[b"tsubasa key c2s v0|", &transcript])?),
                receive: Aes256Gcm::new(&*expand(
                    &schedule,
                    &[b"tsubasa key s2c v0|", &transcript],
                )?),
                phase: if chain.is_some() {
                    Phase::Exchange
                } else {
                    Phase::Classical
                },
                primary: Path::new(),
                additional: Vec::new(),
                packets: 0,
            },
            chain,
        })
    }
}

fn expand(schedule: &Hkdf<Sha256>, info: &[&[u8]]) -> Option<Key> {
    let mut key = Zeroizing::new([0; 32]);
    schedule.expand(&info.concat(), &mut key[..]).ok()?;
    Some(key)
}

pub(crate) fn field<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let (value, rest) = rest.split_at_checked(usize::from(len))?;
    *input = rest;
    Some((tag, value))
}

pub(crate) struct Session {
    id: [u8; 4],
    send: Aes256Gcm,
    receive: Aes256Gcm,
    phase: Phase,
    primary: Path,
    additional: Vec<Path>,
    packets: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Classical,
    Exchange,
    Hybrid,
}

impl Phase {
    fn accepts(self, kind: u8) -> bool {
        (self == Self::Exchange) == (kind & 0x3f == KEM)
    }

    fn bit(self) -> u8 {
        if self == Self::Hybrid { 0x80 } else { 0 }
    }
}

struct Path {
    counter: u64,
    replay: Window<128, NUMBER_MASK>,
}

impl Path {
    fn new() -> Self {
        Self {
            counter: 0,
            replay: Window::new(),
        }
    }
}

pub(crate) struct Frame<'a> {
    pub counter: u64,
    pub report: bool,
    pub body: &'a [u8],
    pub fields: &'a [u8],
}

impl Session {
    #[cfg(test)]
    pub(crate) fn test_pair() -> (Self, Self) {
        let make = |send, receive| Self {
            id: [1, 2, 3, 4],
            send: Aes256Gcm::new(&[send; 32]),
            receive: Aes256Gcm::new(&[receive; 32]),
            phase: Phase::Classical,
            primary: Path::new(),
            additional: Vec::new(),
            packets: 0,
        };
        (make(1, 2), make(2, 1))
    }

    pub(crate) fn add_paths(&mut self, paths: usize) {
        debug_assert!((1..=MAX_PATHS).contains(&paths) && self.additional.is_empty());
        self.additional.resize_with(paths - 1, Path::new);
    }

    fn path(&mut self, index: usize) -> Option<&mut Path> {
        if index == 0 {
            Some(&mut self.primary)
        } else {
            self.additional.get_mut(index - 1)
        }
    }

    pub(crate) fn upgrade(
        &mut self,
        chain: &Key,
        secret: &[u8],
        key: &[u8],
        ciphertext: &[u8],
    ) -> Option<()> {
        if self.phase != Phase::Exchange {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update(key);
        digest.update(ciphertext);
        let transcript = digest.finalize();
        let schedule = Hkdf::<Sha256>::new(Some(&chain[..]), secret);
        let send = expand(&schedule, &[b"tsubasa key c2s pq v1|", &transcript])?;
        let receive = expand(&schedule, &[b"tsubasa key s2c pq v1|", &transcript])?;
        self.send = Aes256Gcm::new(&send);
        self.receive = Aes256Gcm::new(&receive);
        self.phase = Phase::Hybrid;
        self.primary = Path::new();
        self.packets = 0;
        Some(())
    }

    /// Write directly into a reusable datagram. The counter is consumed even
    /// on a local socket error, and each direction has a separate key.
    pub(crate) fn seal<'a>(
        &mut self,
        path: usize,
        out: &'a mut Vec<u8>,
        parts: &[&[u8]],
        padding: usize,
        fields: &[u8],
    ) -> Option<&'a [u8]> {
        if self.packets >= MAX_PACKETS || !self.phase.accepts(*parts.first()?.first()?) {
            return None;
        }
        let phase = self.phase.bit();
        let counter = &mut self.path(path)?.counter;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce[4] = phase | path as u8;
        *counter += 1;
        self.packets += 1;
        out.clear();
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&nonce[4..]);
        for part in parts {
            out.extend_from_slice(part);
        }
        if out.len() == HEADER {
            return None;
        }
        out.resize(out.len().checked_add(padding)?, 0);
        if !fields.is_empty() {
            out[HEADER] |= 0x80;
            out.extend_from_slice(fields);
            out.extend_from_slice(&u16::try_from(fields.len()).ok()?.to_be_bytes());
        }
        let (aad, frame) = out.split_at_mut(HEADER);
        let mut tag = [0; TAG];
        self.send
            .encrypt_in_place_detached(&nonce, aad, frame, &mut tag)
            .ok()?;
        out.extend_from_slice(&tag);
        Some(out)
    }

    pub(crate) fn open<'a>(&mut self, path: usize, packet: &'a mut [u8]) -> Option<Frame<'a>> {
        if packet.len() <= OVERHEAD
            || packet[..4] != self.id
            || packet[4] != (self.phase.bit() | path as u8)
        {
            return None;
        }
        let (aad, sealed) = packet.split_at_mut(HEADER);
        let counter = u64::from_be_bytes(aad[4..].try_into().ok()?);
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&aad[4..]);
        let (plain, tag) = sealed.split_at_mut(sealed.len() - TAG);
        self.receive
            .decrypt_in_place_detached(&nonce, aad, plain, tag)
            .ok()?;
        if !self.phase.accepts(plain[0])
            || !self
                .path(path)?
                .replay
                .check_and_record(counter & NUMBER_MASK)
        {
            return None;
        }
        let (body, fields) = if plain[0] & 0x80 != 0 {
            let (data, size) = plain.split_last_chunk::<2>()?;
            let at = data
                .len()
                .checked_sub(usize::from(u16::from_be_bytes(*size)))?;
            data.split_at(at)
        } else {
            (&*plain, &[][..])
        };
        let mut remaining = fields;
        while !remaining.is_empty() {
            field(&mut remaining)?;
        }
        Some(Frame {
            counter,
            report: *body.first()? & 0x40 != 0,
            body,
            fields,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_handshake_binds_version_time_session_and_both_ephemeral_keys() {
        let key = Zeroizing::new([0x42; 32]);
        let (init, packet) = Initiation::start(&key, 1234, &[11; 45], false).unwrap();
        assert_eq!(&packet[..4], &[0; 4]);
        let public = public_key(&[13; 32]);
        let response = |id: u32, version: u8| {
            let mut text = [0; 68];
            text[..8].copy_from_slice(&1234u64.to_be_bytes());
            text[8..12].copy_from_slice(&id.to_be_bytes());
            text[12..15].copy_from_slice(&[1, 1, version]);
            let nonce = [version; 12];
            let sealed = handshake_cipher(&key, &init.public, &public)
                .encrypt(&nonce, &text, &public)
                .unwrap();
            [&public[..], &nonce, &sealed].concat()
        };
        assert!(init.finish(&key, 1234, &response(0, 2)).is_none());
        assert!(init.finish(&key, 1234, &response(42, 1)).is_none());
        let valid = response(42, 2);
        let (required, _) = Initiation::start(&key, 1234, &[11; 45], true).unwrap();
        assert!(required.finish(&key, 1234, &valid).is_none());
        assert!(init.finish(&key, 1355, &valid).is_none());
        assert!(init.finish(&key, 1113, &valid).is_none());
        assert!(init.finish(&key, 1234, &valid[..127]).is_none());
        assert!(
            init.finish(&Zeroizing::new([9; 32]), 1234, &valid)
                .is_none()
        );
        let (other, _) = Initiation::start(&key, 1234, &[12; 45], false).unwrap();
        assert!(other.finish(&key, 1234, &valid).is_none());
        let mut session = init.finish(&key, 1234, &valid).unwrap().session;
        let mut reply = valid;
        reply[0] ^= 1;
        assert!(init.finish(&key, 1234, &reply).is_none());
        let mut packet = Vec::new();
        session
            .seal(0, &mut packet, &[&[0x43]], 0, &[2, 0])
            .unwrap();
        assert!(session.open(0, &mut packet.clone()).is_none());
        core::mem::swap(&mut session.receive, &mut session.send);
        for i in [0, 4, 11, 12, packet.len() - 1] {
            let mut corrupt = packet.clone();
            corrupt[i] ^= 1;
            assert!(session.open(0, &mut corrupt).is_none());
        }
        let mut duplicate = packet.clone();
        let parsed = session.open(0, &mut packet).unwrap();
        assert_eq!(parsed.counter, 0);
        assert_eq!(parsed.fields, [2, 0]);
        assert!(parsed.report);
        assert!(session.open(0, &mut duplicate).is_none());
        session.packets = MAX_PACKETS;
        assert!(session.seal(0, &mut packet, &[&[3]], 0, &[]).is_none());
    }

    #[test]
    fn tsubasa_authenticates_the_phase_and_replay_number_of_each_path() {
        let (mut client, mut server) = Session::test_pair();
        client.phase = Phase::Exchange;
        server.phase = Phase::Exchange;
        let mut packet = Vec::new();
        assert!(client.seal(0, &mut packet, &[&[1]], 0, &[]).is_none());
        client.seal(0, &mut packet, &[&[KEM]], 0, &[]).unwrap();
        let mut old = packet.clone();
        assert!(server.open(0, &mut packet).is_some());

        for session in [&mut client, &mut server] {
            session
                .upgrade(&Zeroizing::new([7; 32]), &[8; 32], &[9; 1184], &[10; 1088])
                .unwrap();
            session.add_paths(2);
        }
        core::mem::swap(&mut server.receive, &mut server.send);
        assert!(server.open(0, &mut old).is_none());
        assert!(client.seal(0, &mut packet, &[&[KEM]], 0, &[]).is_none());
        for path in [0, 1] {
            client.seal(path, &mut packet, &[&[1]], 0, &[]).unwrap();
            let mut replay = packet.clone();
            assert!(server.open(1 - path, &mut packet).is_none());
            assert_eq!(
                server.open(path, &mut packet).unwrap().counter,
                (0x80 | path as u64) << 56
            );
            assert!(server.open(path, &mut replay).is_none());
        }
    }
}
