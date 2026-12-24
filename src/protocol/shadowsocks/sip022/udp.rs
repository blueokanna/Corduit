//! One client session per UDP mapping. Only the reader locks the server
//! windows. Concurrent submissions reserve distinct packet numbers.
#[cfg(test)]
mod tests;
use super::{AeadCipher, CLIENT, CipherType, Error, Keys, Result, SERVER, TAG, now, random};
use crate::crypto::aead::{AeadInPlace, ChaCha20Poly1305};
use crate::crypto::stream::ChaCha20;
use crate::crypto::util::zeroize;
use crate::protocol::{Address, address::AddressRef, replay::Window};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const NONCE: usize = 24;
const SEPARATE: usize = 16;
const ROTATION: Duration = Duration::from_secs(61);

pub(crate) struct Association {
    keys: Arc<Keys>,
    sender: Sender,
    replies: Mutex<Replies>,
}

struct Sender {
    id: [u8; 8],
    next: AtomicU64,
    cipher: Option<AeadCipher>,
}

struct Server {
    id: [u8; 8],
    cipher: Option<AeadCipher>,
    received: Window<129, { u64::MAX }>,
    seen: Instant,
}

#[derive(Default)]
struct Replies {
    current: Option<Box<Server>>,
    previous: Option<Box<Server>>,
}

impl Replies {
    fn lookup(&mut self, id: [u8; 8]) -> Option<&mut Server> {
        self.current
            .as_deref_mut()
            .filter(|s| s.id == id)
            .or_else(|| self.previous.as_deref_mut().filter(|s| s.id == id))
    }

    fn accept(
        &mut self,
        id: [u8; 8],
        number: u64,
        cipher: Option<AeadCipher>,
        time: Instant,
    ) -> Result<()> {
        if let Some(server) = self.lookup(id) {
            if !server.received.check_and_record(number) {
                return Err(Error::protocol("Replayed Shadowsocks 2022 datagram"));
            }
            server.seen = time;
            return Ok(());
        }
        // A third session can displace the oldest only after a minute of silence.
        if self
            .previous
            .as_ref()
            .is_some_and(|s| time.saturating_duration_since(s.seen) < ROTATION)
        {
            return Err(Error::protocol("Too many Shadowsocks 2022 server sessions"));
        }
        let mut received = Window::new();
        received.check_and_record(number);
        self.previous = self.current.replace(Box::new(Server {
            id,
            cipher,
            received,
            seen: time,
        }));
        Ok(())
    }
}

fn xchacha(key: &[u8; 32], nonce: &[u8]) -> (ChaCha20Poly1305, [u8; 12]) {
    let mut subkey = ChaCha20::hchacha20(key, nonce.first_chunk().unwrap());
    let cipher = ChaCha20Poly1305::new(&subkey);
    zeroize(&mut subkey);
    let mut iv = [0; 12];
    iv[4..].copy_from_slice(&nonce[16..]);
    (cipher, iv)
}

impl Keys {
    fn chacha(&self) -> bool {
        self.spec.cipher_type == CipherType::Chacha20Poly1305
    }

    pub(crate) fn check_size(&self, address: AddressRef<'_>, len: usize) -> Result<()> {
        self.packet_size(address, len, false).map(drop)
    }

    fn packet_size(&self, address: AddressRef<'_>, len: usize, response: bool) -> Result<usize> {
        let extra = if self.chacha() {
            NONCE
        } else if response {
            0
        } else {
            self.identities.len() * 16
        };
        let overhead = extra
            + SEPARATE
            + super::FIXED
            + usize::from(response) * 8
            + address.serialized_len()
            + TAG;
        if overhead.saturating_add(len) > crate::common::datagram::MAX_PAYLOAD {
            return Err(Error::protocol("Oversized Shadowsocks 2022 datagram"));
        }
        Ok(overhead + len)
    }
}

impl Sender {
    fn new(keys: &Keys) -> Result<Self> {
        let mut id = [0; 8];
        random(&mut id)?;
        Ok(Self {
            cipher: (!keys.chacha()).then(|| keys.session(&id)),
            id,
            next: AtomicU64::new(0),
        })
    }

    fn packet(
        &self,
        keys: &Keys,
        client: Option<[u8; 8]>,
        address: AddressRef<'_>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let capacity = keys.packet_size(address, data.len(), client.is_some())?;
        let number = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::protocol("Shadowsocks 2022 packet counter exhausted"))?;
        let mut separate = [0; SEPARATE];
        separate[..8].copy_from_slice(&self.id);
        separate[8..].copy_from_slice(&number.to_be_bytes());
        let mut out = Vec::with_capacity(capacity);
        let start = if keys.chacha() {
            out.resize(NONCE, 0);
            random(&mut out)?;
            out.extend_from_slice(&separate);
            NONCE
        } else {
            let identities = if client.is_none() {
                keys.identities.as_slice()
            } else {
                &[]
            };
            let first = identities.first().map_or(&keys.user, |i| &i.key);
            let mut block = separate;
            keys.aes(first).encrypt_block(&mut block);
            out.extend_from_slice(&block);
            for identity in identities {
                let mut block = identity.next;
                for (byte, value) in block.iter_mut().zip(separate) {
                    *byte ^= value;
                }
                keys.aes(&identity.key).encrypt_block(&mut block);
                out.extend_from_slice(&block);
            }
            out.len()
        };
        out.push(if client.is_some() { SERVER } else { CLIENT });
        out.extend_from_slice(&now()?.to_be_bytes());
        if let Some(client) = client {
            out.extend_from_slice(&client);
        }
        out.extend_from_slice(&0u16.to_be_bytes()); // optional UDP padding
        address
            .write_to_vec(&mut out)
            .map_err(|_| Error::protocol("Invalid SIP022 address"))?;
        out.extend_from_slice(data);
        let (prefix, body) = out.split_at_mut(start);
        let mut tag = [0; TAG];
        if let Some(cipher) = &self.cipher {
            cipher
                .cipher()
                .encrypt_in_place_detached(&separate[4..], &[], body, &mut tag)
        } else {
            let (cipher, iv) = xchacha(&keys.user.0, prefix);
            cipher.encrypt_in_place_detached(&iv, &[], body, &mut tag)
        }
        .map_err(|_| Error::protocol("Cannot seal SIP022 datagram"))?;
        out.extend_from_slice(&tag);
        Ok(out)
    }
}

fn bad() -> Error {
    Error::protocol("Invalid Shadowsocks 2022 datagram")
}

struct Packet<'a> {
    id: [u8; 8],
    number: u64,
    body: &'a mut [u8],
    // ChaCha verifies the tag before the session ID is available. AES must
    // always authenticate after looking up the session-specific key.
    aes_tag: Option<&'a [u8; TAG]>,
}

impl<'a> Packet<'a> {
    fn split(keys: &Keys, wire: &'a mut [u8]) -> Result<Self> {
        let (packet, tag) = wire.split_last_chunk_mut::<TAG>().ok_or_else(bad)?;
        // ChaCha encrypts the session and packet IDs along with the body.
        let clear = if keys.chacha() {
            let (nonce, ciphertext) = packet.split_first_chunk_mut::<NONCE>().ok_or_else(bad)?;
            let (cipher, iv) = xchacha(&keys.user.0, nonce);
            cipher
                .decrypt_in_place_detached(&iv, &[], ciphertext, tag)
                .map_err(|_| bad())?;
            ciphertext
        } else {
            packet
        };
        let (separate, body) = clear.split_first_chunk_mut::<SEPARATE>().ok_or_else(bad)?;
        if !keys.chacha() {
            keys.aes(&keys.user).decrypt_block(separate);
        }
        let id = *separate.first_chunk::<8>().unwrap();
        let number = u64::from_be_bytes(*separate.last_chunk().unwrap());
        Ok(Self {
            id,
            number,
            body,
            aes_tag: (!keys.chacha()).then_some(tag),
        })
    }

    fn open(
        self,
        cipher: Option<&AeadCipher>,
        client: Option<[u8; 8]>,
    ) -> Result<(Address, &'a [u8])> {
        if let Some(tag) = self.aes_tag {
            let cipher = cipher.ok_or_else(bad)?;
            let mut iv = [0; 12];
            iv[..4].copy_from_slice(&self.id[4..]);
            iv[4..].copy_from_slice(&self.number.to_be_bytes());
            cipher
                .cipher()
                .decrypt_in_place_detached(&iv, &[], self.body, tag)
                .map_err(|_| bad())?;
        }
        let (address, payload) =
            super::header::datagram(self.body, client, now()?).ok_or_else(bad)?;
        Ok((address.to_owned(), payload))
    }
}

impl Association {
    pub(crate) fn new(keys: Arc<Keys>) -> Result<Self> {
        Ok(Self {
            sender: Sender::new(&keys)?,
            keys,
            replies: Mutex::default(),
        })
    }

    pub(crate) fn packet(&self, address: AddressRef<'_>, data: &[u8]) -> Result<Vec<u8>> {
        self.sender.packet(&self.keys, None, address, data)
    }

    pub(crate) fn reply<'a, T>(
        &self,
        wire: &'a mut [u8],
        validate: impl FnOnce(Address, usize) -> Result<T>,
    ) -> Result<(T, &'a [u8])> {
        let packet = Packet::split(&self.keys, wire)?;
        let (id, number) = (packet.id, packet.number);
        if id == self.sender.id {
            return Err(bad());
        }
        let mut replies = self.replies.lock();
        let mut candidate = None;
        let cipher = match replies.lookup(id) {
            Some(server) => server.cipher.as_ref(),
            None if self.keys.chacha() => None,
            None => Some(&*candidate.insert(self.keys.session(&id))),
        };
        let (address, payload) = packet.open(cipher, Some(self.sender.id))?;
        let source = validate(address, payload.len())?;
        replies.accept(id, number, candidate, Instant::now())?;
        Ok((source, payload))
    }
}

const SESSION_LIMIT: usize = 1024;
const SESSION_IDLE: Duration = Duration::from_secs(120);

struct Client {
    receiver: Option<AeadCipher>,
    sender: Sender,
    state: Mutex<ClientState>,
}

struct ClientState {
    peer: SocketAddr,
    seen: Instant,
    received: Window<129, { u64::MAX }>,
}

#[derive(Default)]
struct Table {
    clients: HashMap<[u8; 8], Arc<Client>>,
    sweep: Option<Instant>,
}

/// Shared across listeners and reloads for a given method and key. The server
/// ID distinguishes successive uses of the same client ID by late callbacks.
#[derive(Default)]
pub(crate) struct Sessions(Mutex<Table>);

impl Sessions {
    pub(crate) fn receive<'a, T>(
        &self,
        keys: &Keys,
        peer: SocketAddr,
        wire: &'a mut [u8],
        validate: impl FnOnce(Address) -> Result<T>,
    ) -> Result<([u8; 16], T, &'a [u8])> {
        let packet = Packet::split(keys, wire)?;
        let (id, number) = (packet.id, packet.number);
        let existing = self.0.lock().clients.get(&id).cloned();
        let mut candidate = None;
        let cipher = match &existing {
            Some(client) => client.receiver.as_ref(),
            None if keys.chacha() => None,
            None => Some(&*candidate.insert(keys.session(&id))),
        };
        let (address, payload) = packet.open(cipher, None)?;
        let target = validate(address)?;
        let mut table = self.0.lock();
        let time = Instant::now();
        if table
            .sweep
            .is_none_or(|last| time.duration_since(last) >= Duration::from_secs(1))
        {
            table
                .clients
                .retain(|_, client| time.duration_since(client.state.lock().seen) < SESSION_IDLE);
            table.sweep = Some(time);
        }
        let full = table.clients.len() >= SESSION_LIMIT;
        let client = match table.clients.entry(id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                if full {
                    return Err(Error::protocol("SIP022 UDP session limit reached"));
                }
                let sender = Sender::new(keys)?;
                if sender.id == id {
                    return Err(bad());
                }
                entry.insert(Arc::new(Client {
                    receiver: candidate.or_else(|| (!keys.chacha()).then(|| keys.session(&id))),
                    sender,
                    state: Mutex::new(ClientState {
                        peer,
                        seen: time,
                        received: Window::new(),
                    }),
                }))
            }
        };
        let mut state = client.state.lock();
        if !state.received.check_and_record(number) {
            return Err(bad());
        }
        state.peer = peer;
        state.seen = time;
        let mut token = [0; 16];
        token[..8].copy_from_slice(&id);
        token[8..].copy_from_slice(&client.sender.id);
        Ok((token, target, payload))
    }

    pub(crate) fn respond(
        &self,
        keys: &Keys,
        token: [u8; 16],
        source: AddressRef<'_>,
        data: &[u8],
    ) -> Result<(SocketAddr, Vec<u8>)> {
        let id = *token.first_chunk::<8>().unwrap();
        let client = self.0.lock().clients.get(&id).cloned().ok_or_else(bad)?;
        if client.sender.id != token[8..] {
            return Err(bad());
        }
        let bytes = client.sender.packet(keys, Some(id), source, data)?;
        let state = client.state.lock();
        if state.seen.elapsed() >= SESSION_IDLE {
            return Err(bad());
        }
        Ok((state.peer, bytes))
    }
}
