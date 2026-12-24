//! RFC 4251 strings and RFC 4253 packets with OpenSSH's RFC 5647 AES-GCM framing.
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::io::{self, Read, Write};

const MAX_PACKET: usize = 64 * 1024;
const TAG: usize = 16;

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn random(out: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(out)
        .map_err(|_| io::Error::other("SSH random source unavailable"))
}

pub(super) fn uint(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

pub(super) fn string(out: &mut Vec<u8>, s: &[u8]) {
    uint(out, s.len() as u32);
    out.extend_from_slice(s);
}

pub(super) struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (value, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("Truncated SSH field"))?;
        self.0 = rest;
        Ok(value)
    }

    pub fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn uint(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn string(&mut self) -> io::Result<&'a [u8]> {
        let n = self.uint()?;
        self.take(n as usize)
    }

    pub fn end(self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("Trailing SSH fields"))
        }
    }
}

pub(super) struct Cipher {
    key: LessSafeKey,
    iv: [u8; 12],
    bytes: u64,
}

impl Cipher {
    pub fn new(key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let key =
            UnboundKey::new(&AES_128_GCM, &key[..16]).map_err(|_| invalid("Invalid SSH key"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
            iv: iv[..12].try_into().unwrap(),
            bytes: 0,
        })
    }

    fn nonce(&mut self, size: usize) -> io::Result<Nonce> {
        self.bytes += size as u64;
        if self.bytes > 1 << 30 {
            return Err(invalid("SSH traffic key byte limit reached"));
        }
        let nonce = Nonce::assume_unique_for_key(self.iv);
        let count = u64::from_be_bytes(self.iv[4..].try_into().unwrap());
        let next = count
            .checked_add(1)
            .ok_or_else(|| invalid("SSH nonce exhausted"))?;
        self.iv[4..].copy_from_slice(&next.to_be_bytes());
        Ok(nonce)
    }
}

#[derive(Default)]
pub(super) struct Sender(pub Option<Cipher>);

impl Sender {
    pub fn send(&mut self, io: &mut impl Write, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() || payload.len() > MAX_PACKET - 20 {
            return Err(invalid("Invalid SSH payload size"));
        }
        let (align, prefix) = if self.0.is_some() { (16, 1) } else { (8, 5) };
        let unpadded = prefix + payload.len();
        let padding = (unpadded + 4).next_multiple_of(align) - unpadded;
        let n = 1 + payload.len() + padding;
        let mut packet = Vec::with_capacity(4 + n + TAG);
        uint(&mut packet, n as u32);
        packet.push(padding as u8);
        packet.extend_from_slice(payload);
        packet.resize(4 + n, 0);
        random(&mut packet[4 + n - padding..])?;
        if let Some(cipher) = &mut self.0 {
            let nonce = cipher.nonce(n)?;
            let (length, body) = packet.split_at_mut(4);
            let tag = cipher
                .key
                .seal_in_place_separate_tag(nonce, Aad::from(length), body)
                .map_err(|_| invalid("SSH encryption failed"))?;
            packet.extend_from_slice(tag.as_ref());
        }
        io.write_all(&packet)
    }
}

#[derive(Default)]
pub(super) struct Receiver {
    pub cipher: Option<Cipher>,
    frame: Vec<u8>,
    filled: usize,
}

impl Receiver {
    // Preserve partial headers and ciphertext across caller read timeouts.
    fn fill(&mut self, io: &mut impl Read, size: usize) -> io::Result<()> {
        if self.frame.len() < size {
            self.frame.resize(size, 0);
        }
        while self.filled < size {
            match io.read(&mut self.frame[self.filled..size]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "SSH transport closed",
                    ));
                }
                Ok(n) => self.filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn receive(&mut self, io: &mut impl Read) -> io::Result<Vec<u8>> {
        self.fill(io, 4)?;
        let n = u32::from_be_bytes(self.frame[..4].try_into().unwrap()) as usize;
        let encrypted = self.cipher.is_some();
        if !(12..=MAX_PACKET).contains(&n)
            || if encrypted {
                !n.is_multiple_of(16)
            } else {
                !(n + 4).is_multiple_of(8)
            }
        {
            return Err(invalid("Invalid SSH packet length"));
        }
        self.fill(io, 4 + n + if encrypted { TAG } else { 0 })?;
        self.filled = 0;
        let (length, body) = self.frame.split_at_mut(4);
        if let Some(cipher) = &mut self.cipher {
            let nonce = cipher.nonce(n)?;
            cipher
                .key
                .open_in_place(nonce, Aad::from(length), body)
                .map_err(|_| invalid("SSH packet authentication failed"))?;
        }
        let padding = body[0] as usize;
        if padding < 4 || padding + 1 >= n {
            return Err(invalid("Invalid SSH padding"));
        }
        let payload = body[1..n - padding].to_vec();
        self.frame.clear();
        Ok(payload)
    }
}
