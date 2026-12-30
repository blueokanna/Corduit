//! Full-header UDP encapsulation from Tsubasa v2 §7.
use super::{Error, Result};
use crate::crypto::{Digest, hash::Sha256, stream::Aes};
use crate::engine::config::vpn_options::tsubasa::Obfuscation;
use crate::protocol::tsubasa::Key;
use std::io;
use std::net::UdpSocket;
use zeroize::Zeroizing;

const PREFIX: usize = 5;
const HEADER: usize = PREFIX + 12;

struct Mask {
    cipher: Aes,
    prefix: Obfuscation,
    output: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Wire(Option<Box<Mask>>);

impl Wire {
    pub(super) fn new(psk: &Key, prefix: Option<Obfuscation>) -> Result<Self> {
        let Some(prefix) = prefix else {
            return Ok(Self::default());
        };
        let mut hash = Sha256::new();
        hash.update(b"tsubasa-obfs-v1\0");
        hash.update(&psk[..]);
        let key = Zeroizing::new(hash.finalize());
        let cipher = Aes::new(&key[..])
            .map_err(|_| Error::protocol("Tsubasa mask initialization failed"))?;
        Ok(Self(Some(Box::new(Mask {
            cipher,
            prefix,
            output: Vec::new(),
        }))))
    }

    pub(super) fn overhead(&self) -> usize {
        if self.0.is_some() { HEADER } else { 0 }
    }

    pub(super) fn send(&mut self, socket: &UdpSocket, packet: &[u8]) -> io::Result<()> {
        let wire = match &mut self.0 {
            Some(mask) => mask.encode(packet)?,
            None => packet,
        };
        socket.send(wire)?;
        Ok(())
    }

    pub(super) fn decode<'a>(&self, wire: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let Some(mask) = &self.0 else {
            return Some(wire);
        };
        let (header, body) = wire.split_first_chunk_mut::<HEADER>()?;
        apply(&mask.cipher, &header[PREFIX..], body);
        Some(body)
    }
}

impl Mask {
    fn encode(&mut self, packet: &[u8]) -> io::Result<&[u8]> {
        self.output.clear();
        self.output.resize(HEADER, 0);
        getrandom::fill(&mut self.output)
            .map_err(|_| io::Error::other("Tsubasa entropy unavailable"))?;
        if matches!(self.prefix, Obfuscation::Tls) {
            let len = u16::try_from(HEADER - PREFIX + packet.len())
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            self.output[..3].copy_from_slice(&[0x17, 0x03, 0x03]);
            self.output[3..PREFIX].copy_from_slice(&len.to_be_bytes());
        }
        self.output.extend_from_slice(packet);
        let (header, body) = self.output.split_at_mut(HEADER);
        apply(&self.cipher, &header[PREFIX..], body);
        Ok(&self.output)
    }
}

fn apply(cipher: &Aes, nonce: &[u8], body: &mut [u8]) {
    let mut block = [0; 16];
    block[..12].copy_from_slice(nonce);
    for (counter, bytes) in body.chunks_mut(16).enumerate() {
        block[12..].copy_from_slice(&(counter as u32).to_be_bytes());
        let mut keystream = block;
        cipher.encrypt_block(&mut keystream);
        for (byte, mask) in bytes.iter_mut().zip(keystream) {
            *byte ^= mask;
        }
    }
}
