//! Shadowsocks 2022 headers. SIP022 keys never pass through the
//! password derivation or salt pool used by the 2017 protocol.
mod header;
mod server;
#[cfg(test)]
mod tests;
mod udp;
pub(crate) use server::TcpSalts;
pub(crate) use udp::{Association, Sessions};

use super::{AeadCipher, BoxStream, CipherSpec, CipherType, Error, Result, ShadowsocksStream};
use crate::common::stream::handshake::Handshake;
use crate::crypto::codec::base64_decode;
use crate::crypto::hash::Blake3;
use crate::crypto::stream::Aes;
use crate::crypto::util::{ct_eq, zeroize};
use std::io::{ErrorKind, Write};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const TAG: usize = 16;
const CLIENT: u8 = 0;
const SERVER: u8 = 1;
const FIXED: usize = 1 + 8 + 2;
const SESSION_KEY: &[u8] = b"shadowsocks 2022 session subkey";
const IDENTITY_KEY: &[u8] = b"shadowsocks 2022 identity subkey";

pub(super) fn response_prefix_len(spec: CipherSpec) -> usize {
    spec.salt_len * 2 + FIXED + TAG
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Error::protocol("Invalid system clock for Shadowsocks 2022"))
}

fn check_header(header: &[u8], expected: u8, time: u64) -> Result<()> {
    if !header::valid(header, expected, time) {
        return Err(Error::protocol(
            "Invalid Shadowsocks 2022 type or timestamp",
        ));
    }
    Ok(())
}

fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes)
        .map_err(|_| Error::network("Cannot generate Shadowsocks 2022 randomness"))
}

struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

fn derive(context: &[u8], key: &[u8], salt: &[u8]) -> Secret {
    let mut hash = Blake3::new_derive_key(context);
    hash.update(key);
    hash.update(salt);
    Secret(hash.finalize())
}

struct Identity {
    key: Secret,
    next: [u8; 16],
}

pub(crate) struct Keys {
    spec: CipherSpec,
    user: Secret,
    identities: Vec<Identity>,
}

impl Keys {
    pub(crate) fn parse(method: &str, password: &str) -> Result<Arc<Self>> {
        let spec = CipherSpec::new(match method.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => "aes-128-gcm",
            "2022-blake3-aes-256-gcm" => "aes-256-gcm",
            "2022-blake3-chacha20-poly1305" => "chacha20-ietf-poly1305",
            _ => return Err(Error::config("Unsupported Shadowsocks 2022 method")),
        })?;
        let decode = |text: &str| {
            let bad = || Error::config("Expected a fixed-length base64 key for Shadowsocks 2022");
            if text.len() > 44 {
                return Err(bad());
            }
            let mut raw = base64_decode(text).ok_or_else(bad)?;
            let valid = raw.len() == spec.key_len;
            let mut key = Secret([0; 32]);
            if valid {
                key.0[..spec.key_len].copy_from_slice(&raw);
            }
            zeroize(&mut raw);
            valid.then_some(key).ok_or_else(bad)
        };
        let mut parts = password.rsplit(':');
        let user = decode(parts.next().unwrap_or_default())?;
        let mut identities = Vec::new();
        let mut next = &user;
        for part in parts {
            if spec.cipher_type == CipherType::Chacha20Poly1305 || identities.len() >= 8 {
                return Err(Error::config(
                    "SIP023 requires AES and at most eight identity keys",
                ));
            }
            let hash = Blake3::digest(&next.0[..spec.key_len]);
            identities.push(Identity {
                key: decode(part)?,
                next: hash[..16].try_into().unwrap(),
            });
            next = &identities.last().unwrap().key;
        }
        identities.reverse();
        Ok(Arc::new(Self {
            spec,
            user,
            identities,
        }))
    }

    fn session(&self, salt: &[u8]) -> AeadCipher {
        let len = self.spec.key_len;
        let key = derive(SESSION_KEY, &self.user.0[..len], salt);
        AeadCipher::from_bytes(self.spec, &key.0[..len])
    }

    fn aes(&self, key: &Secret) -> Aes {
        Aes::new(&key.0[..self.spec.key_len]).expect("validated SIP022 AES key")
    }

    fn request(&self, address: &[u8], salt: &[u8]) -> Result<(AeadCipher, Vec<u8>)> {
        // The dialer has no application bytes yet. Include nonempty padding
        // in the variable header so server-first protocols work too.
        let mut draw = [0; 2];
        random(&mut draw)?;
        let padding = 1 + u16::from_be_bytes(draw) % 900;
        let size = address.len() + 2 + usize::from(padding);
        let length = u16::try_from(size).map_err(|_| Error::protocol("Oversized SIP022 header"))?;
        let mut hello =
            Vec::with_capacity(salt.len() + self.identities.len() * 16 + FIXED + size + 2 * TAG);
        hello.extend_from_slice(salt);
        for identity in &self.identities {
            let key = derive(IDENTITY_KEY, &identity.key.0[..self.spec.key_len], salt);
            let mut block = identity.next;
            self.aes(&key).encrypt_block(&mut block);
            hello.extend_from_slice(&block);
        }
        let mut enc = self.session(salt);
        let mut header = [CLIENT; FIXED];
        header[1..9].copy_from_slice(&now()?.to_be_bytes());
        header[9..].copy_from_slice(&length.to_be_bytes());
        enc.append_encrypted(&mut hello, &header)?;
        let start = hello.len();
        hello.extend_from_slice(address);
        hello.extend_from_slice(&padding.to_be_bytes());
        let pad_start = hello.len();
        hello.resize(start + size, 0);
        random(&mut hello[pad_start..])?;
        enc.seal_tail(&mut hello, start)?;
        Ok((enc, hello))
    }

    pub(crate) fn connect(
        self: &Arc<Self>,
        mut inner: BoxStream,
        address: &[u8],
        end: Option<Instant>,
    ) -> Result<ShadowsocksStream> {
        let spec = self.spec;
        let mut salt = [0; 32];
        random(&mut salt[..spec.salt_len])?;
        let (enc, hello) = self.request(address, &salt[..spec.salt_len])?;
        let send = |io: &mut dyn Write| -> Result<()> {
            if crate::common::stream::checked_io_count(io.write(&hello), hello.len())?
                != hello.len()
            {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "Short SIP022 request write",
                )
                .into());
            }
            io.flush()?;
            Ok(())
        };
        if let Some(end) = end {
            send(&mut Handshake {
                io: &mut *inner,
                end,
            })?;
        } else {
            send(&mut *inner)?;
        }
        let mut stream = ShadowsocksStream::new(inner, enc, spec, Arc::default());
        stream.response_2022 = Some(Box::new(Response {
            keys: self.clone(),
            salt,
        }));
        stream.chunk_limit = u16::MAX as usize;
        stream.next_stage(super::SsReadStage::Salt, response_prefix_len(spec));
        stream.handshake_end.set(end);
        Ok(stream)
    }
}

pub(super) struct Response {
    keys: Arc<Keys>,
    salt: [u8; 32],
}

impl Response {
    pub(super) fn open(&self, wire: &mut [u8]) -> Result<(AeadCipher, usize)> {
        let len = self.keys.spec.salt_len;
        if wire.len() != response_prefix_len(self.keys.spec) {
            return Err(Error::protocol("Invalid SIP022 response header length"));
        }
        let (salt, body) = wire.split_at_mut(len);
        let (header, tag) = body.split_at_mut(len + FIXED);
        let mut dec = self.keys.session(salt);
        dec.decrypt_record(header, tag)?;
        check_header(header, SERVER, now()?)?;
        if !ct_eq(&header[9..9 + len], &self.salt[..len]) {
            return Err(Error::protocol(
                "SIP022 response belongs to another request",
            ));
        }
        Ok((
            dec,
            usize::from(u16::from_be_bytes(*header.last_chunk().unwrap())),
        ))
    }
}
