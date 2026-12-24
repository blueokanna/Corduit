//! Shadowsocks stream framing shared by AEAD 2017 and SIP022.
pub(crate) mod sip022;
use crate::common::{
    error::{Error, Result},
    stream::BoxStream,
};
#[cfg(test)]
use crate::crypto::aead::Aead;
use crate::crypto::aead::{AeadInPlace, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use crate::crypto::digest::Digest;
use crate::crypto::hash::{Md5, Sha1};
use crate::crypto::kdf::Hkdf;
use crate::protocol::salts::SaltHistory;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A `std::io::Read + Write + SyncStream` adapter over the Shadowsocks
/// chunked-encryption codec, so the bidirectional relay can drive the
/// upstream socket: writes encrypt one chunk at a time, reads consume the
/// server salt once and then decrypt chunk-by-chunk. Read/write timeouts
/// surface as `WouldBlock`/`TimedOut` and are treated as idle by the relay.
pub(crate) struct ShadowsocksStream {
    pub(crate) inner: BoxStream,
    pub(crate) handshake_end: std::cell::Cell<Option<Instant>>,
    read_timeout: std::cell::Cell<Option<Duration>>,
    pub(crate) enc: AeadCipher,
    dec: Option<AeadCipher>,
    response_salt: Option<Vec<u8>>,
    peer_salt: Option<(Arc<SaltHistory>, [u8; 32])>,
    password: Arc<str>,
    response_2022: Option<Box<sip022::Response>>,
    chunk_limit: usize,
    pub(crate) cipher_spec: CipherSpec,
    // Only authenticated bytes of `wire` are visible to the caller.
    ready: std::ops::Range<usize>,
    eof: bool,
    stage: SsReadStage,
    wire: Vec<u8>,
    filled: usize,
    read_failed: bool,
    write_failed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SsReadStage {
    Salt,
    Length,
    Payload,
}

impl ShadowsocksStream {
    pub(crate) fn new(
        inner: BoxStream,
        enc: AeadCipher,
        cipher_spec: CipherSpec,
        password: Arc<str>,
    ) -> Self {
        Self {
            inner,
            handshake_end: std::cell::Cell::new(None),
            read_timeout: std::cell::Cell::new(None),
            enc,
            dec: None,
            response_salt: None,
            peer_salt: None,
            password,
            response_2022: None,
            chunk_limit: 0x3fff,
            cipher_spec,
            ready: 0..0,
            eof: false,
            stage: SsReadStage::Salt,
            wire: vec![0; cipher_spec.salt_len],
            filled: 0,
            read_failed: false,
            write_failed: false,
        }
    }

    pub(crate) fn verify_peer_salt(&mut self, history: Arc<SaltHistory>) {
        self.peer_salt = Some((history, [0; 32]));
    }

    /// The first client record must authenticate before the server sends its salt.
    pub(crate) fn accept(
        mut inner: BoxStream,
        spec: CipherSpec,
        password: &str,
        end: Instant,
    ) -> Result<(Self, Vec<u8>, Vec<u8>)> {
        use std::io::Read;
        let mut incoming = vec![0; spec.salt_len];
        crate::common::stream::handshake::Handshake {
            io: &mut *inner,
            end,
        }
        .read_exact(&mut incoming)?;
        let mut response = vec![0; spec.salt_len];
        getrandom::fill(&mut response)
            .map_err(|_| Error::network("Cannot generate response salt"))?;
        let enc = AeadCipher::new(spec, derive_subkey_for_cipher(password, &response, &spec)?);
        let mut stream = Self::new(inner, enc, spec, Arc::default());
        stream.dec = Some(AeadCipher::new(
            spec,
            derive_subkey_for_cipher(password, &incoming, &spec)?,
        ));
        stream.next_stage(SsReadStage::Length, 2 + spec.tag_len);
        stream.response_salt = Some(response.clone());
        stream.handshake_end.set(Some(end));
        Ok((stream, incoming, response))
    }

    #[cfg(test)]
    pub(crate) fn change_test_password(&mut self, password: &str) {
        self.password = password.into();
    }

    #[cfg(test)]
    pub(crate) fn at_eof(&self) -> bool {
        self.eof
    }

    fn next_stage(&mut self, stage: SsReadStage, size: usize) {
        self.stage = stage;
        self.wire.resize(size, 0);
        self.filled = 0;
    }

    // Persist every framing byte and nonce across the relay's short read polls.
    // EOF is clean only between records, never inside a salt, length or tag.
    fn read_chunk(&mut self, deadline: Option<Instant>) -> std::io::Result<Option<usize>> {
        loop {
            {
                while self.filled < self.wire.len() {
                    // A salt, length and fragmented payload share one read
                    // budget so a trickle cannot monopolize the UDP writer.
                    if let Some(end) = deadline {
                        self.inner
                            .set_read_timeout(Some(crate::common::stream::handshake::left(end)?))?;
                    }
                    match self.inner.read(&mut self.wire[self.filled..]) {
                        Ok(0) if self.stage == SsReadStage::Length && self.filled == 0 => {
                            return Ok(None);
                        }
                        Ok(0) => {
                            let message = if self.stage == SsReadStage::Salt && self.filled == 0 {
                                "Shadowsocks peer closed before sending a response (no salt received); \
                                 check server reachability, cipher/password and SIP003 plugin settings"
                                    .to_string()
                            } else {
                                let stage = match self.stage {
                                    SsReadStage::Salt => "salt",
                                    SsReadStage::Length => "encrypted length",
                                    SsReadStage::Payload => "encrypted payload",
                                };
                                format!(
                                    "truncated Shadowsocks record: {stage}, received {} of {} bytes",
                                    self.filled,
                                    self.wire.len()
                                )
                            };
                            return Err(std::io::Error::new(ErrorKind::UnexpectedEof, message));
                        }
                        Ok(n) => {
                            self.filled += n;
                            // SIP022 §3.1.3 requires the salt and fixed header
                            // in one successful read. A poll timeout consumes none.
                            if self.response_2022.is_some() && self.filled != self.wire.len() {
                                return Err(ErrorKind::UnexpectedEof.into());
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    }
                }
            }
            match self.stage {
                SsReadStage::Salt => {
                    if let Some(response) = self.response_2022.take() {
                        let (dec, size) = response
                            .open(&mut self.wire)
                            .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
                        self.dec = Some(dec);
                        self.next_stage(SsReadStage::Payload, size + self.cipher_spec.tag_len);
                        continue;
                    }
                    let key =
                        derive_subkey_for_cipher(&self.password, &self.wire, &self.cipher_spec)
                            .map_err(|error| {
                                std::io::Error::new(ErrorKind::InvalidData, error.to_string())
                            })?;
                    self.dec = Some(AeadCipher::new(self.cipher_spec, key));
                    if let Some((_, salt)) = &mut self.peer_salt {
                        salt[..self.wire.len()].copy_from_slice(&self.wire);
                    }
                    self.next_stage(SsReadStage::Length, 2 + self.cipher_spec.tag_len);
                }
                SsReadStage::Length | SsReadStage::Payload => {
                    let size = self.wire.len() - self.cipher_spec.tag_len;
                    let (data, tag) = self.wire.split_at_mut(size);
                    self.dec
                        .as_mut()
                        .expect("salt initialized cipher")
                        .decrypt_record(data, tag)
                        .map_err(|error| {
                            std::io::Error::new(ErrorKind::InvalidData, error.to_string())
                        })?;
                    if self.stage == SsReadStage::Payload {
                        if let Some((history, salt)) = self.peer_salt.take() {
                            history
                                .remember(&salt[..self.cipher_spec.salt_len])
                                .map_err(|e| {
                                    std::io::Error::new(ErrorKind::InvalidData, e.to_string())
                                })?;
                        }
                        return Ok(Some(size));
                    }
                    let size = u16::from_be_bytes([data[0], data[1]]) as usize;
                    if size > self.chunk_limit {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidData,
                            "Shadowsocks record exceeds 16 KiB",
                        ));
                    }
                    self.next_stage(SsReadStage::Payload, size + self.cipher_spec.tag_len);
                }
            }
        }
    }
}

impl std::io::Read for ShadowsocksStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.read_failed {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "Shadowsocks reader already failed",
            ));
        }
        let deadline = self.handshake_end.get().or_else(|| {
            self.read_timeout
                .get()
                .and_then(|t| Instant::now().checked_add(t))
        });
        loop {
            if self.eof {
                return Ok(0);
            }
            if self.ready.is_empty() {
                match self.read_chunk(deadline) {
                    Ok(Some(size)) => self.ready = 0..size,
                    Ok(None) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Err(error) => {
                        self.read_failed =
                            !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
                        return Err(error);
                    }
                }
            }
            let n = self.ready.len().min(buf.len());
            buf[..n].copy_from_slice(&self.wire[self.ready.start..self.ready.start + n]);
            self.ready.start += n;
            if self.ready.is_empty() {
                self.next_stage(SsReadStage::Length, 2 + self.cipher_spec.tag_len);
            }
            if n != 0 {
                return Ok(n);
            }
        }
    }
}

impl std::io::Write for ShadowsocksStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.write_failed {
            return Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "Shadowsocks writer already failed",
            ));
        }
        // Report progress one complete record at a time. Once a nonce has
        // been consumed a partial wire write must terminate this direction.
        let chunk = &buf[..buf.len().min(self.chunk_limit)];
        let mut frame = self.response_salt.take().unwrap_or_default();
        self.write_failed = true;
        let first = !frame.is_empty() && self.chunk_limit == u16::MAX as usize;
        if first {
            self.first_response(&mut frame, chunk)
        } else {
            append_payload(&mut frame, &mut self.enc, chunk)
        }
        .map_err(std::io::Error::other)?;
        if first {
            if self.inner.write(&frame)? != frame.len() {
                return Err(ErrorKind::WriteZero.into());
            }
        } else if let Some(end) = self.handshake_end.get() {
            crate::common::stream::handshake::Handshake {
                io: &mut *self.inner,
                end,
            }
            .write_all(&frame)?;
        } else {
            self.inner.write_all(&frame)?;
        }
        self.write_failed = false;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl crate::common::stream::SyncStream for ShadowsocksStream {
    fn finish_write(&mut self) -> std::io::Result<()> {
        self.inner.finish_write()
    }

    /// Tolerant half-close: the inner stream may be a TLS session whose own
    /// hook closes the socket, and macOS reports a repeated `shutdown(Write)`
    /// as `ENOTCONN` — neither leaves the write half usable.
    fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        crate::common::stream::shutdown_lenient(&*self.inner, how)
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        // The chain clears transport timeouts when every hop has finished.
        if timeout.is_none() {
            self.handshake_end.set(None);
        }
        self.inner.set_read_timeout(timeout)?;
        self.read_timeout.set(timeout);
        Ok(())
    }

    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}

/// AEAD cipher specifications
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CipherSpec {
    pub key_len: usize,
    pub salt_len: usize,
    pub tag_len: usize,
    pub cipher_type: CipherType,
}

/// Cipher type enumeration
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CipherType {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl CipherSpec {
    pub fn new(method: &str) -> Result<Self> {
        match method.to_lowercase().as_str() {
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self {
                key_len: 32,
                salt_len: 32,
                tag_len: 16,
                cipher_type: CipherType::Aes256Gcm,
            }),
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self {
                key_len: 16,
                salt_len: 16,
                tag_len: 16,
                cipher_type: CipherType::Aes128Gcm,
            }),
            "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => Ok(Self {
                key_len: 32,
                salt_len: 32,
                tag_len: 16,
                cipher_type: CipherType::Chacha20Poly1305,
            }),
            name if name.starts_with("2022-") => Err(Error::config(
                "Shadowsocks 2022 requires SIP022 framing and a fixed-length key",
            )),
            _ => Err(Error::config(format!(
                "Unsupported shadowsocks cipher: {}",
                method
            ))),
        }
    }
}

/// Derive key from password using EVP_BytesToKey (OpenSSL-style MD5)
pub(crate) fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    let mut key = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password.as_bytes());
        prev = hasher.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

/// HKDF-SHA1 derive subkey (from master key + salt)
fn derive_subkey(password: &str, salt: &[u8], key_len: usize) -> Result<Vec<u8>> {
    // First derive master key from password using EVP_BytesToKey
    let master_key = evp_bytes_to_key(password, key_len);

    // Then derive session subkey using HKDF-SHA1
    let hk = Hkdf::<Sha1>::new(Some(salt), &master_key);
    let mut okm = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut okm)
        .map_err(|e| Error::protocol(format!("HKDF expand failed: {}", e)))?;
    Ok(okm)
}

/// Derive subkey based on cipher type
pub(crate) fn derive_subkey_for_cipher(
    password: &str,
    salt: &[u8],
    cipher_spec: &CipherSpec,
) -> Result<Vec<u8>> {
    derive_subkey(password, salt, cipher_spec.key_len)
}

/// AEAD cipher with incrementing nonce
/// Supports AES-256-GCM, AES-128-GCM, and ChaCha20-Poly1305
#[allow(clippy::large_enum_variant)]
enum AeadCipherInner {
    Aes256Gcm(Aes256Gcm),
    Aes128Gcm(Aes128Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

pub(crate) struct AeadCipher {
    inner: AeadCipherInner,
    counter: u64,
}

impl AeadCipher {
    pub(crate) fn new(spec: CipherSpec, mut key: Vec<u8>) -> Self {
        let cipher = Self::from_bytes(spec, &key);
        crate::crypto::util::zeroize(&mut key);
        cipher
    }

    fn from_bytes(spec: CipherSpec, key: &[u8]) -> Self {
        let inner = match spec.cipher_type {
            CipherType::Aes256Gcm => AeadCipherInner::Aes256Gcm(
                Aes256Gcm::new_from_slice(key).expect("validated key length"),
            ),
            CipherType::Aes128Gcm => AeadCipherInner::Aes128Gcm(
                Aes128Gcm::new_from_slice(key).expect("validated key length"),
            ),
            CipherType::Chacha20Poly1305 => AeadCipherInner::ChaCha20Poly1305(
                ChaCha20Poly1305::new_from_slice(key).expect("validated key length"),
            ),
        };
        Self { inner, counter: 0 }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| Error::protocol("Shadowsocks record limit reached"))?;
        Ok(nonce)
    }

    fn cipher(&self) -> &dyn AeadInPlace {
        match &self.inner {
            AeadCipherInner::Aes256Gcm(cipher) => cipher,
            AeadCipherInner::Aes128Gcm(cipher) => cipher,
            AeadCipherInner::ChaCha20Poly1305(cipher) => cipher,
        }
    }

    fn append_encrypted(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) -> Result<()> {
        let start = out.len();
        out.extend_from_slice(plaintext);
        self.seal_tail(out, start)
    }

    fn seal_tail(&mut self, out: &mut Vec<u8>, start: usize) -> Result<()> {
        let nonce = self.next_nonce()?;
        let mut tag = [0; 16];
        self.cipher()
            .encrypt_in_place_detached(&nonce, &[], &mut out[start..], &mut tag)
            .map_err(|e| Error::protocol(format!("AEAD encrypt failed: {e:?}")))?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + 16);
        self.append_encrypted(&mut out, plaintext)?;
        Ok(out)
    }

    fn decrypt_record(&mut self, data: &mut [u8], tag: &[u8]) -> Result<()> {
        let nonce = self.next_nonce()?;
        self.cipher()
            .decrypt_in_place_detached(&nonce, &[], data, tag)
            .map_err(|e| Error::protocol(format!("AEAD decrypt failed: {e:?}")))
    }

    #[cfg(test)]
    pub(crate) fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let (data, tag) = ciphertext.split_at(ciphertext.len().saturating_sub(16));
        let mut data = data.to_vec();
        self.decrypt_record(&mut data, tag)?;
        Ok(data)
    }
}

pub(crate) fn append_chunk(out: &mut Vec<u8>, enc: &mut AeadCipher, data: &[u8]) -> Result<()> {
    if data.len() > 0x3fff {
        return Err(Error::protocol("Shadowsocks chunk too large (>16KB)"));
    }
    append_payload(out, enc, data)
}

fn append_payload(out: &mut Vec<u8>, enc: &mut AeadCipher, data: &[u8]) -> Result<()> {
    let len =
        u16::try_from(data.len()).map_err(|_| Error::protocol("Oversized Shadowsocks chunk"))?;
    out.reserve(data.len() + 34);
    enc.append_encrypted(out, &len.to_be_bytes())?;
    // An empty payload still has an authentication tag and consumes a nonce.
    enc.append_encrypted(out, data)
}

#[cfg(test)]
pub(crate) fn seal_datagram(
    password: &str,
    spec: CipherSpec,
    addr: &super::Address,
    data: &[u8],
) -> Result<Vec<u8>> {
    seal_to(password, spec, addr.borrowed(), data)
}

pub(crate) fn check_size(
    spec: CipherSpec,
    addr: super::address::AddressRef<'_>,
    size: usize,
) -> Result<()> {
    let overhead = spec.salt_len + spec.tag_len + addr.serialized_len();
    if size > 65_527usize.saturating_sub(overhead) || overhead > 65_527 {
        return Err(Error::protocol("Oversized Shadowsocks UDP packet"));
    }
    Ok(())
}

pub(crate) fn seal_to(
    password: &str,
    spec: CipherSpec,
    addr: super::address::AddressRef<'_>,
    data: &[u8],
) -> Result<Vec<u8>> {
    let overhead = spec.salt_len + spec.tag_len + addr.serialized_len();
    check_size(spec, addr, data.len())?;
    let mut packet = Vec::with_capacity(overhead + data.len());
    packet.resize(spec.salt_len, 0);
    getrandom::fill(&mut packet).map_err(|_| Error::network("Cannot generate Shadowsocks salt"))?;
    let key = derive_subkey_for_cipher(password, &packet, &spec)?;
    addr.write_to_vec(&mut packet)
        .map_err(|error| Error::protocol(error.to_string()))?;
    packet.extend_from_slice(data);
    let mut tag = [0; 16];
    AeadCipher::new(spec, key)
        .cipher()
        .encrypt_in_place_detached(&[0; 12], &[], &mut packet[spec.salt_len..], &mut tag)
        .map_err(|_| Error::protocol("Cannot encrypt Shadowsocks datagram"))?;
    packet.extend_from_slice(&tag);
    Ok(packet)
}

pub(crate) fn open_in_place<'a>(
    password: &str,
    spec: CipherSpec,
    packet: &'a mut [u8],
) -> Result<(&'a [u8], super::Address, &'a [u8])> {
    if packet.len() < spec.salt_len + spec.tag_len {
        return Err(Error::protocol("Truncated Shadowsocks datagram"));
    }
    let (salt, body) = packet.split_at_mut(spec.salt_len);
    let key = derive_subkey_for_cipher(password, salt, &spec)?;
    let (clear, tag) = body.split_at_mut(body.len() - spec.tag_len);
    AeadCipher::new(spec, key).decrypt_record(clear, tag)?;
    let (address, size) =
        super::Address::read_from(clear).map_err(|error| Error::protocol(error.to_string()))?;
    Ok((salt, address, &clear[size..]))
}

#[cfg(test)]
pub(crate) fn open_datagram(
    password: &str,
    spec: CipherSpec,
    packet: &[u8],
) -> Result<(super::Address, Vec<u8>)> {
    if packet.len() < spec.salt_len + spec.tag_len {
        return Err(Error::protocol("Truncated Shadowsocks datagram"));
    }
    let (salt, body) = packet.split_at(spec.salt_len);
    let key = derive_subkey_for_cipher(password, salt, &spec)?;
    let mut clear = decrypt_udp_payload(&key, body, &spec)?;
    let (address, size) =
        super::Address::read_from(&clear).map_err(|error| Error::protocol(error.to_string()))?;
    clear.drain(..size);
    Ok((address, clear))
}

#[cfg(test)]
pub(crate) fn encrypt_udp_payload(
    key: &[u8],
    plaintext: &[u8],
    cipher_spec: &CipherSpec,
) -> Result<Vec<u8>> {
    // UDP uses nonce = 0 for single-shot encryption
    let nonce = [0u8; 12];

    match cipher_spec.cipher_type {
        CipherType::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .encrypt(&nonce, plaintext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD encrypt failed: {:?}", e)))
        }
        CipherType::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .encrypt(&nonce, plaintext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD encrypt failed: {:?}", e)))
        }
        CipherType::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).expect("validated key length");
            cipher
                .encrypt(&nonce, plaintext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD encrypt failed: {:?}", e)))
        }
    }
}

/// Decrypt UDP payload (single-shot, not chunked like TCP)
#[cfg(test)]
pub(crate) fn decrypt_udp_payload(
    key: &[u8],
    ciphertext: &[u8],
    cipher_spec: &CipherSpec,
) -> Result<Vec<u8>> {
    // UDP uses nonce = 0 for single-shot decryption
    let nonce = [0u8; 12];

    match cipher_spec.cipher_type {
        CipherType::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .decrypt(&nonce, ciphertext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD decrypt failed: {:?}", e)))
        }
        CipherType::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .decrypt(&nonce, ciphertext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD decrypt failed: {:?}", e)))
        }
        CipherType::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).expect("validated key length");
            cipher
                .decrypt(&nonce, ciphertext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD decrypt failed: {:?}", e)))
        }
    }
}
