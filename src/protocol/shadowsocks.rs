//! Shadowsocks stream framing shared by AEAD 2017 and SIP022.
#[cfg(test)]
mod record_tests;
pub(crate) mod sip022;
use crate::common::{
    error::{Error, Result},
    stream::{BoxStream, checked_io_count},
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

const IDLE_WIRE_CAPACITY: usize = 1024;
// Read a short record in one nonblocking receive when it is already queued.
// Only the authenticated length can raise the allocation above this bound.
const SHORT_RECORD_READ: usize = 128;
const SMALL_WRITE_CAPACITY: usize = 128;
// A nonblocking transport can repeatedly return Interrupted or make only
// byte-at-a-time progress. Return to the poller to check other tunnels,
// cancellation and deadlines, keeping the partially processed record intact.
const MAX_IO_CALLS: usize = 8;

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
    // The current stage occupies ..required. Any additional bytes in ..filled
    // are ciphertext for the next stage and must never reach the plaintext view.
    required: usize,
    filled: usize,
    read_failed: bool,
    write_failed: bool,
    socket_relay: bool,
    pending_write: PendingWrite,
}

#[derive(Default)]
struct PendingWrite {
    wire: Vec<u8>,
    written: usize,
    plaintext_len: usize,
    // The SIP022 response prefix must fit in the first successful write.
    minimum_write: usize,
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
            required: cipher_spec.salt_len,
            filled: 0,
            read_failed: false,
            write_failed: false,
            socket_relay: false,
            pending_write: PendingWrite::default(),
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
        // The handshake may supply the first record itself. Only bytes actually
        // read beyond a completed stage belong to the next one.
        debug_assert!(self.filled == 0 || self.filled >= self.required);
        let remaining = self.filled.saturating_sub(self.required);
        if remaining != 0 {
            self.wire.copy_within(self.required..self.filled, 0);
        }
        // Extending again before read() zeroes the portion that was plaintext
        // before handing it to the underlying (potentially custom) stream.
        self.wire.truncate(remaining);
        self.stage = stage;
        self.required = size;
        self.filled = remaining;
    }

    #[cold]
    fn truncated(&self) -> std::io::Error {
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
                self.filled, self.required
            )
        };
        std::io::Error::new(ErrorKind::UnexpectedEof, message)
    }

    // Only an empty length field can signal a clean EOF. A salt, length and
    // fragmented payload share a deadline across all underlying reads.
    fn fill_stage(
        &mut self,
        deadline: Option<Instant>,
        calls: &mut usize,
    ) -> std::io::Result<bool> {
        if self.filled >= self.required {
            return Ok(true);
        }
        let at_length = self.socket_relay && self.stage == SsReadStage::Length;
        // While a bulk buffer is in use, read the length exactly and receive
        // the payload directly into place. Resume read-ahead after an idle wait
        // or a short exchange releases the allocation.
        let limit = if at_length && self.wire.capacity() <= IDLE_WIRE_CAPACITY {
            SHORT_RECORD_READ.max(self.required)
        } else {
            self.required
        };
        self.wire.resize(limit, 0);
        while self.filled < self.required {
            if self.socket_relay {
                if *calls == MAX_IO_CALLS {
                    return Err(crate::common::stream::yield_read());
                }
                *calls += 1;
            }
            if let Some(end) = deadline {
                self.inner
                    .set_read_timeout(Some(crate::common::stream::handshake::left(end)?))?;
            }
            let target = &mut self.wire[self.filled..];
            match checked_io_count(self.inner.read(target), target.len()) {
                Ok(0) if self.stage == SsReadStage::Length && self.filled == 0 => return Ok(false),
                Ok(0) => return Err(self.truncated()),
                Ok(n) => {
                    self.filled += n;
                    // SIP022 requires the response salt and fixed header in a
                    // single successful read. A poll timeout consumes none.
                    if self.response_2022.is_some() && self.filled != self.required {
                        return Err(self.truncated());
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    if at_length && error.kind() == ErrorKind::WouldBlock {
                        self.wire.shrink_to(IDLE_WIRE_CAPACITY);
                    }
                    return Err(error);
                }
            }
        }
        Ok(true)
    }

    // Consume a nonce only after receiving the complete authenticated stage.
    fn read_chunk(
        &mut self,
        deadline: Option<Instant>,
        calls: &mut usize,
    ) -> std::io::Result<Option<usize>> {
        while self.fill_stage(deadline, calls)? {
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
                    let size = self.required - self.cipher_spec.tag_len;
                    let (data, tag) = self.wire[..self.required].split_at_mut(size);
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
        Ok(None)
    }

    fn write_frame(&mut self, buf: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
        let mut frame = self.response_salt.take().unwrap_or_else(|| {
            debug_assert!(self.pending_write.wire.is_empty());
            std::mem::take(&mut self.pending_write.wire)
        });
        let first = !frame.is_empty() && self.chunk_limit == u16::MAX as usize;
        if first {
            self.first_response(&mut frame, buf)
        } else {
            append_payload(&mut frame, &mut self.enc, buf)
        }
        .map_err(std::io::Error::other)?;
        Ok((frame, first))
    }

    fn write_ready(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.pending_write.wire.is_empty() {
            let plaintext_len = buf.len().min(self.chunk_limit);
            self.write_failed = true;
            let (wire, first) = self.write_frame(&buf[..plaintext_len])?;
            self.write_failed = false;
            self.pending_write = PendingWrite {
                wire,
                written: 0,
                plaintext_len,
                minimum_write: if first {
                    sip022::response_prefix_len(self.cipher_spec)
                } else {
                    1
                },
            };
        }
        let pending = &mut self.pending_write;
        if pending.plaintext_len > buf.len() {
            self.write_failed = true;
            return Err(ErrorKind::InvalidInput.into());
        }
        for _ in 0..MAX_IO_CALLS {
            let suffix = &pending.wire[pending.written..];
            match checked_io_count(self.inner.write(suffix), suffix.len()) {
                Ok(n) if n < pending.minimum_write => {
                    self.write_failed = true;
                    return Err(ErrorKind::WriteZero.into());
                }
                Ok(n) => {
                    pending.minimum_write = 1;
                    pending.written += n;
                    if pending.written == pending.wire.len() {
                        break;
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.write_failed = error.kind() != ErrorKind::WouldBlock;
                    return Err(error);
                }
            }
        }
        if pending.written < pending.wire.len() {
            return Err(ErrorKind::WouldBlock.into());
        }
        let len = pending.plaintext_len;
        // A short exchange can reuse the ciphertext allocation. Never retain a
        // bulk frame or clear a record that still has an unwritten suffix.
        if pending.wire.capacity() <= SMALL_WRITE_CAPACITY {
            pending.wire.clear();
        } else {
            pending.wire = Vec::new();
        }
        Ok(len)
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
        let mut empty_records = 0;
        let mut calls = 0;
        loop {
            if self.eof {
                return Ok(0);
            }
            if self.ready.is_empty() {
                match self.read_chunk(deadline, &mut calls) {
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
                // The relay can yield before another read reaches WouldBlock.
                if self.socket_relay && crate::common::stream::yield_after_read(n) {
                    self.wire.shrink_to(IDLE_WIRE_CAPACITY);
                }
            }
            if n != 0 {
                return Ok(n);
            }
            empty_records += 1;
            if self.socket_relay && empty_records == 8 {
                return Err(crate::common::stream::yield_read());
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
        if self.socket_relay {
            return self.write_ready(buf);
        }
        // Report progress one complete record at a time. A failed blocking
        // write leaves this direction closed even if it sent a partial record.
        let chunk = &buf[..buf.len().min(self.chunk_limit)];
        self.write_failed = true;
        let (frame, first) = self.write_frame(chunk)?;
        let send = |io: &mut dyn std::io::Write| {
            let mut bytes = frame.as_slice();
            if first {
                // Only the payload may span writes. The salt and authenticated
                // response header must both fit in the first successful call.
                let n = checked_io_count(io.write(bytes), bytes.len())?;
                if n < sip022::response_prefix_len(self.cipher_spec) {
                    return Err(std::io::Error::from(ErrorKind::WriteZero));
                }
                bytes = &bytes[n..];
            }
            crate::common::stream::write_all_checked(io, bytes)
        };
        if let Some(end) = self.handshake_end.get() {
            send(&mut crate::common::stream::handshake::Handshake {
                io: &mut *self.inner,
                end,
            })?;
        } else {
            send(&mut *self.inner)?;
        }
        self.write_failed = false;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl crate::common::stream::SyncStream for ShadowsocksStream {
    fn relay_socket(&self) -> Option<&std::net::TcpStream> {
        self.inner.relay_socket()
    }

    fn prepare_socket_relay(&mut self) {
        self.handshake_end.set(None);
        self.read_timeout.set(None);
        self.inner.prepare_socket_relay();
        self.socket_relay = true;
    }

    fn relay_buffered_read(&self) -> bool {
        !self.eof
            && !self.read_failed
            && (!self.ready.is_empty()
                || self.filled >= self.required
                || self.inner.relay_buffered_read())
    }

    fn enable_tcp_keepalive(&self) {
        self.inner.enable_tcp_keepalive();
    }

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

#[cfg(test)]
mod readiness_tests {
    use super::*;
    use crate::common::stream::SyncStream;
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};
    use std::sync::Mutex;

    struct PartialWriter {
        input: Arc<Mutex<VecDeque<u8>>>,
        wire: Arc<Mutex<Vec<u8>>>,
        blocked: bool,
    }

    impl Read for PartialWriter {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            match self.input.lock().unwrap().read(bytes)? {
                0 => Err(ErrorKind::WouldBlock.into()),
                size => Ok(size),
            }
        }
    }

    impl Write for PartialWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.blocked = !self.blocked;
            if self.blocked {
                let count = bytes.len().min(7);
                self.wire.lock().unwrap().extend_from_slice(&bytes[..count]);
                Ok(count)
            } else {
                Err(ErrorKind::WouldBlock.into())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for PartialWriter {
        fn shutdown(&self, _: std::net::Shutdown) -> io::Result<()> {
            Ok(())
        }
        fn peer_addr(&self) -> Option<std::net::SocketAddr> {
            None
        }
    }

    #[test]
    fn readiness_retries_resume_the_same_ciphertext_until_a_record_is_complete() {
        let spec = CipherSpec::new("aes-128-gcm").unwrap();
        let key = vec![3; spec.key_len];
        let wire = Arc::new(Mutex::new(Vec::new()));
        let mut stream = ShadowsocksStream::new(
            Box::new(PartialWriter {
                input: Arc::default(),
                wire: wire.clone(),
                blocked: false,
            }),
            AeadCipher::new(spec, key.clone()),
            spec,
            Arc::default(),
        );
        stream.prepare_socket_relay();
        let mut expected = Vec::new();
        let mut cipher = AeadCipher::new(spec, key);
        let mut allocation = None;
        for payload in [b"first record".as_slice(), b"next record"] {
            let mut partial_writes = 0;
            loop {
                match stream.write(payload) {
                    Ok(written) => {
                        assert_eq!(written, payload.len());
                        break;
                    }
                    Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
                }
                partial_writes += 1;
                assert!(partial_writes < 30);
            }
            assert!(partial_writes > 0);
            assert!(stream.pending_write.wire.is_empty());
            assert!(stream.pending_write.wire.capacity() >= payload.len() + 34);
            let pointer = stream.pending_write.wire.as_ptr();
            assert_eq!(*allocation.get_or_insert(pointer), pointer);
            append_chunk(&mut expected, &mut cipher, payload).unwrap();
        }
        assert_eq!(*wire.lock().unwrap(), expected);
        let large = [0x33; SMALL_WRITE_CAPACITY];
        for attempt in 0..30 {
            match stream.write(&large) {
                Ok(n) => {
                    assert_eq!(n, large.len());
                    break;
                }
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::WouldBlock);
                    assert!(attempt < 29);
                }
            }
        }
        assert_eq!(stream.pending_write.wire.capacity(), 0);
        append_chunk(&mut expected, &mut cipher, &large).unwrap();
        assert_eq!(*wire.lock().unwrap(), expected);

        assert_eq!(
            stream.write(b"new record").unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        let before = wire.lock().unwrap().len();
        assert_eq!(
            stream.write(b"new").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            stream.write(b"new record").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(wire.lock().unwrap().len(), before);
    }

    #[test]
    fn readiness_releases_large_read_buffers_at_record_boundaries() {
        let spec = CipherSpec::new("aes-128-gcm").unwrap();
        let password = "local test password";
        let mut frames = vec![9; spec.salt_len];
        let key = derive_subkey_for_cipher(password, &frames, &spec).unwrap();
        let mut server = AeadCipher::new(spec, key.clone());
        let payload = vec![0xa3; 0x3fff];
        append_chunk(&mut frames, &mut server, &payload).unwrap();
        let split = spec.salt_len + 2 + spec.tag_len + 17;
        let input = Arc::new(Mutex::new(VecDeque::from(frames[..split].to_vec())));
        let mut stream = ShadowsocksStream::new(
            Box::new(PartialWriter {
                input: input.clone(),
                wire: Arc::default(),
                blocked: false,
            }),
            AeadCipher::new(spec, key),
            spec,
            password.into(),
        );
        stream.prepare_socket_relay();
        let mut received = vec![0; payload.len()];
        assert_eq!(
            stream.read(&mut received).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(stream.filled, 17);
        assert!(stream.wire.capacity() >= payload.len());

        input.lock().unwrap().extend(&frames[split..]);
        stream.read_exact(&mut received).unwrap();
        assert_eq!(received, payload);
        assert_eq!(
            stream.read(&mut received).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert!(stream.wire.capacity() <= IDLE_WIRE_CAPACITY);

        frames.clear();
        append_chunk(&mut frames, &mut server, b"again").unwrap();
        input.lock().unwrap().extend(frames);
        let mut resumed = [0; 5];
        stream.read_exact(&mut resumed).unwrap();
        assert_eq!(&resumed, b"again");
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
