//! Tailscale ts2021 control transport: `Noise_IK_25519_ChaChaPoly_BLAKE2s`
//! handshake and record framing (controlbase).
//!
//! The handshake initiation is carried in the HTTP upgrade request header
//! (`X-Tailscale-Handshake`); everything after the `101 Switching Protocols`
//! response is a sequence of Noise records carrying HTTP/2 frames.

use super::key::{public_from_private, shared_secret};
use crate::common::stream::BoxStream;
use crate::crypto::aead::{Aead, ChaCha20Poly1305};
use crate::crypto::digest::Digest;
use crate::crypto::hash::Blake2s;
use crate::crypto::kdf::Hkdf;
use crate::protocol::ProtocolError;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROTOCOL_VERSION_PREFIX: &[u8] = b"Tailscale Control Protocol v";

const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_RECORD: u8 = 4;

/// Total size of an initiation message (5-byte header + 96-byte payload).
pub const INITIATION_LEN: usize = 101;
const RESPONSE_LEN: usize = 51;
/// Maximum Noise record size (header included), per controlbase.
pub const MAX_MESSAGE_SIZE: usize = 4096;
const HEADER_LEN: usize = 3;
const TAG_LEN: usize = 16;
const MAX_PLAINTEXT: usize = MAX_MESSAGE_SIZE - HEADER_LEN - TAG_LEN;

fn hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new();
    h.update(data);
    h.finalize()
}

fn hkdf(ikm: &[u8], salt: &[u8; 32], out: &mut [u8]) -> Result<(), ProtocolError> {
    Hkdf::<Blake2s>::derive(Some(salt), ikm, &[], out)
        .map_err(|_| ProtocolError::Crypto("Noise HKDF output too long".into()))
}

fn encrypt_with(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    ChaCha20Poly1305::new(key)
        .encrypt(&[0u8; 12], plaintext, aad)
        .map_err(|_| ProtocolError::Crypto("Noise encryption failed".into()))
}

fn decrypt_with(key: &[u8; 32], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    ChaCha20Poly1305::new(key)
        .decrypt(&[0u8; 12], ciphertext, aad)
        .map_err(|_| ProtocolError::Crypto("Noise authentication failed".into()))
}

struct SymmetricState {
    h: [u8; 32],
    ck: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let h = hash(PROTOCOL_NAME);
        Self { h, ck: h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut h = Blake2s::new();
        h.update(&self.h);
        h.update(data);
        self.h = h.finalize();
    }

    /// MixKey(X25519(priv, pub)); returns the single-use handshake key.
    fn mix_dh(&mut self, private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
        let shared = shared_secret(private, public)?;
        let mut out = [0u8; 64];
        hkdf(&shared, &self.ck, &mut out)?;
        self.ck.copy_from_slice(&out[..32]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&out[32..]);
        Ok(key)
    }

    fn encrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        let ct = encrypt_with(key, plaintext, &self.h)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        let pt = decrypt_with(key, ciphertext, &self.h)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    /// Split into (client-to-server key, server-to-client key).
    fn split(&self) -> Result<([u8; 32], [u8; 32]), ProtocolError> {
        let mut out = [0u8; 64];
        hkdf(&[], &self.ck, &mut out)?;
        let mut c1 = [0u8; 32];
        let mut c2 = [0u8; 32];
        c1.copy_from_slice(&out[..32]);
        c2.copy_from_slice(&out[32..]);
        Ok((c1, c2))
    }
}

fn prologue(version: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROTOCOL_VERSION_PREFIX.len() + 5);
    out.extend_from_slice(PROTOCOL_VERSION_PREFIX);
    out.extend_from_slice(version.to_string().as_bytes());
    out
}

/// Result of deriving the client initiation message. Completing the handshake
/// after the HTTP `101` response consumes this value.
pub struct ClientHandshake {
    state: SymmetricState,
    machine_private: [u8; 32],
    ephemeral_private: [u8; 32],
}

impl ClientHandshake {
    /// Complete the handshake by reading the server response record.
    pub fn complete(mut self, stream: BoxStream) -> Result<NoiseConn, ProtocolError> {
        let mut inner = NoiseInner::new(stream, [0; 32], [0; 32]);
        let mut header = [0u8; HEADER_LEN];
        read_exact_blocking(&mut inner, &mut header)
            .map_err(|e| ProtocolError::Network(format!("Noise response header: {e}")))?;
        let len = u16::from_be_bytes([header[1], header[2]]) as usize;
        if header[0] == MSG_ERROR {
            if len > 2048 {
                return Err(ProtocolError::Protocol(
                    "Noise error message too long".into(),
                ));
            }
            let mut msg = vec![0u8; len];
            read_exact_blocking(&mut inner, &mut msg)
                .map_err(|e| ProtocolError::Network(format!("Noise error message: {e}")))?;
            return Err(ProtocolError::AuthFailed);
        }
        if header[0] != MSG_RESPONSE {
            return Err(ProtocolError::Protocol(format!(
                "unexpected Noise response message type {}",
                header[0]
            )));
        }
        if len != RESPONSE_LEN - HEADER_LEN {
            return Err(ProtocolError::Protocol(format!(
                "unexpected Noise response length {len}"
            )));
        }
        let mut payload = [0u8; 48];
        read_exact_blocking(&mut inner, &mut payload)
            .map_err(|e| ProtocolError::Network(format!("Noise response payload: {e}")))?;
        let mut server_ephemeral = [0u8; 32];
        server_ephemeral.copy_from_slice(&payload[..32]);
        let tag = &payload[32..];
        self.state.mix_hash(&server_ephemeral);
        let _ = self
            .state
            .mix_dh(&self.ephemeral_private, &server_ephemeral)?;
        let key = self
            .state
            .mix_dh(&self.machine_private, &server_ephemeral)?;
        let plain = self.state.decrypt_and_hash(&key, tag)?;
        if !plain.is_empty() {
            return Err(ProtocolError::Protocol(
                "Noise response carried unexpected payload".into(),
            ));
        }
        let (c1, c2) = self.state.split()?;
        inner.tx_key = c1;
        inner.rx_key = c2;
        inner.raw_mode = false;
        Ok(NoiseConn {
            inner: Arc::new(Mutex::new(inner)),
        })
    }
}

/// Begin a client handshake and produce the 101-byte initiation message that
/// is sent base64-encoded in `X-Tailscale-Handshake`.
pub fn client_initiation(
    machine_private: &[u8; 32],
    control_public: &[u8; 32],
    version: u16,
) -> Result<(Vec<u8>, ClientHandshake), ProtocolError> {
    let mut state = SymmetricState::new();
    state.mix_hash(&prologue(version));
    state.mix_hash(control_public);

    let client_ephemeral = super::key::generate_private_key()?;
    let client_ephemeral_pub = public_from_private(&client_ephemeral);
    let machine_public = public_from_private(machine_private);

    let mut message = Vec::with_capacity(INITIATION_LEN);
    message.extend_from_slice(&version.to_be_bytes());
    message.push(MSG_INITIATION);
    message.extend_from_slice(&96u16.to_be_bytes());
    message.extend_from_slice(&client_ephemeral_pub);

    state.mix_hash(&client_ephemeral_pub);
    let key = state.mix_dh(&client_ephemeral, control_public)?;
    let encrypted_machine = state.encrypt_and_hash(&key, &machine_public)?;
    if encrypted_machine.len() != 48 {
        return Err(ProtocolError::Crypto(
            "Noise encrypted static key has wrong length".into(),
        ));
    }
    message.extend_from_slice(&encrypted_machine);
    let key = state.mix_dh(machine_private, control_public)?;
    let tag = state.encrypt_and_hash(&key, &[])?;
    message.extend_from_slice(&tag);
    if message.len() != INITIATION_LEN {
        return Err(ProtocolError::Protocol(
            "Noise initiation has wrong length".into(),
        ));
    }
    Ok((
        message,
        ClientHandshake {
            state,
            machine_private: *machine_private,
            ephemeral_private: client_ephemeral,
        },
    ))
}

struct NoiseInner {
    stream: BoxStream,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
    rx_raw: Vec<u8>,
    rx_plain: VecDeque<u8>,
    failed: bool,
    /// Used only while completing the handshake before keys are installed.
    raw_mode: bool,
}

impl NoiseInner {
    fn new(stream: BoxStream, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            stream,
            tx_key,
            rx_key,
            tx_nonce: 0,
            rx_nonce: 0,
            rx_raw: Vec::new(),
            rx_plain: VecDeque::new(),
            failed: false,
            raw_mode: tx_key == [0; 32] && rx_key == [0; 32],
        }
    }

    fn raw_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }

    fn read_plain(&mut self, buf: &mut [u8], timeout: Option<Duration>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(io::Error::other("Noise connection failed"));
        }
        loop {
            if !self.rx_plain.is_empty() {
                let n = buf.len().min(self.rx_plain.len());
                for slot in buf.iter_mut().take(n) {
                    *slot = self.rx_plain.pop_front().unwrap_or(0);
                }
                return Ok(n);
            }
            // Try to decode a complete record from buffered ciphertext.
            if self.rx_raw.len() >= HEADER_LEN {
                if self.rx_raw[0] != MSG_RECORD {
                    self.failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected Noise record type {}", self.rx_raw[0]),
                    ));
                }
                let len = u16::from_be_bytes([self.rx_raw[1], self.rx_raw[2]]) as usize;
                if !(TAG_LEN..=MAX_MESSAGE_SIZE - HEADER_LEN).contains(&len) {
                    self.failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Noise record length out of range",
                    ));
                }
                if self.rx_raw.len() >= HEADER_LEN + len {
                    let nonce = noise_nonce(self.rx_nonce);
                    let ct = &self.rx_raw[HEADER_LEN..HEADER_LEN + len];
                    let plain = ChaCha20Poly1305::new(&self.rx_key)
                        .decrypt(&nonce, ct, &[])
                        .map_err(|_| {
                            self.failed = true;
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Noise record authentication failed",
                            )
                        })?;
                    self.rx_nonce = self
                        .rx_nonce
                        .checked_add(1)
                        .filter(|&n| n != u64::MAX)
                        .ok_or_else(|| {
                            self.failed = true;
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Noise receive cipher exhausted",
                            )
                        })?;
                    self.rx_raw.drain(..HEADER_LEN + len);
                    self.rx_plain.extend(plain);
                    continue;
                }
            }
            // Need more bytes from the transport.
            let mut chunk = [0u8; MAX_MESSAGE_SIZE];
            self.stream.set_read_timeout(timeout)?;
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    if self.rx_raw.is_empty() && self.rx_plain.is_empty() {
                        return Ok(0);
                    }
                    self.failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated Noise record",
                    ));
                }
                Ok(n) => {
                    if self.rx_raw.len() + n > MAX_MESSAGE_SIZE + TAG_LEN + 16 {
                        self.failed = true;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Noise record exceeds maximum size",
                        ));
                    }
                    self.rx_raw.extend_from_slice(&chunk[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Noise read timed out",
                    ));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn write_plain(&mut self, data: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("Noise connection failed"));
        }
        for chunk in data.chunks(MAX_PLAINTEXT) {
            if self.tx_nonce == u64::MAX {
                self.failed = true;
                return Err(io::Error::other("Noise send cipher exhausted"));
            }
            let nonce = noise_nonce(self.tx_nonce);
            let ct = ChaCha20Poly1305::new(&self.tx_key)
                .encrypt(&nonce, chunk, &[])
                .map_err(|_| io::Error::other("Noise encryption failed"))?;
            let mut record = Vec::with_capacity(HEADER_LEN + ct.len());
            record.push(MSG_RECORD);
            record.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            record.extend_from_slice(&ct);
            self.stream.write_all(&record)?;
            self.tx_nonce += 1;
        }
        self.stream.flush()
    }
}

fn noise_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn read_exact_blocking(inner: &mut NoiseInner, buf: &mut [u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        match inner.raw_read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during Noise handshake",
                ));
            }
            Ok(n) => offset += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// An established Noise transport connection.
pub struct NoiseConn {
    inner: Arc<Mutex<NoiseInner>>,
}

impl NoiseConn {
    /// Split into independently owned reader/writer halves for the HTTP/2
    /// connection driver.
    pub fn into_halves(self) -> (NoiseReader, NoiseWriter) {
        let inner = self.inner;
        (
            NoiseReader {
                inner: inner.clone(),
            },
            NoiseWriter { inner },
        )
    }

    /// Shut the underlying transport down, waking blocked readers.
    pub fn shutdown(&self) {
        if let Ok(inner) = self.inner.lock() {
            let _ = inner.stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Read for NoiseConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let result = {
                let mut inner = self
                    .inner
                    .lock()
                    .map_err(|_| io::Error::other("Noise lock poisoned"))?;
                inner.read_plain(buf, Some(Duration::from_millis(100)))
            };
            match result {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                other => return other,
            }
        }
    }
}

impl Write for NoiseConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("Noise lock poisoned"))?;
        inner.write_plain(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("Noise lock poisoned"))?;
        inner.stream.flush()
    }
}

/// Reader half of a Noise connection implementing courierust's non-blocking
/// I/O trait for the HTTP/2 session.
pub struct NoiseReader {
    inner: Arc<Mutex<NoiseInner>>,
}

impl courierust::courierust_io::Read for NoiseReader {
    fn read(&mut self, buf: &mut [u8]) -> courierust::courierust_error::Result<usize> {
        use courierust::courierust_error::Error;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::io("Noise lock poisoned"))?;
        match inner.read_plain(buf, Some(Duration::from_millis(5))) {
            Ok(0) => Err(Error::eof()),
            Ok(n) => Ok(n),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                Err(Error::timeout("Noise read timed out"))
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(Error::eof()),
            Err(e) => Err(Error::io(e.to_string())),
        }
    }
}

/// Writer half of a Noise connection implementing courierust's I/O trait.
pub struct NoiseWriter {
    inner: Arc<Mutex<NoiseInner>>,
}

impl courierust::courierust_io::Write for NoiseWriter {
    fn write(&mut self, buf: &[u8]) -> courierust::courierust_error::Result<usize> {
        use courierust::courierust_error::Error;
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::io("Noise lock poisoned"))?;
        inner
            .write_plain(buf)
            .map_err(|e| Error::io(e.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> courierust::courierust_error::Result<()> {
        use courierust::courierust_error::Error;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::io("Noise lock poisoned"))?;
        inner.stream.flush().map_err(|e| Error::io(e.to_string()))
    }
}

impl NoiseReader {
    /// Set the transport read timeout used while polling for frames.
    pub fn set_poll_timeout(&self, timeout: Duration) {
        if let Ok(inner) = self.inner.lock() {
            let _ = inner.stream.set_read_timeout(Some(timeout));
        }
    }
}

#[cfg(test)]
pub(crate) fn server_handshake(
    stream: BoxStream,
    server_private: &[u8; 32],
    initiation: &[u8],
) -> Result<NoiseConn, ProtocolError> {
    if initiation.len() != INITIATION_LEN {
        return Err(ProtocolError::Protocol(
            "wrong Noise initiation length".into(),
        ));
    }
    let version = u16::from_be_bytes([initiation[0], initiation[1]]);
    if initiation[2] != MSG_INITIATION {
        return Err(ProtocolError::Protocol(
            "unexpected Noise initiation type".into(),
        ));
    }
    let len = u16::from_be_bytes([initiation[3], initiation[4]]) as usize;
    if len != 96 {
        return Err(ProtocolError::Protocol(
            "wrong Noise initiation payload length".into(),
        ));
    }
    let server_public = public_from_private(server_private);
    let machine_ephemeral = &initiation[5..37];
    let encrypted_machine = &initiation[37..85];
    let tag = &initiation[85..101];

    let mut state = SymmetricState::new();
    state.mix_hash(&prologue(version));
    state.mix_hash(&server_public);
    state.mix_hash(machine_ephemeral);
    let key = state.mix_dh(server_private, machine_ephemeral.try_into().unwrap())?;
    let machine_bytes = state.decrypt_and_hash(&key, encrypted_machine)?;
    let machine_public: [u8; 32] = machine_bytes
        .try_into()
        .map_err(|_| ProtocolError::Protocol("bad machine key length".into()))?;
    let key = state.mix_dh(server_private, &machine_public)?;
    let plain = state.decrypt_and_hash(&key, tag)?;
    if !plain.is_empty() {
        return Err(ProtocolError::AuthFailed);
    }

    let server_ephemeral = super::key::generate_private_key()?;
    let server_ephemeral_pub = public_from_private(&server_ephemeral);
    let mut response = Vec::with_capacity(RESPONSE_LEN);
    response.push(MSG_RESPONSE);
    response.extend_from_slice(&48u16.to_be_bytes());
    response.extend_from_slice(&server_ephemeral_pub);
    state.mix_hash(&server_ephemeral_pub);
    let _ = state.mix_dh(&server_ephemeral, machine_ephemeral.try_into().unwrap())?;
    let key = state.mix_dh(&server_ephemeral, &machine_public)?;
    let tag = state.encrypt_and_hash(&key, &[])?;
    response.extend_from_slice(&tag);
    if response.len() != RESPONSE_LEN {
        return Err(ProtocolError::Protocol("bad Noise response".into()));
    }
    let (c1, c2) = state.split()?;
    let mut inner = NoiseInner::new(stream, c2, c1);
    inner
        .stream
        .write_all(&response)
        .and_then(|()| inner.stream.flush())
        .map_err(|e| ProtocolError::Network(format!("writing Noise response: {e}")))?;
    Ok(NoiseConn {
        inner: Arc::new(Mutex::new(inner)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::stream::SyncStream;
    use std::net::{Shutdown, SocketAddr};
    use std::sync::mpsc;

    struct Duplex {
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Vec<u8>>,
        rx_buf: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.rx_buf.is_empty() {
                match self.rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(data) => self.rx_buf = data,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                }
            }
            let n = buf.len().min(self.rx_buf.len());
            buf[..n].copy_from_slice(&self.rx_buf[..n]);
            self.rx_buf.drain(..n);
            Ok(n)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx
                .send(buf.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Duplex {
        fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            Ok(())
        }
        fn peer_addr(&self) -> Option<SocketAddr> {
            None
        }
    }

    fn duplex_pair() -> (BoxStream, BoxStream) {
        let (a_tx, b_rx) = mpsc::channel();
        let (b_tx, a_rx) = mpsc::channel();
        (
            Box::new(Duplex {
                rx: a_rx,
                tx: a_tx,
                rx_buf: Vec::new(),
            }),
            Box::new(Duplex {
                rx: b_rx,
                tx: b_tx,
                rx_buf: Vec::new(),
            }),
        )
    }

    #[test]
    fn client_and_server_handshake_and_records_roundtrip() {
        let machine_private = crate::protocol::tailscale::key::generate_private_key().unwrap();
        let control_private = crate::protocol::tailscale::key::generate_private_key().unwrap();
        let control_public = public_from_private(&control_private);
        let (init, handshake) = client_initiation(&machine_private, &control_public, 154).unwrap();
        let (client_stream, server_stream) = duplex_pair();

        let init_server = init.clone();
        let server = std::thread::spawn(move || {
            let conn = server_handshake(server_stream, &control_private, &init_server).unwrap();
            let mut conn = conn;
            let mut buf = [0u8; 5];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            conn.write_all(b"world!").unwrap();
        });
        let client = handshake.complete(client_stream).unwrap();
        let (mut reader, mut writer) = client.into_halves();
        use courierust::courierust_io::{Read as CRead, Write as CWrite};
        writer.write_all(b"hello").unwrap();
        writer.flush().unwrap();
        let mut got = Vec::new();
        while got.len() < 6 {
            let mut buf = [0u8; 6];
            match reader.read(&mut buf) {
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind == courierust::courierust_error::ErrorKind::Timeout => continue,
                Err(e) => panic!("read: {e}"),
            }
        }
        assert_eq!(got, b"world!");
        server.join().unwrap();
    }
}
