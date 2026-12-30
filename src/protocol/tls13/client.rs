//! The synchronous TLS 1.3 client driver (RFC 8446).
//!
//! [`connect`] builds a profile-shaped `ClientHello` (see
//! [`fingerprint`](super::fingerprint)), runs the handshake over any
//! `Read + Write` pair, authenticates the server through a [`ServerAuth`]
//! hook, and returns a [`Tls13Stream`] that frames application data with the
//! TLS record layer.
//!
//! Two hooks make this client reusable for REALITY:
//!
//! * [`ClientHelloHook`] runs after the `ClientHello` is assembled and may
//!   rewrite bytes in place (REALITY seals its session id there), and
//! * [`ServerAuth`] replaces the default x509 chain check with REALITY's
//!   ephemeral-certificate proof.
//!
//! Everything else — record layer, key schedule, `Finished` verification,
//! `KeyUpdate`, `close_notify` — is the standard handshake and is identical
//! for every caller.
//!
//! # Behaviour worth knowing
//!
//! * TLS 1.3 only: a server that selects TLS 1.2 (or sends a
//!   HelloRetryRequest) aborts the handshake with an explicit error.
//! * The transcript hashes exactly the bytes sent and received, including a
//!   `ClientHello` rewritten by a hook.
//! * `WouldBlock` / `TimedOut` from the underlying socket are propagated so
//!   the engine's relay can treat them as "nothing yet"; partial records are
//!   buffered across calls.

use super::codec::{
    self, HS_CERTIFICATE, HS_CERTIFICATE_VERIFY, HS_KEY_UPDATE, HS_NEW_SESSION_TICKET,
    HS_SERVER_HELLO, read_hs_message,
};
use super::fingerprint::{self, ClientHelloSpec, Fingerprint};
use super::key_schedule::{HandshakeSecrets, SuiteHash, TrafficKey};
use super::record::{
    ALERT_FATAL, ALERT_WARNING, CONTENT_ALERT, CONTENT_APPLICATION_DATA,
    CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE, MAX_PLAINTEXT, RecordProtector,
    parse_record_header, plaintext_record,
};
use super::{Result, Tls13Error};
use crate::crypto::dh::{public_key as x25519_public_key, x25519};
use crate::crypto::util::ct_eq;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use courierust::courierust_tls::x509::{self, Certificate, RootStore};
use std::io::{self, Read, Write};
use std::sync::Arc;

const MAX_HANDSHAKE_BUFFER: usize = 1024 * 1024;
const MAX_POST_HANDSHAKE_BUFFER: usize = 128 * 1024 + 32;

/// How the server is authenticated.
pub trait ServerAuth: Send {
    /// Additional signature scheme required for the authenticated peer.
    fn required_signature_scheme(&self) -> Option<u16> {
        None
    }

    /// Check the server certificate before `CertificateVerify` is validated.
    ///
    /// `leaf_der` is the leaf certificate as sent, `leaf` its parsed form,
    /// and `chain` the whole chain in wire order. An `Err` aborts the
    /// handshake.
    fn verify_certificate(
        &mut self,
        leaf_der: &[u8],
        leaf: &Certificate,
        chain: &[Vec<u8>],
    ) -> Result<()>;
}

/// The default authentication: X.509 trust chain, certificate usage and server name.
pub struct X509ServerAuth {
    roots: RootStore,
    server_name: String,
    now: i64,
    verify: bool,
}

impl X509ServerAuth {
    /// Authenticate `server_name` against `roots` at `now`.
    pub fn new(roots: RootStore, server_name: String, now: i64, verify: bool) -> Self {
        Self {
            roots,
            server_name,
            now,
            verify,
        }
    }
}

impl ServerAuth for X509ServerAuth {
    fn verify_certificate(
        &mut self,
        _leaf_der: &[u8],
        leaf: &Certificate,
        chain: &[Vec<u8>],
    ) -> Result<()> {
        if !self.verify {
            return Ok(());
        }
        super::server_cert::verify(&self.roots, &self.server_name, self.now, leaf, chain)
            .map_err(|e| Tls13Error::Certificate(e.to_string()))
    }
}

/// The assembled `ClientHello`, handed to a [`ClientHelloHook`] before it is
/// sent.
pub struct ClientHelloDraft<'a> {
    /// The full handshake message. Rewrite bytes in place to change what goes
    /// on the wire; the transcript hashes what is sent, not what was drafted.
    pub raw: &'a mut Vec<u8>,
    /// The `ClientHello.random` embedded in `raw`.
    pub random: &'a [u8; 32],
    /// The client's ephemeral X25519 private key (secret — never log it).
    pub key_share_private: &'a [u8; 32],
    /// The client's ephemeral X25519 public key (the key share in `raw`).
    pub key_share_public: &'a [u8; 32],
    /// Byte offset of the 32-byte `legacy_session_id` inside `raw`.
    pub session_id_offset: usize,
}

/// A post-build rewrite of the `ClientHello` (REALITY's session-id sealing).
pub trait ClientHelloHook: Send {
    /// Rewrite `draft` in place. An `Err` aborts the connection.
    fn on_client_hello(&mut self, draft: &mut ClientHelloDraft<'_>) -> Result<()>;
}

/// Client configuration.
pub struct Tls13ClientConfig {
    /// SNI / certificate hostname.
    pub server_name: String,
    /// ALPN protocols; empty uses the fingerprint profile's list.
    pub alpn: Vec<String>,
    /// `ClientHello` shape.
    pub fingerprint: Fingerprint,
    /// Current time (Unix seconds) for certificate validity checks.
    pub now: i64,
    /// Root store for the default x509 authentication.
    pub roots: Option<RootStore>,
    /// Whether the default x509 authentication validates the chain.
    pub verify: bool,
    /// Custom server authentication (replaces the default x509 path).
    pub auth: Option<Box<dyn ServerAuth>>,
    /// `ClientHello` rewrite hook.
    pub hello_hook: Option<Box<dyn ClientHelloHook>>,
    /// Send a compatibility `change_cipher_spec` after the `ClientHello`
    /// (RFC 8446 appendix D.4), as browsers do.
    pub compatibility_ccs: bool,
    /// Half-close hook: the engine's relay calls `SyncStream::shutdown`, and
    /// only the caller knows how to shut the underlying socket down.
    pub shutdown_hook: Option<Arc<dyn Fn(std::net::Shutdown) -> std::io::Result<()> + Send + Sync>>,
}

impl Default for Tls13ClientConfig {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            alpn: Vec::new(),
            fingerprint: Fingerprint::Off,
            now: 0,
            roots: None,
            verify: true,
            auth: None,
            hello_hook: None,
            compatibility_ccs: true,
            shutdown_hook: None,
        }
    }
}

/// Perform a TLS 1.3 handshake over `reader`/`writer` (normally the two
/// handles of one socket).
/// A server that presents a certificate must prove possession of its private
/// key with a `CertificateVerify` message (RFC 8446 §4.4.2.4). Without that
/// proof a replayed public certificate would be accepted, so a flight that
/// omits `CertificateVerify` must fail even when the chain verifies.
fn require_certificate_verify(has_certificate: bool, has_certificate_verify: bool) -> Result<()> {
    if !has_certificate {
        return Err(Tls13Error::Certificate(
            "server did not send a Certificate message".into(),
        ));
    }
    if !has_certificate_verify {
        return Err(Tls13Error::Certificate(
            "server sent a Certificate without CertificateVerify".into(),
        ));
    }
    Ok(())
}

pub fn connect<R: Read, W: Write>(
    reader: R,
    writer: W,
    mut config: Tls13ClientConfig,
) -> Result<Tls13Stream<R, W>> {
    if config.server_name.is_empty() {
        return Err(Tls13Error::InvalidConfig("server_name is empty".into()));
    }
    // The name travels in the `server_name` extension behind a 16-bit length
    // field, and a DNS name cannot legally exceed 253 bytes; a longer or
    // control-bearing value can only produce a malformed hello, so it is a
    // configuration error rather than something to send.
    if config.server_name.len() > 255 || config.server_name.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(Tls13Error::InvalidConfig(format!(
            "server_name is not a hostname: {:?}",
            config.server_name
        )));
    }

    // Entropy: client random + ephemeral X25519 key.
    let mut random = [0u8; 32];
    let mut private = [0u8; 32];
    getrandom::fill(&mut random).map_err(|e| Tls13Error::Io(format!("entropy failure: {e}")))?;
    getrandom::fill(&mut private).map_err(|e| Tls13Error::Io(format!("entropy failure: {e}")))?;
    let public = x25519_public_key(&private);

    // Build the ClientHello in the requested shape, then let the hook rewrite
    // it (REALITY seals its session id here).
    let spec = ClientHelloSpec {
        server_name: &config.server_name,
        alpn: &config.alpn,
        fingerprint: config.fingerprint.clone(),
        random: &random,
        session_id: [0u8; 32],
        key_share: &public,
    };
    let required_scheme = config
        .auth
        .as_ref()
        .and_then(|auth| auth.required_signature_scheme());
    let (hello, offered_schemes) = fingerprint::build_with_auth(&spec, required_scheme)?;
    let session_id_offset = hello.session_id_offset;
    let mut client_hello = hello.raw;
    if let Some(mut hook) = config.hello_hook {
        let mut draft = ClientHelloDraft {
            raw: &mut client_hello,
            random: &random,
            key_share_private: &private,
            key_share_public: &public,
            session_id_offset,
        };
        hook.on_client_hello(&mut draft)?;
    }
    let sent_session_id = client_hello
        .get(session_id_offset..session_id_offset + 32)
        .ok_or_else(|| Tls13Error::Protocol("Truncated ClientHello session ID".into()))?;

    let offered_alpn: Vec<Vec<u8>> = if config.alpn.is_empty() {
        // The browser-shaped profiles offer h2 + http/1.1; `Off` offers none.
        match config.fingerprint {
            Fingerprint::Off => Vec::new(),
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    } else {
        config.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };

    let mut reader = reader;
    let mut writer = writer;

    write_all(
        &mut writer,
        &plaintext_record(CONTENT_HANDSHAKE, &client_hello)?,
    )?;
    if config.compatibility_ccs && !matches!(config.fingerprint, Fingerprint::Off) {
        write_all(
            &mut writer,
            &plaintext_record(CONTENT_CHANGE_CIPHER_SPEC, &[0x01])?,
        )?;
    }

    // Transcript: every handshake message in order, verbatim, because the
    // hash is not known until the ServerHello picks the suite.
    let mut transcript: Vec<u8> = client_hello.clone();

    let server_hello_msg = read_server_hello(&mut reader)?;
    let sh = codec::parse_server_hello(&server_hello_msg[4..])?;
    if sh.legacy_session_id_echo != sent_session_id {
        return Err(Tls13Error::Protocol(
            "ServerHello legacy_session_id_echo does not match the ClientHello".into(),
        ));
    }
    transcript.extend_from_slice(&server_hello_msg);

    // Key schedule → handshake traffic keys.
    let ecdhe = x25519(&private, &sh.key_share);
    if ct_eq(&ecdhe, &[0; 32]) {
        return Err(Tls13Error::Protocol("invalid X25519 shared secret".into()));
    }
    let hash = SuiteHash::for_suite(sh.suite);
    let transcript_ch_sh = hash.hash(&transcript);
    let hs = HandshakeSecrets::new(sh.suite, &ecdhe, &transcript_ch_sh);
    let (client_hs_key, client_hs_iv) = TrafficKey::derive(sh.suite, hash, &hs.client_hs_traffic)?;
    let (server_hs_key, server_hs_iv) = TrafficKey::derive(sh.suite, hash, &hs.server_hs_traffic)?;
    let mut read_protector = RecordProtector::new(server_hs_key, server_hs_iv);
    let mut write_protector = RecordProtector::new(client_hs_key, client_hs_iv);

    // --- Server flight: EE, Certificate, CertificateVerify, Finished ------
    let mut default_auth = X509ServerAuth::new(
        config.roots.clone().unwrap_or_default(),
        config.server_name.clone(),
        config.now,
        config.verify,
    );
    let auth: &mut dyn ServerAuth = match config.auth.as_mut() {
        Some(custom) => custom.as_mut(),
        None => &mut default_auth,
    };

    let mut negotiated_alpn: Option<Vec<u8>> = None;
    let mut saw_ee = false;
    let mut leaf_der: Option<Vec<u8>> = None;
    let mut leaf: Option<Certificate> = None;
    let mut saw_cert_verify = false;
    let mut server_finished_msg: Option<Vec<u8>> = None;
    let mut pending: Vec<u8> = Vec::new();

    while server_finished_msg.is_none() {
        let (header, payload) = read_record(&mut reader)?;
        let plaintext = match header[0] {
            CONTENT_CHANGE_CIPHER_SPEC if payload == [1] && pending.is_empty() => continue,
            CONTENT_HANDSHAKE => {
                return Err(Tls13Error::Protocol(
                    "unprotected handshake record after ServerHello".into(),
                ));
            }
            CONTENT_APPLICATION_DATA => {
                let (inner, data) = read_protector.open(&header, &payload)?;
                match inner {
                    CONTENT_HANDSHAKE => data,
                    CONTENT_ALERT => return Err(alert_error(&data)),
                    other => {
                        return Err(Tls13Error::Protocol(format!(
                            "unexpected inner content type {other} during handshake"
                        )));
                    }
                }
            }
            other => {
                return Err(Tls13Error::Protocol(format!(
                    "unexpected record type {other} during handshake"
                )));
            }
        };
        if pending.len() + plaintext.len() > MAX_HANDSHAKE_BUFFER {
            return Err(Tls13Error::Protocol(
                "TLS handshake message exceeds the buffer limit".into(),
            ));
        }
        pending.extend_from_slice(&plaintext);

        while let Some((ty, _body, used)) = read_hs_message(&pending) {
            let msg = pending[..used].to_vec();
            let body = &msg[4..];
            match ty {
                codec::HS_ENCRYPTED_EXTENSIONS => {
                    if saw_ee {
                        return Err(Tls13Error::Protocol("duplicate EncryptedExtensions".into()));
                    }
                    saw_ee = true;
                    let selected = parse_alpn_extension(body)?;
                    if let Some(proto) = &selected
                        && !offered_alpn.iter().any(|p| p == proto)
                    {
                        return Err(Tls13Error::Protocol(format!(
                            "server selected ALPN '{}' which was not offered",
                            String::from_utf8_lossy(proto)
                        )));
                    }
                    negotiated_alpn = selected;
                    transcript.extend_from_slice(&msg);
                }
                HS_CERTIFICATE => {
                    if !saw_ee || leaf.is_some() {
                        return Err(Tls13Error::Protocol(
                            "unexpected Certificate in server flight".into(),
                        ));
                    }
                    let chain = parse_certificate_message(body)?;
                    let der = chain
                        .first()
                        .ok_or_else(|| Tls13Error::Protocol("empty certificate chain".into()))?
                        .clone();
                    let parsed = x509::parse_certificate(&der)
                        .map_err(|e| Tls13Error::Certificate(e.to_string()))?;
                    auth.verify_certificate(&der, &parsed, &chain)?;
                    leaf_der = Some(der);
                    leaf = Some(parsed);
                    transcript.extend_from_slice(&msg);
                }
                HS_CERTIFICATE_VERIFY => {
                    if saw_cert_verify {
                        return Err(Tls13Error::Protocol("duplicate CertificateVerify".into()));
                    }
                    let cert = leaf.as_ref().ok_or_else(|| {
                        Tls13Error::Protocol("CertificateVerify before Certificate".into())
                    })?;
                    if body.len() < 4 {
                        return Err(Tls13Error::Protocol("truncated CertificateVerify".into()));
                    }
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if body.len() != 4 + sig_len {
                        return Err(Tls13Error::Protocol(
                            "invalid CertificateVerify signature length".into(),
                        ));
                    }
                    if required_scheme.is_some_and(|required| scheme != required) {
                        return Err(Tls13Error::Certificate(
                            "unexpected CertificateVerify signature scheme".into(),
                        ));
                    }
                    if !offered_schemes.contains(&scheme) {
                        return Err(Tls13Error::Protocol(format!(
                            "server used signature scheme 0x{scheme:04x} which was not offered"
                        )));
                    }
                    let content = codec::cert_verify_content(&hash.hash(&transcript), false);
                    if !codec::verify_signature(&cert.spki, scheme, &content, &body[4..4 + sig_len])
                    {
                        return Err(Tls13Error::Certificate(format!(
                            "CertificateVerify signature verification failed \
                             (scheme 0x{scheme:04x}, suite 0x{:04x})",
                            sh.suite
                        )));
                    }
                    saw_cert_verify = true;
                    transcript.extend_from_slice(&msg);
                }
                codec::HS_FINISHED => {
                    require_certificate_verify(leaf.is_some(), saw_cert_verify)?;
                    if used != pending.len() {
                        return Err(Tls13Error::Protocol(
                            "trailing handshake bytes after Finished".into(),
                        ));
                    }
                    if body.len() != hash.len() {
                        return Err(Tls13Error::Protocol("invalid Finished length".into()));
                    }
                    let finished_key = hash.finished_key(&hs.server_hs_traffic);
                    let expected = hash.hmac(&finished_key, &hash.hash(&transcript));
                    if !ct_eq(&expected, body) {
                        return Err(Tls13Error::Protocol(
                            "server Finished verification failed".into(),
                        ));
                    }
                    server_finished_msg = Some(msg.clone());
                }
                HS_KEY_UPDATE => {
                    return Err(Tls13Error::Protocol(
                        "KeyUpdate before the handshake completed".into(),
                    ));
                }
                other => {
                    return Err(Tls13Error::Protocol(format!(
                        "unexpected handshake message type {other} during handshake"
                    )));
                }
            }
            pending.drain(..used);
        }
    }

    let server_finished_msg = server_finished_msg.expect("loop exits only on Finished");

    // Transcript through the server Finished → application secrets and the
    // client Finished (RFC 8446 §4.4.4, §7.1).
    transcript.extend_from_slice(&server_finished_msg);
    let transcript_fin = hash.hash(&transcript);
    let app = hs.application(&transcript_fin);
    let client_finished_key = hash.finished_key(&hs.client_hs_traffic);
    let verify_data = hash.hmac(&client_finished_key, &transcript_fin);
    let client_finished = codec::hs_message(codec::HS_FINISHED, &verify_data);
    let record = write_protector.seal(CONTENT_HANDSHAKE, &client_finished)?;
    write_all(&mut writer, &record)?;
    writer.flush().map_err(Tls13Error::from)?;

    // Switch both directions to the application keys.
    let (client_app_key, client_app_iv) =
        TrafficKey::derive(sh.suite, hash, &app.client_app_traffic)?;
    let (server_app_key, server_app_iv) =
        TrafficKey::derive(sh.suite, hash, &app.server_app_traffic)?;
    write_protector.rekey(client_app_key, client_app_iv);
    read_protector.rekey(server_app_key, server_app_iv);

    Ok(Tls13Stream {
        reader,
        writer,
        read: read_protector,
        write: write_protector,
        read_secret: app.server_app_traffic,
        write_secret: app.client_app_traffic,
        hash,
        suite: sh.suite,
        server_name: config.server_name,
        negotiated_alpn,
        peer_certificate: leaf_der,
        plaintext: Vec::new(),
        consumed: 0,
        socket: None,
        read_buf: Vec::new(),
        post_handshake: Vec::new(),
        closed: false,
        peer_closed: false,
        failed: false,
        key_update_response: false,
        shutdown_hook: config.shutdown_hook,
    })
}

/// A TLS 1.3 record stream over an established connection.
pub struct Tls13Stream<R, W> {
    reader: R,
    writer: W,
    read: RecordProtector,
    write: RecordProtector,
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    hash: SuiteHash,
    suite: u16,
    server_name: String,
    negotiated_alpn: Option<Vec<u8>>,
    peer_certificate: Option<Vec<u8>>,
    /// Decrypted application data not yet handed to the caller.
    plaintext: Vec<u8>,
    consumed: usize,
    socket: Option<crate::common::shared_socket::SharedTcpStream>,
    /// Raw socket bytes of an incomplete record.
    read_buf: Vec<u8>,
    /// Post-handshake messages may span several protected records.
    post_handshake: Vec<u8>,
    closed: bool,
    peer_closed: bool,
    failed: bool,
    key_update_response: bool,
    /// Half-close hook supplied by the caller (see `Tls13ClientConfig`).
    shutdown_hook: Option<Arc<dyn Fn(std::net::Shutdown) -> std::io::Result<()> + Send + Sync>>,
}

impl<R: Read, W: Write> Tls13Stream<R, W> {
    pub(crate) fn with_socket(
        mut self,
        socket: crate::common::shared_socket::SharedTcpStream,
    ) -> Self {
        self.socket = Some(socket);
        self
    }

    /// The negotiated cipher suite.
    pub fn suite(&self) -> u16 {
        self.suite
    }

    /// The negotiated ALPN protocol, if any.
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// The server name this connection was authenticated for.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The leaf certificate as sent by the server.
    pub fn peer_certificate_der(&self) -> Option<&[u8]> {
        self.peer_certificate.as_deref()
    }

    /// Give the transport back and drop the TLS session.
    ///
    /// A wrapper protocol that runs a real handshake for camouflage and then
    /// frames the same socket itself (ShadowTLS) needs the transport, not a way
    /// to talk over it — and the session's keys are worthless once the peer has
    /// switched to its own framing.
    pub fn into_parts(self) -> (R, W) {
        (self.reader, self.writer)
    }

    /// Send `close_notify` and close the write side (RFC 8446 §6.1).
    pub fn close_notify(&mut self) -> std::io::Result<()> {
        self.check_failed()?;
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let alert = [ALERT_WARNING, 0 /* close_notify */];
        self.write_record(CONTENT_ALERT, &alert)?;
        self.flush()
    }

    /// Send a `KeyUpdate` and roll the write key (RFC 8446 §4.6.3).
    fn key_update(&mut self, request_peer_update: bool) -> io::Result<()> {
        let msg = codec::hs_message(HS_KEY_UPDATE, &[request_peer_update as u8]);
        let next = self.hash.next_traffic_secret(&self.write_secret);
        let (key, iv) = TrafficKey::derive(self.suite, self.hash, &next).map_err(to_io_error)?;
        self.write_record(CONTENT_HANDSHAKE, &msg)?;
        self.write_secret = next;
        self.write.rekey(key, iv);
        Ok(())
    }

    fn check_failed(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS record stream failed",
            ));
        }
        Ok(())
    }

    fn write_record(&mut self, ty: u8, data: &[u8]) -> io::Result<()> {
        // A partial wire write cannot be retried with a new record sequence.
        self.failed = true;
        let record = self.write.seal(ty, data).map_err(to_io_error)?;
        self.writer.write_all(&record)?;
        self.failed = false;
        Ok(())
    }

    fn on_post_handshake(&mut self, body: &[u8], msg_type: u8) -> Result<()> {
        match msg_type {
            HS_NEW_SESSION_TICKET => Ok(()),
            HS_KEY_UPDATE => {
                if body.len() != 1 || body[0] > 1 {
                    return Err(Tls13Error::Protocol("invalid KeyUpdate message".into()));
                }
                self.read_secret = self.hash.next_traffic_secret(&self.read_secret);
                let (key, iv) = TrafficKey::derive(self.suite, self.hash, &self.read_secret)?;
                self.read.rekey(key, iv);
                if body[0] == 1 {
                    self.key_update_response = true;
                }
                Ok(())
            }
            other => Err(Tls13Error::Protocol(format!(
                "unexpected post-handshake message type {other}"
            ))),
        }
    }

    fn read_post_handshake(&mut self, mut data: Vec<u8>) -> Result<()> {
        if !self.post_handshake.is_empty() {
            self.post_handshake.append(&mut data);
            data = std::mem::take(&mut self.post_handshake);
        }
        let mut pos = 0;
        while let Some((ty, body, len)) = read_hs_message(&data[pos..]) {
            pos += len;
            if ty == HS_KEY_UPDATE && pos != data.len() {
                return Err(Tls13Error::Protocol("KeyUpdate must end its record".into()));
            }
            self.on_post_handshake(body, ty)?;
        }
        let suffix = &data[pos..];
        if suffix.len() > MAX_POST_HANDSHAKE_BUFFER {
            return Err(Tls13Error::Protocol(
                "post-handshake TLS message exceeds the buffer limit".into(),
            ));
        }
        self.post_handshake.extend_from_slice(suffix);
        Ok(())
    }

    /// Decrypt the next application-data run into `self.plaintext`.
    ///
    /// `Ok(false)` means the peer closed cleanly (`close_notify`).
    fn fill_plaintext(&mut self) -> std::io::Result<bool> {
        loop {
            let mut needed = 5;
            if self.read_buf.len() >= 5 {
                let (outer, len) = parse_record_header(&self.read_buf).map_err(to_io_error)?;
                if outer != CONTENT_APPLICATION_DATA {
                    return Err(to_io_error(Tls13Error::Protocol(format!(
                        "unprotected post-handshake record type {outer}"
                    ))));
                }
                needed += len;
                if self.read_buf.len() == needed {
                    let (header, body) = self.read_buf.split_first_chunk::<5>().unwrap();
                    let (inner, data) = self.read.open(header, body).map_err(to_io_error)?;
                    self.read_buf.clear();
                    if inner != CONTENT_HANDSHAKE && !self.post_handshake.is_empty() {
                        return Err(to_io_error(Tls13Error::Protocol(
                            "interleaved post-handshake records".into(),
                        )));
                    }
                    match inner {
                        CONTENT_APPLICATION_DATA => {
                            if !data.is_empty() {
                                self.plaintext = data;
                                self.consumed = 0;
                                return Ok(true);
                            }
                            continue;
                        }
                        CONTENT_HANDSHAKE => {
                            self.read_post_handshake(data).map_err(to_io_error)?;
                            continue;
                        }
                        CONTENT_ALERT => {
                            let (level, desc) = (data[0], data[1]);
                            if level == ALERT_WARNING && desc == 0 {
                                self.peer_closed = true;
                                return Ok(false);
                            }
                            return Err(to_io_error(Tls13Error::Alert {
                                level,
                                description: desc,
                            }));
                        }
                        other => {
                            return Err(to_io_error(Tls13Error::Protocol(format!(
                                "invalid inner content type {other}"
                            ))));
                        }
                    }
                }
            }

            let mut chunk = [0u8; 4096];
            let limit = chunk.len().min(needed - self.read_buf.len());
            match self.reader.read(&mut chunk[..limit]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        if self.read_buf.is_empty() && self.post_handshake.is_empty() {
                            "TLS transport closed without close_notify"
                        } else {
                            "TLS transport closed during a record or handshake message"
                        },
                    ));
                }
                Ok(n) => self.read_buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl<R: Read, W: Write> Read for Tls13Stream<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.check_failed()?;
        if self.consumed == self.plaintext.len() {
            if self.peer_closed {
                return Ok(0);
            }
            match self.fill_plaintext() {
                Ok(false) => return Ok(0),
                Ok(true) => (),
                Err(error) => {
                    self.failed = !matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    );
                    return Err(error);
                }
            }
        }
        let remaining = &self.plaintext[self.consumed..];
        let n = buf.len().min(remaining.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        self.consumed += n;
        Ok(n)
    }
}

impl<R: Read, W: Write> Write for Tls13Stream<R, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.check_failed()?;
        if self.closed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TLS connection write side is closed",
            ));
        }
        if self.key_update_response {
            self.key_update(false)?;
            self.key_update_response = false;
        }
        let len = buf.len().min(MAX_PLAINTEXT);
        self.write_record(CONTENT_APPLICATION_DATA, &buf[..len])?;
        Ok(len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.check_failed()?;
        if let Err(error) = self.writer.flush() {
            self.failed = true;
            return Err(error);
        }
        Ok(())
    }
}

/// The engine's relay stream contract (`Read + Write + Send`), satisfied for
/// any socket handles the caller can move into a relay thread. Half-close goes
/// through the caller-supplied hook.
impl<R: Read + Send, W: Write + Send> crate::common::stream::SyncStream for Tls13Stream<R, W> {
    fn finish_write(&mut self) -> io::Result<()> {
        let alert = self.close_notify();
        alert.and(self.shutdown(std::net::Shutdown::Write))
    }

    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.socket
            .as_ref()
            .and_then(crate::common::stream::SyncStream::poll_source)
    }

    fn negotiated_protocol(&self) -> Option<Vec<u8>> {
        self.negotiated_alpn().map(<[u8]>::to_vec)
    }

    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        self.socket
            .as_ref()
            .map_or(Ok(()), |socket| socket.set_read_timeout(timeout))
    }

    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        self.socket
            .as_ref()
            .map_or(Ok(()), |socket| socket.set_write_timeout(timeout))
    }

    fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        match &self.shutdown_hook {
            Some(hook) => hook(how),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn to_io_error(e: Tls13Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

fn write_all<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<()> {
    writer.write_all(bytes).map_err(Tls13Error::from)
}

/// Read one complete record (header + body).
///
/// `WouldBlock`/`TimedOut` are propagated as-is: the engine's relay treats
/// them as "nothing happened yet" and retries.
fn read_server_hello<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    // Handshake header, fixed fields, up to 32 session ID bytes, and the two
    // extensions this client negotiates (supported_versions and X25519 key_share).
    const MAX_SERVER_HELLO: usize = 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 6 + 40;
    let mut pending = Vec::new();
    loop {
        let (header, payload) = read_record(reader)?;
        match header[0] {
            CONTENT_CHANGE_CIPHER_SPEC if payload == [1] && pending.is_empty() => continue,
            CONTENT_ALERT => return Err(alert_error(&payload)),
            CONTENT_HANDSHAKE => {
                if payload.is_empty() || pending.len() + payload.len() > MAX_SERVER_HELLO {
                    return Err(Tls13Error::Protocol(
                        "invalid ServerHello record length".into(),
                    ));
                }
                pending.extend_from_slice(&payload);
                if pending[0] != HS_SERVER_HELLO {
                    return Err(Tls13Error::Protocol(format!(
                        "expected ServerHello (2), got handshake type {}",
                        pending[0]
                    )));
                }
                if let Some((_, _, used)) = read_hs_message(&pending) {
                    if used != pending.len() {
                        return Err(Tls13Error::Protocol(
                            "trailing data after ServerHello".into(),
                        ));
                    }
                    return Ok(pending);
                }
            }
            other => {
                return Err(Tls13Error::Protocol(format!(
                    "unexpected record type {other} before ServerHello"
                )));
            }
        }
    }
}

fn read_record<R: Read>(reader: &mut R) -> Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    read_exact(reader, &mut header)?;
    let (_, len) = parse_record_header(&header)?;
    let mut body = vec![0u8; len];
    read_exact(reader, &mut body)?;
    Ok((header, body))
}

fn read_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(Tls13Error::Io(
                    "connection closed during a record read".into(),
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Tls13Error::Io(e.to_string())),
        }
    }
    Ok(())
}

fn alert_error(payload: &[u8]) -> Tls13Error {
    match payload {
        [level @ (ALERT_WARNING | ALERT_FATAL), description] => Tls13Error::Alert {
            level: *level,
            description: *description,
        },
        _ => Tls13Error::Protocol("invalid TLS alert".into()),
    }
}

/// Parse the server-selected ALPN from an `EncryptedExtensions` body.
fn parse_alpn_extension(body: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut pos = 0usize;
    let exts = codec::parse_extensions(body, &mut pos)?;
    if pos != body.len() {
        return Err(Tls13Error::Protocol(
            "trailing EncryptedExtensions data".into(),
        ));
    }
    let mut alpn = None;
    for (t, d) in exts {
        if t == codec::EXT_ALPN {
            if d.len() < 3 {
                return Err(Tls13Error::Protocol("truncated ALPN extension".into()));
            }
            let list_len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if list_len != d.len() - 2 || alpn.is_some() {
                return Err(Tls13Error::Protocol("invalid server ALPN list".into()));
            }
            let plen = d[2] as usize;
            if plen == 0 || 3 + plen != d.len() {
                return Err(Tls13Error::Protocol("invalid server ALPN protocol".into()));
            }
            alpn = Some(d[3..].to_vec());
        }
    }
    Ok(alpn)
}

/// Parse a `Certificate` message body into the DER chain.
fn parse_certificate_message(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let ctx_len = *body
        .first()
        .ok_or_else(|| Tls13Error::Protocol("truncated Certificate".into()))?
        as usize;
    let mut pos = 1usize;
    if body.len() < pos + ctx_len {
        return Err(Tls13Error::Protocol("truncated Certificate".into()));
    }
    if ctx_len != 0 {
        return Err(Tls13Error::Protocol(
            "server CertificateRequest context must be empty".into(),
        ));
    }
    pos += ctx_len;
    if body.len() - pos < 3 {
        return Err(Tls13Error::Protocol("truncated Certificate".into()));
    }
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
    pos += 3;
    if body.len() - pos != list_len {
        return Err(Tls13Error::Protocol(
            "invalid Certificate list length".into(),
        ));
    }
    let list_end = pos + list_len;
    let mut chain = Vec::new();
    while pos < list_end {
        if list_end - pos < 3 {
            return Err(Tls13Error::Protocol("truncated certificate entry".into()));
        }
        let cert_len =
            ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
        pos += 3;
        if cert_len == 0 || list_end - pos < cert_len {
            return Err(Tls13Error::Protocol("truncated certificate data".into()));
        }
        chain.push(body[pos..pos + cert_len].to_vec());
        pos += cert_len;
        if list_end - pos < 2 {
            return Err(Tls13Error::Protocol(
                "truncated certificate extensions".into(),
            ));
        }
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if list_end - pos < ext_len {
            return Err(Tls13Error::Protocol(
                "truncated certificate extensions".into(),
            ));
        }
        // We never advertise `compress_certificate`, so an entry carrying it
        // is a protocol violation, not something to ignore.
        let entry_exts = &body[pos..pos + ext_len];
        let mut epos = 0usize;
        while epos < entry_exts.len() {
            if entry_exts.len() - epos < 4 {
                return Err(Tls13Error::Protocol(
                    "truncated certificate entry extension header".into(),
                ));
            }
            let t = u16::from_be_bytes([entry_exts[epos], entry_exts[epos + 1]]);
            let l = u16::from_be_bytes([entry_exts[epos + 2], entry_exts[epos + 3]]) as usize;
            if epos + 4 + l > entry_exts.len() {
                return Err(Tls13Error::Protocol(
                    "truncated certificate entry extension".into(),
                ));
            }
            if t == codec::CERT_EXT_COMPRESSED_CERTIFICATE {
                return Err(Tls13Error::Protocol(
                    "server compressed a certificate although compress_certificate was not offered"
                        .into(),
                ));
            }
            epos += 4 + l;
        }
        pos += ext_len;
    }
    if chain.is_empty() {
        return Err(Tls13Error::Protocol("empty certificate chain".into()));
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use courierust::courierust_io::{Read as CRead, Write as CWrite};
    use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor, TlsVersion};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const RSA_CERT: &[u8] = include_bytes!("testdata/rsa_cert.der");
    const RSA_KEY: &[u8] = include_bytes!("testdata/rsa_key.der");
    const EC_CERT: &[u8] = include_bytes!("testdata/ec_cert.der");
    const EC_KEY: &[u8] = include_bytes!("testdata/ec_key.der");

    #[test]
    fn server_hello_can_span_plaintext_records() {
        let message = codec::hs_message(HS_SERVER_HELLO, &[0; 64]);
        let mut records = Vec::new();
        for fragment in message.chunks(3) {
            records.extend_from_slice(&plaintext_record(CONTENT_HANDSHAKE, fragment).unwrap());
        }
        assert_eq!(read_server_hello(&mut records.as_slice()).unwrap(), message);
    }

    fn unix_now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64
    }

    fn root_with(cert: &[u8]) -> RootStore {
        let mut roots = RootStore::new();
        roots.add_der(cert.to_vec());
        roots
    }

    #[test]
    fn tls13_rejects_a_trusted_client_auth_only_certificate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server = thread::spawn(move || {
            let (peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            peer.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let cert = include_bytes!("testdata/client_auth_cert.der");
            let key = include_bytes!("testdata/client_auth_key.der");
            let acceptor = TlsAcceptor::new(ServerConfig {
                identity: Identity::from_der(vec![cert.to_vec()], key.to_vec()).unwrap(),
                alpn: Vec::new(),
                min_version: TlsVersion::Tls13,
                max_version: TlsVersion::Tls13,
                session_ticket_key: None,
                client_auth: None,
            });
            assert!(acceptor.accept(&peer, &peer).is_err());
        });
        let result = connect(
            &socket,
            &socket,
            Tls13ClientConfig {
                server_name: "localhost".into(),
                now: super::super::server_cert::CLIENT_AUTH_FIXTURE_TIME,
                roots: Some(root_with(include_bytes!("testdata/client_auth_ca.der"))),
                ..Tls13ClientConfig::default()
            },
        );
        match result {
            Err(Tls13Error::Certificate(message)) => {
                assert!(message.contains("extended key usage"), "{message}")
            }
            Err(error) => panic!("unexpected error: {error}"),
            Ok(_) => panic!("TLS accepted a client-only certificate"),
        }
        drop(socket);
        server.join().unwrap();
    }

    /// Spawn a courierust TLS 1.3 server on loopback that echoes one message.
    fn spawn_server(cert: &'static [u8], key: &'static [u8]) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let acceptor = TlsAcceptor::new(ServerConfig {
            identity: Identity::from_der(vec![cert.to_vec()], key.to_vec())
                .expect("test identity matches its certificate"),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            min_version: TlsVersion::Tls13,
            max_version: TlsVersion::Tls13,
            session_ticket_key: None,
            client_auth: None,
        });
        let handle = thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            sock.set_write_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            let mut stream = acceptor.accept(&sock, &sock).expect("server handshake");
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).expect("server read");
            stream.write_all(&buf[..n]).expect("server write");
            stream.flush().ok();
        });
        (port, handle)
    }

    fn run_roundtrip(
        cert: &'static [u8],
        key: &'static [u8],
        fingerprint: Fingerprint,
        label: &str,
    ) {
        let (port, server) = spawn_server(cert, key);
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");

        let mut client = connect(
            &stream,
            &stream,
            Tls13ClientConfig {
                server_name: "localhost".into(),
                alpn: vec!["h2".into(), "http/1.1".into()],
                fingerprint,
                now: unix_now(),
                roots: Some(root_with(cert)),
                verify: true,
                auth: None,
                hello_hook: None,
                compatibility_ccs: true,
                shutdown_hook: None,
            },
        )
        .unwrap_or_else(|e| panic!("[{label}] client handshake failed: {e}"));

        assert!(
            matches!(client.suite(), 0x1301..=0x1303),
            "[{label}] negotiated a TLS 1.3 suite"
        );
        assert_eq!(client.negotiated_alpn(), Some(&b"h2"[..]), "[{label}] ALPN");
        assert!(
            client.peer_certificate_der().is_some(),
            "[{label}] leaf cert"
        );

        client.write_all(b"ping").expect("client write");
        client.flush().expect("flush");
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).expect("client read");
        assert_eq!(&echo, b"ping", "[{label}] echo");

        client.close_notify().expect("close_notify");
        server.join().expect("server thread");
    }

    /// Full handshake against a real TLS 1.3 peer (courierust's server) in
    /// every certificate × fingerprint combination this client supports:
    /// chain validation on, RSA and ECDSA identities, Chrome-shaped and
    /// minimal `ClientHello`s.
    #[test]
    fn handshake_roundtrips_all_combinations() {
        run_roundtrip(RSA_CERT, RSA_KEY, Fingerprint::Chrome, "rsa/chrome");
        run_roundtrip(RSA_CERT, RSA_KEY, Fingerprint::Ios, "rsa/ios");
        run_roundtrip(RSA_CERT, RSA_KEY, Fingerprint::Off, "rsa/off");
        run_roundtrip(EC_CERT, EC_KEY, Fingerprint::Chrome, "ec/chrome");
        run_roundtrip(EC_CERT, EC_KEY, Fingerprint::Ios, "ec/ios");
        run_roundtrip(EC_CERT, EC_KEY, Fingerprint::Off, "ec/off");
    }

    /// A server certificate that does not match the requested name is
    /// rejected by the default authentication.
    #[test]
    fn wrong_server_name_is_rejected() {
        let (port, server) = spawn_server(RSA_CERT, RSA_KEY);
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let result = connect(
            &stream,
            &stream,
            Tls13ClientConfig {
                server_name: "not-in-the-cert.test".into(),
                alpn: vec!["h2".into()],
                fingerprint: Fingerprint::Off,
                now: unix_now(),
                roots: Some(root_with(RSA_CERT)),
                verify: true,
                auth: None,
                hello_hook: None,
                compatibility_ccs: false,
                shutdown_hook: None,
            },
        );
        match result {
            Err(Tls13Error::Certificate(m)) => assert!(
                m.contains("does not match"),
                "unexpected certificate error: {m}"
            ),
            Ok(_) => panic!("expected a hostname mismatch, got a completed handshake"),
            Err(e) => panic!("expected a hostname mismatch, got {e}"),
        }
        // The server side fails its handshake too; joining keeps the test
        // from leaking the thread.
        let _ = server.join();
    }

    /// A name the `server_name` extension cannot carry is refused before any
    /// byte is built: over the 16-bit length field's bound, or holding a byte
    /// that would only end up as a malformed hello.
    #[test]
    fn a_server_name_that_cannot_be_a_hostname_is_refused() {
        for bad in ["", "a b", "a\r\nX: 1", "a\u{7f}b", &"a".repeat(256)] {
            let mut reader: &[u8] = &[];
            let result = connect(
                &mut reader,
                Vec::new(),
                Tls13ClientConfig {
                    server_name: bad.to_string(),
                    alpn: Vec::new(),
                    fingerprint: Fingerprint::Off,
                    now: 0,
                    roots: None,
                    verify: false,
                    auth: None,
                    hello_hook: None,
                    compatibility_ccs: true,
                    shutdown_hook: None,
                },
            );
            match result {
                Err(Tls13Error::InvalidConfig(message)) => {
                    assert!(message.contains("server_name"), "{bad:?}: {message}");
                }
                Err(other) => panic!("{bad:?}: unexpected error {other}"),
                Ok(_) => panic!("{bad:?} must be refused"),
            }
        }
    }

    /// A custom `ServerAuth` replaces the x509 path, and the transcript still
    /// verifies (this is the hook REALITY builds on).
    #[test]
    fn custom_server_auth_is_used() {
        struct AcceptAny(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl ServerAuth for AcceptAny {
            fn verify_certificate(
                &mut self,
                leaf_der: &[u8],
                _leaf: &Certificate,
                _chain: &[Vec<u8>],
            ) -> Result<()> {
                assert!(!leaf_der.is_empty());
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }

        let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (port, server) = spawn_server(RSA_CERT, RSA_KEY);
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut client = connect(
            &stream,
            &stream,
            Tls13ClientConfig {
                server_name: "localhost".into(),
                alpn: vec!["h2".into()],
                fingerprint: Fingerprint::Chrome,
                now: unix_now(),
                roots: None, // no roots at all: the custom auth is the only check
                verify: true,
                auth: Some(Box::new(AcceptAny(called.clone()))),
                hello_hook: None,
                compatibility_ccs: true,
                shutdown_hook: None,
            },
        )
        .expect("handshake with custom auth");
        assert!(called.load(std::sync::atomic::Ordering::SeqCst));

        // The connection is fully usable, not just handshaken.
        client.write_all(b"ping").expect("write");
        client.flush().expect("flush");
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).expect("read");
        assert_eq!(&echo, b"ping");

        client.close_notify().ok();
        server.join().expect("server thread");
    }

    /// The flight invariant that closes the certificate-replay hole: a
    /// verified chain without a `CertificateVerify` proof is a failure.
    #[test]
    fn certificate_flight_requires_certificate_verify() {
        assert!(require_certificate_verify(true, true).is_ok());

        match require_certificate_verify(true, false) {
            Err(Tls13Error::Certificate(m)) => {
                assert!(m.contains("without CertificateVerify"), "got: {m}")
            }
            other => panic!("expected a Certificate error, got {other:?}"),
        }

        assert!(matches!(
            require_certificate_verify(false, false),
            Err(Tls13Error::Certificate(_))
        ));
        assert!(matches!(
            require_certificate_verify(false, true),
            Err(Tls13Error::Certificate(_))
        ));
    }
}
