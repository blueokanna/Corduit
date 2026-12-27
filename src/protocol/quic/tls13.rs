//! TLS 1.3 client handshake over QUIC (RFC 8446 §4 + RFC 9001 §4).
//!
//! courierust's own TLS layer keeps its handshake/key-schedule machinery in
//! `pub(crate)` modules, so this module reimplements the client side of the
//! handshake on top of the **public** primitives:
//!
//! * [`courierust::courierust_tls::crypto`] — SHA-256/384, HKDF, X25519,
//!   RSA-PSS / ECDSA / Ed25519 signature verification;
//! * [`courierust::courierust_tls::x509`] — certificate parsing + chain
//!   validation + hostname matching;
//! * [`courierust::courierust_quic::protection::PacketKey`] — QUIC traffic
//!   keys derived from the TLS traffic secrets.
//!
//! The transcript hashes the TLS handshake messages as a byte stream (the
//! QUIC CRYPTO stream) exactly as RFC 8446 §4.4.1 requires.

use courierust::courierust_quic::protection::PacketKey;
use courierust::courierust_tls::crypto::hash::{Sha256, Sha384};
use courierust::courierust_tls::crypto::{hmac, rng, x25519};
use courierust::courierust_tls::x509::{self, Certificate, RootStore};

use super::error::{QuicError, Result};
use crate::crypto::util::ct_eq;
use crate::protocol::tls13::codec::{
    SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384, SIG_ED25519, SIG_RSA_PSS_SHA256,
    SIG_RSA_PSS_SHA384, SUITE_AES_128, SUITE_AES_256, SUITE_CHACHA, cert_verify_content,
    parse_server_hello, suite_hash_len, verify_signature,
};

/// Handshake message types (RFC 8446 §4).
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

/// Extension types (RFC 8446 §4.2).
const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;

/// QUIC transport parameters extension type (RFC 9001 §8.2).
const EXT_QUIC_TP: u16 = 0x39;

// ---------------------------------------------------------------------------
// QUIC transport parameters (RFC 9000 §18)
// ---------------------------------------------------------------------------

/// Transport parameters negotiated during the handshake.
#[derive(Debug, Clone)]
pub(crate) struct TransportParameters {
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub max_udp_payload_size: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay: u64,
    pub max_idle_timeout_ms: u64,
    pub stateless_reset_token: Option<[u8; 16]>,
    pub initial_source_connection_id: Vec<u8>,
    pub original_destination_connection_id: Option<Vec<u8>>,
    pub retry_source_connection_id: Option<Vec<u8>>,
    pub max_datagram_frame_size: u64,
    pub disable_active_migration: bool,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            max_udp_payload_size: 1200,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            ..Self::empty()
        }
    }
}

impl TransportParameters {
    fn empty() -> Self {
        Self {
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            max_udp_payload_size: 0,
            ack_delay_exponent: 0,
            max_ack_delay: 0,
            max_idle_timeout_ms: 0,
            stateless_reset_token: None,
            initial_source_connection_id: Vec::new(),
            original_destination_connection_id: None,
            retry_source_connection_id: None,
            max_datagram_frame_size: 0,
            disable_active_migration: false,
        }
    }
}

/// Transport parameter identifiers.
const TP_INITIAL_MAX_DATA: u64 = 0x04;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const TP_ACK_DELAY_EXPONENT: u64 = 0x0a;
const TP_MAX_ACK_DELAY: u64 = 0x0b;
const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const TP_INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;

/// Encode the client's transport parameters (extension value body, without
/// the 2-byte extension type/length).
pub(crate) fn encode_client_tp(tp: &TransportParameters, scid: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if tp.max_idle_timeout_ms != 0 {
        push_tp(&mut out, 0x01, &varint(tp.max_idle_timeout_ms));
    }
    push_tp(&mut out, TP_INITIAL_MAX_DATA, &varint(tp.initial_max_data));
    push_tp(
        &mut out,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        &varint(tp.initial_max_stream_data_bidi_local),
    );
    push_tp(
        &mut out,
        TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
        &varint(tp.initial_max_stream_data_bidi_remote),
    );
    push_tp(
        &mut out,
        TP_INITIAL_MAX_STREAM_DATA_UNI,
        &varint(tp.initial_max_stream_data_uni),
    );
    push_tp(
        &mut out,
        TP_INITIAL_MAX_STREAMS_BIDI,
        &varint(tp.initial_max_streams_bidi),
    );
    push_tp(
        &mut out,
        TP_INITIAL_MAX_STREAMS_UNI,
        &varint(tp.initial_max_streams_uni),
    );
    push_tp(
        &mut out,
        TP_MAX_UDP_PAYLOAD_SIZE,
        &varint(tp.max_udp_payload_size),
    );
    push_tp(
        &mut out,
        TP_ACK_DELAY_EXPONENT,
        &varint(tp.ack_delay_exponent),
    );
    push_tp(&mut out, TP_MAX_ACK_DELAY, &varint(tp.max_ack_delay));
    push_tp(&mut out, TP_DISABLE_ACTIVE_MIGRATION, &[]);
    push_tp(&mut out, TP_INITIAL_SOURCE_CONNECTION_ID, scid);
    push_tp(
        &mut out,
        TP_MAX_DATAGRAM_FRAME_SIZE,
        &varint(tp.max_datagram_frame_size),
    );
    out
}

fn push_tp(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    out.extend_from_slice(&varint(id));
    out.extend_from_slice(&varint(value.len() as u64));
    out.extend_from_slice(value);
}

#[cfg(test)]
pub(super) fn client_transport_parameters(hello: &[u8]) -> TransportParameters {
    // Skip the handshake header, version, random and the three TLS vectors.
    let mut pos = 4 + 2 + 32;
    pos += 1 + usize::from(hello[pos]);
    pos += 2 + usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
    pos += 1 + usize::from(hello[pos]);
    let (_, data) = parse_extensions(hello, &mut pos)
        .unwrap()
        .into_iter()
        .find(|(kind, _)| *kind == EXT_QUIC_TP)
        .unwrap();
    parse_tp(&data).unwrap()
}

/// Encode a QUIC varint (RFC 9000 §16).
fn varint(v: u64) -> Vec<u8> {
    if v < 64 {
        vec![v as u8]
    } else if v < 16384 {
        vec![0x40 | ((v >> 8) as u8), (v & 0xff) as u8]
    } else if v < 1 << 30 {
        vec![
            0x80 | ((v >> 24) as u8),
            ((v >> 16) as u8),
            ((v >> 8) as u8),
            (v as u8),
        ]
    } else {
        vec![
            0xc0 | ((v >> 56) as u8),
            ((v >> 48) as u8),
            ((v >> 40) as u8),
            ((v >> 32) as u8),
            ((v >> 24) as u8),
            ((v >> 16) as u8),
            ((v >> 8) as u8),
            (v as u8),
        ]
    }
}

/// Parse a QUIC varint, returning `(value, bytes_consumed)`.
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let b0 = *buf
        .get(*pos)
        .ok_or_else(|| QuicError::Protocol("truncated varint".into()))?;
    let len = 1usize << (b0 >> 6);
    if buf.len() - *pos < len {
        return Err(QuicError::Protocol("truncated varint".into()));
    }
    let mut v: u64 = (b0 & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | buf[*pos + i] as u64;
    }
    *pos += len;
    Ok(v)
}

/// Parse the peer's transport parameters from an extension value body.
pub(crate) fn parse_tp(data: &[u8]) -> Result<TransportParameters> {
    let mut tp = TransportParameters::default();
    let mut pos = 0usize;
    let mut seen = std::collections::HashSet::new();
    while pos < data.len() {
        let id = read_varint(data, &mut pos)?;
        if !seen.insert(id) {
            return Err(QuicError::Protocol("duplicate transport parameter".into()));
        }
        let len = usize::try_from(read_varint(data, &mut pos)?)
            .map_err(|_| QuicError::Protocol("invalid transport parameter length".into()))?;
        if data.len() - pos < len {
            return Err(QuicError::Protocol("truncated transport parameter".into()));
        }
        let value = &data[pos..pos + len];
        pos += len;
        match id {
            0x00 => tp.original_destination_connection_id = Some(value.to_vec()),
            0x01 => tp.max_idle_timeout_ms = parse_tp_u64(value)?,
            0x02 => {
                tp.stateless_reset_token = Some(value.try_into().map_err(|_| {
                    QuicError::Protocol("invalid stateless reset token length".into())
                })?);
            }
            0x10 => tp.retry_source_connection_id = Some(value.to_vec()),
            TP_MAX_DATAGRAM_FRAME_SIZE => tp.max_datagram_frame_size = parse_tp_u64(value)?,
            TP_INITIAL_MAX_DATA => tp.initial_max_data = parse_tp_u64(value)?,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                tp.initial_max_stream_data_bidi_local = parse_tp_u64(value)?
            }
            TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                tp.initial_max_stream_data_bidi_remote = parse_tp_u64(value)?
            }
            TP_INITIAL_MAX_STREAM_DATA_UNI => tp.initial_max_stream_data_uni = parse_tp_u64(value)?,
            TP_INITIAL_MAX_STREAMS_BIDI => tp.initial_max_streams_bidi = parse_tp_u64(value)?,
            TP_INITIAL_MAX_STREAMS_UNI => tp.initial_max_streams_uni = parse_tp_u64(value)?,
            TP_MAX_UDP_PAYLOAD_SIZE => tp.max_udp_payload_size = parse_tp_u64(value)?,
            TP_ACK_DELAY_EXPONENT => tp.ack_delay_exponent = parse_tp_u64(value)?,
            TP_MAX_ACK_DELAY => tp.max_ack_delay = parse_tp_u64(value)?,
            TP_DISABLE_ACTIVE_MIGRATION if value.is_empty() => tp.disable_active_migration = true,
            TP_DISABLE_ACTIVE_MIGRATION => {
                return Err(QuicError::Protocol(
                    "invalid disable_active_migration".into(),
                ));
            }
            TP_INITIAL_SOURCE_CONNECTION_ID => {
                tp.initial_source_connection_id = value.to_vec();
            }
            // Unknown parameters are ignored (RFC 9000 §18.2).
            _ => {}
        }
    }
    if !seen.contains(&TP_INITIAL_SOURCE_CONNECTION_ID)
        || tp.initial_source_connection_id.len() > 20
        || (tp.initial_source_connection_id.is_empty() && tp.stateless_reset_token.is_some())
        || tp.max_udp_payload_size < 1200
        || tp.ack_delay_exponent > 20
        || tp.max_ack_delay >= 16384
        || tp.initial_max_streams_bidi > (1 << 60)
        || tp.initial_max_streams_uni > (1 << 60)
    {
        return Err(QuicError::Protocol(
            "invalid QUIC transport parameters".into(),
        ));
    }
    Ok(tp)
}

fn parse_tp_u64(value: &[u8]) -> Result<u64> {
    let mut pos = 0;
    let v = read_varint(value, &mut pos)?;
    if pos != value.len() {
        return Err(QuicError::Protocol(
            "trailing transport parameter bytes".into(),
        ));
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// TLS handshake message framing (RFC 8446 §4)
// ---------------------------------------------------------------------------

/// Frame a handshake message: `[type:1][length:3][body]`.
fn hs_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(body);
    out
}

/// Try to pull one complete handshake message from the front of `buf`.
/// Returns `(msg_type, body)` and advances the cursor; `None` when the
/// buffer holds no complete message yet.
fn take_hs_message<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    if buf.len() - *pos < 4 {
        return None;
    }
    let msg_type = buf[*pos];
    let len = ((buf[*pos + 1] as usize) << 16)
        | ((buf[*pos + 2] as usize) << 8)
        | (buf[*pos + 3] as usize);
    if buf.len() - *pos < 4 + len {
        return None;
    }
    let body = &buf[*pos + 4..*pos + 4 + len];
    *pos += 4 + len;
    Some((msg_type, body))
}

/// Encode a 2-byte-length extension `[type:2][len:2][data]`.
fn encode_extension(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Parse extensions from a message body (after fixed fields). Returns a
/// `(type, data)` list, rejecting duplicate critical extension types.
fn parse_extensions(buf: &[u8], pos: &mut usize) -> Result<Vec<(u16, Vec<u8>)>> {
    if buf.len() - *pos < 2 {
        return Err(QuicError::Protocol("truncated extensions".into()));
    }
    let total = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as usize;
    *pos += 2;
    if buf.len() - *pos != total {
        return Err(QuicError::Protocol("invalid extensions length".into()));
    }
    let end = *pos + total;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while *pos < end {
        if end - *pos < 4 {
            return Err(QuicError::Protocol("truncated extension".into()));
        }
        let ext_type = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
        let len = u16::from_be_bytes([buf[*pos + 2], buf[*pos + 3]]) as usize;
        *pos += 4;
        if end - *pos < len {
            return Err(QuicError::Protocol("truncated extension data".into()));
        }
        let data = buf[*pos..*pos + len].to_vec();
        *pos += len;
        if !seen.insert(ext_type) {
            return Err(QuicError::Protocol("duplicate TLS extension".into()));
        }
        out.push((ext_type, data));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The client handshake state machine
// ---------------------------------------------------------------------------

/// TLS 1.3 client state over QUIC.
pub(crate) struct Tls13Client {
    server_name: String,
    skip_cert_verify: bool,
    hello_auth: Option<std::sync::Arc<dyn super::HelloAuth>>,
    roots: RootStore,
    now: i64,
    /// The running transcript hash over all handshake messages.
    transcript: Box<dyn courierust::courierust_tls::crypto::hash::Digest + Send>,
    /// Client key-share private key (used for the ECDHE shared secret).
    client_priv: [u8; 32],
    /// ClientHello bytes (already consumed into the transcript; re-sent by
    /// the transport on loss).
    pub(crate) client_hello: Vec<u8>,
    /// Negotiated cipher suite (set after ServerHello).
    suite: Option<u16>,
    /// Handshake traffic keys.
    pub(crate) hs_write: Option<PacketKey>,
    pub(crate) hs_read: Option<PacketKey>,
    /// 1-RTT traffic keys.
    pub(crate) app_write: Option<PacketKey>,
    pub(crate) app_read: Option<PacketKey>,
    /// Peer transport parameters (from EncryptedExtensions).
    pub(crate) peer_tp: Option<TransportParameters>,
    /// Negotiated ALPN.
    pub(crate) negotiated_alpn: Option<Vec<u8>>,
    /// Set once the server's Finished was verified.
    server_finished: bool,
    #[cfg(feature = "tuic")]
    exporter_master: Vec<u8>,
    /// Client handshake traffic secret (for the Finished key).
    client_hs_secret: Vec<u8>,
    /// Server handshake traffic secret.
    server_hs_secret: Vec<u8>,
    /// Handshake secret (the input of the master-secret derivation,
    /// RFC 8446 §7.1).
    handshake_secret: Vec<u8>,
    /// Parsed leaf certificate (for CertificateVerify).
    leaf: Option<Certificate>,
    /// Set once a valid CertificateVerify was received.
    cert_verify_done: bool,
    /// Queued crypto-stream bytes to send (the client Finished).
    pub(crate) crypto_pending: Vec<u8>,
}

impl Tls13Client {
    pub(super) fn peer_certificate(&self) -> Option<&[u8]> {
        self.leaf.as_ref().map(|leaf| leaf.der.as_slice())
    }

    /// Build a fresh client handshake: generates the X25519 key share,
    /// constructs the ClientHello for the Initial packet-number space,
    /// and initializes the transcript with it.
    pub fn new(
        config: &super::config::ClientConfig,
        roots: RootStore,
        now: i64,
        tp: &TransportParameters,
        scid: &[u8],
        hello_auth: Option<std::sync::Arc<dyn super::HelloAuth>>,
    ) -> Result<Self> {
        let server_name = config.server_name.clone();
        let alpn = &config.alpn;
        let skip_cert_verify = config.skip_cert_verify;
        let mut rng_bytes = [0u8; 64];
        rng::fill_random(&mut rng_bytes);
        let mut rng = rng::ChaChaRng::from_seed(&seed_from(&rng_bytes));

        let (client_priv, client_pub) = x25519::keypair(&mut |b| rng.fill(b));
        let client_random = rand32(&mut rng);

        let mut transcript = Box::new(Sha256::new())
            as Box<dyn courierust::courierust_tls::crypto::hash::Digest + Send>;

        let mut body = Vec::new();
        // legacy_version
        body.extend_from_slice(&[0x03, 0x03]);
        // random
        body.extend_from_slice(&client_random);
        // legacy_session_id (empty)
        body.push(0x00);
        let suites = [SUITE_AES_128, SUITE_AES_256, SUITE_CHACHA];
        body.extend_from_slice(&((2 * suites.len()) as u16).to_be_bytes());
        for suite in suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        // legacy_compression_methods
        body.extend_from_slice(&[0x01, 0x00]);
        // extensions
        let mut exts = Vec::new();
        // server_name
        let host = server_name.as_bytes();
        if host.is_empty()
            || host.len() > 253
            || alpn.is_empty()
            || alpn.iter().any(|name| name.is_empty() || name.len() > 255)
            || alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 16384
        {
            return Err(QuicError::InvalidConfig(
                "invalid server name or ALPN".into(),
            ));
        }
        if !config.disable_sni && server_name.parse::<std::net::IpAddr>().is_err() {
            let mut sni = Vec::new();
            sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
            sni.push(0x00); // name_type
            sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
            sni.extend_from_slice(host);
            exts.push(encode_extension(EXT_SERVER_NAME, &sni));
        }
        // supported_groups: x25519
        exts.push(encode_extension(
            EXT_SUPPORTED_GROUPS,
            &[0x00, 0x02, 0x00, 0x1d],
        ));
        // signature_algorithms
        let schemes = [
            SIG_RSA_PSS_SHA256,
            SIG_RSA_PSS_SHA384,
            SIG_ECDSA_SECP256R1_SHA256,
            SIG_ECDSA_SECP384R1_SHA384,
            SIG_ED25519,
        ];
        let mut sigs = Vec::with_capacity(2 + schemes.len() * 2);
        sigs.extend_from_slice(&(schemes.len() as u16 * 2).to_be_bytes());
        for s in schemes {
            sigs.extend_from_slice(&s.to_be_bytes());
        }
        exts.push(encode_extension(EXT_SIGNATURE_ALGORITHMS, &sigs));
        // supported_versions: 1.3
        exts.push(encode_extension(
            EXT_SUPPORTED_VERSIONS,
            &[0x02, 0x03, 0x04],
        ));
        // ALPN
        if !alpn.is_empty() {
            let mut alpn_body = Vec::new();
            let mut list = Vec::new();
            for p in alpn {
                list.push(p.len() as u8);
                list.extend_from_slice(p.as_bytes());
            }
            alpn_body.extend_from_slice(&(list.len() as u16).to_be_bytes());
            alpn_body.extend_from_slice(&list);
            exts.push(encode_extension(EXT_ALPN, &alpn_body));
        }
        // QUIC transport parameters
        exts.push(encode_extension(EXT_QUIC_TP, &encode_client_tp(tp, scid)));
        // key_share: x25519
        let mut ks = Vec::new();
        ks.extend_from_slice(&36u16.to_be_bytes());
        ks.extend_from_slice(&[0x00, 0x1d]); // group
        ks.extend_from_slice(&(32u16).to_be_bytes());
        ks.extend_from_slice(&client_pub);
        exts.push(encode_extension(EXT_KEY_SHARE, &ks));
        // append extensions
        let mut exts_wire = Vec::new();
        exts_wire
            .extend_from_slice(&(exts.iter().map(|e| e.len()).sum::<usize>() as u16).to_be_bytes());
        for e in &exts {
            exts_wire.extend_from_slice(e);
        }
        body.extend_from_slice(&exts_wire);

        let mut client_hello = hs_message(HS_CLIENT_HELLO, &body);
        if let Some(auth) = &hello_auth {
            let random = auth.client_random(&client_hello)?;
            client_hello[6..38].copy_from_slice(&random);
        }
        transcript.update(&client_hello);

        Ok(Self {
            server_name,
            skip_cert_verify,
            hello_auth,
            roots,
            now,
            transcript,
            client_priv,
            client_hello,
            suite: None,
            hs_write: None,
            hs_read: None,
            app_write: None,
            app_read: None,
            peer_tp: None,
            negotiated_alpn: None,
            server_finished: false,
            #[cfg(feature = "tuic")]
            exporter_master: Vec::new(),
            client_hs_secret: Vec::new(),
            server_hs_secret: Vec::new(),
            handshake_secret: Vec::new(),
            leaf: None,
            cert_verify_done: false,
            crypto_pending: Vec::new(),
        })
    }

    /// Whether the handshake has fully completed (server Finished verified
    /// and the client Finished produced).
    pub(crate) fn is_complete(&self) -> bool {
        self.server_finished
    }

    /// The current transcript hash (snapshot).
    fn transcript_hash(&self) -> Vec<u8> {
        let mut fork = self.transcript.fork();
        fork.finalize()
    }

    /// A fresh hasher for the negotiated suite (SHA-256 for AES-128/ChaCha,
    /// SHA-384 for AES-256).
    fn suite_digest(&self) -> Box<dyn courierust::courierust_tls::crypto::hash::Digest + Send> {
        if self.suite == Some(SUITE_AES_256) {
            Box::new(Sha384::new())
        } else {
            Box::new(Sha256::new())
        }
    }

    /// Consume bytes from the QUIC CRYPTO stream. Processes every complete
    /// handshake message at the front of `buf` and returns the number of
    /// bytes consumed (all complete messages; a partial trailing message is
    /// left for the caller to buffer). The transcript is updated with each
    /// complete message as it is consumed.
    pub(crate) fn consume_crypto(&mut self, buf: &[u8]) -> Result<usize> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let start = pos;
            let Some((msg_type, body)) = take_hs_message(buf, &mut pos) else {
                break;
            };
            let msg_bytes = &buf[start..pos];
            if msg_type == HS_FINISHED {
                // The server's Finished verify_data covers the transcript up
                // to (but not including) the Finished itself; the application
                // traffic secrets cover it *including* the Finished.
                let before = self.transcript_hash();
                self.transcript.update(msg_bytes);
                self.on_server_finished(body, &before)?;
                return Ok(pos); // handshake complete; no further messages
            }
            if msg_type == HS_CERTIFICATE_VERIFY {
                // The signature covers the transcript up to (but not
                // including) the CertificateVerify itself (RFC 8446 §4.4.3).
                self.on_certificate_verify(body)?;
                self.transcript.update(msg_bytes);
                continue;
            }
            self.transcript.update(msg_bytes);
            match msg_type {
                HS_SERVER_HELLO => {
                    if let Some(auth) = &self.hello_auth {
                        auth.verify_server_hello(msg_bytes)?;
                    }
                    self.on_server_hello(body)?;
                }
                HS_ENCRYPTED_EXTENSIONS => self.on_encrypted_extensions(body)?,
                HS_CERTIFICATE => self.on_certificate(body)?,
                HS_CLIENT_HELLO => {
                    return Err(QuicError::Protocol(
                        "unexpected ClientHello from server".into(),
                    ));
                }
                other => {
                    return Err(QuicError::Protocol(format!(
                        "unexpected handshake message type {other}"
                    )));
                }
            }
        }
        Ok(pos)
    }

    /// Reset the transcript after a QUIC Retry: the ClientHello is re-sent
    /// with the same key share, so the transcript restarts from it.
    pub(crate) fn reset_after_retry(&mut self) {
        self.suite = None;
        self.hs_write = None;
        self.hs_read = None;
        self.app_write = None;
        self.app_read = None;
        self.peer_tp = None;
        self.negotiated_alpn = None;
        self.server_finished = false;
        #[cfg(feature = "tuic")]
        self.exporter_master.clear();
        self.client_hs_secret.clear();
        self.server_hs_secret.clear();
        self.handshake_secret.clear();
        self.leaf = None;
        self.cert_verify_done = false;
        self.crypto_pending.clear();
        self.transcript = Box::new(Sha256::new());
        self.transcript.update(&self.client_hello);
    }

    /// Take (and clear) any CRYPTO bytes queued to send (the client
    /// Finished, produced once the server Finished arrives).
    pub(crate) fn take_crypto_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.crypto_pending)
    }

    fn on_server_hello(&mut self, body: &[u8]) -> Result<()> {
        if self.suite.is_some() {
            return Err(QuicError::Protocol("duplicate ServerHello".into()));
        }
        let hello =
            parse_server_hello(body).map_err(|error| QuicError::Protocol(error.to_string()))?;
        if !hello.legacy_session_id_echo.is_empty() {
            return Err(QuicError::Protocol(
                "QUIC ServerHello must echo an empty legacy session ID".into(),
            ));
        }
        let shared = x25519::x25519(&self.client_priv, &hello.key_share);
        if ct_eq(&shared, &[0; 32]) {
            return Err(QuicError::Protocol("invalid X25519 shared secret".into()));
        }
        let suite = hello.suite;
        self.suite = Some(suite);
        if suite == SUITE_AES_256 {
            self.transcript = self.suite_digest();
            self.transcript.update(&self.client_hello);
            self.transcript.update(&hs_message(HS_SERVER_HELLO, body));
        }

        // Key schedule (RFC 8446 §7.1).
        let hash_len = suite_hash_len(suite);
        let mut digest = self.suite_digest();
        // early_secret = Extract(0, 0)
        let zeros = vec![0u8; hash_len];
        let early = hmac::extract(digest.as_mut(), &zeros, &zeros);
        // derived = Derive-Secret(early, "derived", Hash(""))
        let empty_hash = {
            let mut d = self.suite_digest();
            d.finalize()
        };
        let derived = self.derive_secret_from(&early, b"derived", &empty_hash, hash_len);
        // handshake_secret = Extract(derived, ecdhe)
        let hs_secret = hmac::extract(digest.as_mut(), &derived, &shared);
        // c/s hs traffic
        let ch_sh_hash = self.transcript_hash();
        let client_hs = self.derive_secret_from(&hs_secret, b"c hs traffic", &ch_sh_hash, hash_len);
        let server_hs = self.derive_secret_from(&hs_secret, b"s hs traffic", &ch_sh_hash, hash_len);

        self.client_hs_secret.clone_from(&client_hs);
        self.server_hs_secret.clone_from(&server_hs);
        self.handshake_secret.clone_from(&hs_secret);
        self.hs_write = Some(PacketKey::from_secret(suite, &client_hs)?);
        self.hs_read = Some(PacketKey::from_secret(suite, &server_hs)?);

        Ok(())
    }

    fn derive_secret_from(
        &self,
        secret: &[u8],
        label: &[u8],
        messages_hash: &[u8],
        hash_len: usize,
    ) -> Vec<u8> {
        let mut digest = self.suite_digest();
        hmac::expand_label(digest.as_mut(), secret, label, messages_hash, hash_len)
    }

    fn on_encrypted_extensions(&mut self, body: &[u8]) -> Result<()> {
        if self.peer_tp.is_some() {
            return Err(QuicError::Protocol("duplicate EncryptedExtensions".into()));
        }
        let mut pos = 0usize;
        let exts = parse_extensions(body, &mut pos)?;
        for (t, data) in &exts {
            match *t {
                EXT_ALPN => {
                    // protocol_name_list: [len:2][[len:1][proto]...]
                    if data.len() < 2 {
                        return Err(QuicError::Protocol("truncated ALPN".into()));
                    }
                    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                    if data.len() != 2 + list_len
                        || list_len < 2
                        || data[2] as usize + 1 != list_len
                        || self.negotiated_alpn.is_some()
                    {
                        return Err(QuicError::Protocol("invalid ALPN selection".into()));
                    }
                    self.negotiated_alpn = Some(data[3..].to_vec());
                }
                EXT_QUIC_TP => {
                    if self.peer_tp.is_some() {
                        return Err(QuicError::Protocol("duplicate QUIC parameters".into()));
                    }
                    self.peer_tp = Some(parse_tp(data)?);
                }
                _ => {}
            }
        }
        if self.peer_tp.is_none() {
            return Err(QuicError::Protocol(
                "EncryptedExtensions missing quic_transport_parameters".into(),
            ));
        }
        Ok(())
    }

    fn on_certificate(&mut self, body: &[u8]) -> Result<()> {
        if self.leaf.is_some() {
            return Err(QuicError::Protocol("duplicate Certificate".into()));
        }
        let mut pos = 0usize;
        // certificate_request_context
        let ctx_len = body
            .get(pos)
            .copied()
            .ok_or_else(|| QuicError::Protocol("truncated Certificate".into()))?
            as usize;
        pos += 1;
        if ctx_len != 0 {
            return Err(QuicError::Protocol(
                "server certificate context must be empty".into(),
            ));
        }
        pos += ctx_len;
        // certificate_list
        if body.len() - pos < 3 {
            return Err(QuicError::Protocol("truncated Certificate".into()));
        }
        let list_len =
            ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
        pos += 3;
        if body.len() - pos != list_len {
            return Err(QuicError::Protocol(
                "invalid Certificate list length".into(),
            ));
        }
        let list_end = pos + list_len;
        let mut chain: Vec<Vec<u8>> = Vec::new();
        while pos < list_end {
            if list_end - pos < 3 {
                return Err(QuicError::Protocol("truncated certificate entry".into()));
            }
            let cert_len = ((body[pos] as usize) << 16)
                | ((body[pos + 1] as usize) << 8)
                | body[pos + 2] as usize;
            pos += 3;
            if cert_len == 0 || list_end - pos < cert_len || chain.len() >= 16 {
                return Err(QuicError::Protocol("truncated certificate data".into()));
            }
            chain.push(body[pos..pos + cert_len].to_vec());
            pos += cert_len;
            // certificate extensions (2-byte length)
            if list_end - pos < 2 {
                return Err(QuicError::Protocol(
                    "truncated certificate extensions".into(),
                ));
            }
            let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if list_end - pos < ext_len {
                return Err(QuicError::Protocol(
                    "truncated certificate extensions".into(),
                ));
            }
            pos += ext_len;
        }
        if chain.is_empty() {
            return Err(QuicError::Protocol("empty certificate chain".into()));
        }

        let leaf = x509::parse_certificate(&chain[0])
            .map_err(|e| QuicError::Certificate(e.to_string()))?;

        // JLS authenticates the server key share in ServerHello. The suite is
        // installed only after that check. CertificateVerify and Finished still apply.
        if self.hello_auth.is_some() && self.suite.is_none() {
            return Err(QuicError::Tls("missing authenticated ServerHello".into()));
        }
        if self.hello_auth.is_none() && !self.skip_cert_verify {
            crate::protocol::tls13::server_cert::verify(
                &self.roots,
                &self.server_name,
                self.now,
                &leaf,
                &chain,
            )
            .map_err(|e| QuicError::Certificate(e.to_string()))?;
        }

        self.leaf = Some(leaf);
        Ok(())
    }

    fn on_certificate_verify(&mut self, body: &[u8]) -> Result<()> {
        if self.cert_verify_done {
            return Err(QuicError::Protocol("duplicate CertificateVerify".into()));
        }
        let leaf = self
            .leaf
            .as_ref()
            .ok_or_else(|| QuicError::Protocol("CertificateVerify before Certificate".into()))?;
        if body.len() < 4 {
            return Err(QuicError::Protocol("truncated CertificateVerify".into()));
        }
        let scheme = u16::from_be_bytes([body[0], body[1]]);
        let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        if body.len() != 4 + sig_len {
            return Err(QuicError::Protocol(
                "truncated CertificateVerify signature".into(),
            ));
        }
        let signature = &body[4..4 + sig_len];

        // Content to be signed: Transcript-Hash(..., Certificate) behind the
        // RFC 8446 §4.4.3 context string.
        let content = cert_verify_content(&self.transcript_hash(), false);

        let ok = verify_signature(&leaf.spki, scheme, &content, signature);
        if !ok {
            return Err(QuicError::Certificate(
                "CertificateVerify signature verification failed".into(),
            ));
        }
        self.cert_verify_done = true;
        Ok(())
    }

    fn on_server_finished(&mut self, body: &[u8], before_finished: &[u8]) -> Result<()> {
        if self.server_finished {
            return Err(QuicError::Protocol("duplicate Finished".into()));
        }
        // A server that presents a certificate must prove possession of the
        // private key; Finished alone only proves knowledge of the ECDHE
        // secret, which a MITM terminating the handshake also has.
        if self.leaf.is_none() {
            return Err(QuicError::Certificate(
                "server did not send a Certificate message".into(),
            ));
        }
        if !self.cert_verify_done {
            return Err(QuicError::Certificate(
                "server sent a Certificate without CertificateVerify".into(),
            ));
        }
        let hash_len = self.suite.map(suite_hash_len).unwrap_or(32);
        if body.len() != hash_len {
            return Err(QuicError::Protocol("invalid Finished length".into()));
        }

        // finished_key = HKDF-Expand-Label(server_hs_secret, "finished", "")
        let server_finished_key = {
            let mut digest = self.suite_digest();
            hmac::expand_label(
                digest.as_mut(),
                &self.server_hs_secret,
                b"finished",
                &[],
                hash_len,
            )
        };
        let expected = hmac::hmac(
            self.suite_digest().as_mut(),
            &server_finished_key,
            before_finished,
        );
        if !ct_eq(&expected, body) {
            return Err(QuicError::Protocol(
                "server Finished verification failed".into(),
            ));
        }
        // Master secret + application traffic secrets (RFC 8446 §7.1):
        // Master = Extract(Derive-Secret(Handshake Secret, "derived", ""), 0).
        let hash_len = self.suite.map(suite_hash_len).unwrap_or(32);
        let empty_hash = {
            let mut d = self.suite_digest();
            d.finalize()
        };
        let derived =
            self.derive_secret_from(&self.handshake_secret, b"derived", &empty_hash, hash_len);
        let master = hmac::extract(self.suite_digest().as_mut(), &derived, &vec![0u8; hash_len]);

        // Transcript up to and including the server Finished.
        let up_to_fin = self.transcript_hash();
        #[cfg(feature = "tuic")]
        {
            self.exporter_master =
                self.derive_secret_from(&master, b"exp master", &up_to_fin, hash_len);
        }
        let client_app = self.derive_secret_from(&master, b"c ap traffic", &up_to_fin, hash_len);
        let server_app = self.derive_secret_from(&master, b"s ap traffic", &up_to_fin, hash_len);
        let suite = self
            .suite
            .ok_or_else(|| QuicError::Protocol("missing QUIC cipher suite".into()))?;
        self.app_write = Some(PacketKey::from_secret(suite, &client_app)?);
        self.app_read = Some(PacketKey::from_secret(suite, &server_app)?);

        // Client Finished.
        let client_finished_key = {
            let mut digest = self.suite_digest();
            hmac::expand_label(
                digest.as_mut(),
                &self.client_hs_secret,
                b"finished",
                &[],
                hash_len,
            )
        };
        let verify_data = hmac::hmac(
            self.suite_digest().as_mut(),
            &client_finished_key,
            &self.transcript_hash(),
        );
        let msg = hs_message(HS_FINISHED, &verify_data);
        self.crypto_pending.extend_from_slice(&msg);
        self.client_priv.fill(0);
        self.client_hs_secret.fill(0);
        self.server_hs_secret.fill(0);
        self.handshake_secret.fill(0);
        self.roots = RootStore::new();
        self.server_finished = true;
        Ok(())
    }

    /// RFC 8446 §7.5, bound to this verified handshake. TUIC v5 uses the
    /// raw UUID as the label and the password as the context.
    #[cfg(feature = "tuic")]
    pub(super) fn export_tuic_token(&self, uuid: &[u8; 16], password: &[u8]) -> Result<Vec<u8>> {
        if !self.is_complete() || self.exporter_master.is_empty() {
            return Err(QuicError::Closed);
        }
        let mut digest = self.suite_digest();
        let empty = digest.finalize();
        let secret = self.derive_secret_from(&self.exporter_master, uuid, &empty, empty.len());
        let mut context = self.suite_digest();
        context.update(password);
        Ok(self.derive_secret_from(&secret, b"exporter", &context.finalize(), 32))
    }
}

/// Seed a ChaChaRng from 32 random bytes (first 32 used; 12-byte nonce in
/// bytes 32..44).
fn seed_from(bytes: &[u8]) -> [u8; 44] {
    let mut seed = [0u8; 44];
    seed[..32].copy_from_slice(&bytes[..32]);
    // nonce: bytes 32..44
    seed[32..].copy_from_slice(&bytes[32..44]);
    seed
}

fn rand32(rng: &mut rng::ChaChaRng) -> [u8; 32] {
    let mut out = [0u8; 32];
    rng.fill(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::quic::ClientConfig;

    #[test]
    fn quic_rejects_a_trusted_client_auth_only_certificate() {
        let mut roots = RootStore::new();
        roots.add_der(include_bytes!("../tls13/testdata/client_auth_ca.der").to_vec());
        let mut config = ClientConfig::new("127.0.0.1:443".parse().unwrap(), "localhost".into());
        config.alpn = vec!["h3".into()];
        let now = crate::protocol::tls13::server_cert::CLIENT_AUTH_FIXTURE_TIME;
        let mut client = Tls13Client::new(
            &config,
            roots,
            now,
            &TransportParameters::default(),
            &[0; 8],
            None,
        )
        .unwrap();
        let cert = include_bytes!("../tls13/testdata/client_auth_cert.der");
        let mut body = vec![0];
        body.extend_from_slice(&((cert.len() + 5) as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(cert);
        body.extend_from_slice(&[0, 0]);
        assert!(
            matches!(client.on_certificate(&body), Err(QuicError::Certificate(message)) if message.contains("extended key usage"))
        );
    }
}
