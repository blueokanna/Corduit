//! REALITY handshake glue: config parsing, the `ClientHello` hook that seals
//! the session id, and the server authentication that replaces the CA chain.

use super::wire::{
    MAX_SHORT_ID_LEN, SessionMeta, client_shared_secret, derive_auth_key, seal_session_id,
    verify_ephemeral_certificate,
};
use super::{RealityError, Result as RealityResult, client_version};
use crate::common::stream::BoxStream;
use crate::protocol::tls13::client::{
    ClientHelloDraft, ClientHelloHook, ServerAuth, Tls13ClientConfig, connect as tls13_connect,
};
use crate::protocol::tls13::fingerprint::Fingerprint;
use crate::protocol::tls13::{Result as Tls13Result, Tls13Error};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use courierust::courierust_tls::x509::Certificate;
use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Timeout for the TLS handshake (a REALITY server answers quickly, but a
/// decoy site may be slower).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Read timeout used by the relay after the handshake (mirrors the engine's
/// TLS connector so a blocked reader cannot starve the writer).
const RELAY_READ_TIMEOUT: Duration = Duration::from_millis(1000);
/// Write timeout for the handshake and the relay.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// REALITY client settings, parsed and validated from an outbound's options.
#[derive(Debug, Clone)]
pub struct RealityClientOptions {
    /// The server's static X25519 public key (`public-key`, also spelled
    /// `password` in the reference config).
    pub public_key: [u8; 32],
    /// Short id (`short-id`), hex decoded, at most 8 bytes.
    pub short_id: Vec<u8>,
    /// Decoy SNI (`server-name` / `sni`); must be one of the server's
    /// configured `serverNames`.
    pub server_name: String,
    /// `ClientHello` shape (`fingerprint`), `chrome` by default.
    pub fingerprint: Fingerprint,
    /// `spider-x`: accepted for config compatibility; crawling is not
    /// implemented (a fallback is reported as an error instead).
    pub spider_x: Option<String>,
}

impl RealityClientOptions {
    /// Ordinary streams and Vision's record reader share the same TLS authentication.
    pub(crate) fn tls_config(&self, alpn: Vec<String>, now: i64) -> Tls13ClientConfig {
        let auth_key = AuthKeySlot::default();
        let hook = RealityHook {
            server_public: self.public_key,
            short_id: self.short_id.clone(),
            auth_key: auth_key.clone(),
            timestamp: now as u32,
        };
        Tls13ClientConfig {
            server_name: self.server_name.clone(),
            alpn,
            fingerprint: self.fingerprint.clone(),
            now,
            verify: false,
            auth: Some(Box::new(RealityAuth { auth_key })),
            hello_hook: Some(Box::new(hook)),
            ..Default::default()
        }
    }

    /// Parse the REALITY fields out of an outbound's `options` map.
    ///
    /// Every missing or malformed field is an error naming the field; no
    /// default silently weakens authentication. `default_server_name` is used
    /// when the options do not carry a decoy name (the outbound's `sni`).
    pub fn from_options(
        options: &HashMap<String, nextjson::Value>,
        default_server_name: &str,
    ) -> RealityResult<Self> {
        let public_key_str = options
            .get("public-key")
            .or_else(|| options.get("public_key"))
            .or_else(|| options.get("password"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RealityError::Config("missing 'public-key' (the server's X25519 public key)".into())
            })?;
        let public_key = decode_public_key(public_key_str)?;

        let short_id = match options.get("short-id").or_else(|| options.get("short_id")) {
            Some(v) => {
                let hex = v
                    .as_str()
                    .ok_or_else(|| RealityError::Config("'short-id' must be a string".into()))?;
                let bytes = crate::crypto::codec::hex_decode(hex.as_bytes()).map_err(|e| {
                    RealityError::Config(alloc::format!("'short-id' is not valid hex: {e:?}"))
                })?;
                if bytes.len() > MAX_SHORT_ID_LEN {
                    return Err(RealityError::Config(alloc::format!(
                        "'short-id' decodes to {} bytes; the limit is {MAX_SHORT_ID_LEN}",
                        bytes.len()
                    )));
                }
                bytes
            }
            None => Vec::new(),
        };

        let server_name = options
            .get("server-name")
            .or_else(|| options.get("server_name"))
            .or_else(|| options.get("sni"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let fallback = default_server_name.trim();
                (!fallback.is_empty()).then(|| fallback.to_string())
            })
            .ok_or_else(|| {
                RealityError::Config(
                    "missing 'server-name' (the decoy SNI the server offers)".into(),
                )
            })?;

        let fingerprint = match options.get("fingerprint").and_then(|v| v.as_str()) {
            Some(name) if !name.trim().is_empty() => {
                Fingerprint::parse(name).map_err(|e| RealityError::Config(e.to_string()))?
            }
            _ => Fingerprint::Chrome,
        };

        // Configured but not implemented: fail closed instead of ignoring.
        if let Some(mldsa) = options
            .get("mldsa65-verify")
            .or_else(|| options.get("mldsa65_verify"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            return Err(RealityError::Unsupported(alloc::format!(
                "'mldsa65-verify' is set ({} bytes) but ML-DSA-65 verification is not implemented",
                mldsa.len()
            )));
        }

        let spider_x = options
            .get("spider-x")
            .or_else(|| options.get("spider_x"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        Ok(Self {
            public_key,
            short_id,
            server_name,
            fingerprint,
            spider_x,
        })
    }
}

fn decode_public_key(text: &str) -> RealityResult<[u8; 32]> {
    let trimmed = text.trim();
    // REALITY exports unpadded base64url. Also accept standard base64 and hex.
    let bytes = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        crate::crypto::codec::hex_decode(trimmed.as_bytes())
            .map_err(|e| RealityError::Config(alloc::format!("'public-key' hex: {e:?}")))?
    } else {
        if !matches!(trimmed.len(), 43 | 44)
            || (trimmed.contains(['-', '_']) && trimmed.contains(['+', '/']))
        {
            return Err(RealityError::Config("invalid 'public-key' encoding".into()));
        }
        crate::crypto::codec::base64url_decode(trimmed)
            .ok_or_else(|| RealityError::Config("'public-key' is not valid base64".into()))?
    };
    if bytes.len() != 32 {
        return Err(RealityError::Config(alloc::format!(
            "'public-key' must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Shared slot between the `ClientHello` hook (which computes the auth key)
/// and the server authentication (which checks the proof).
type AuthKeySlot = Arc<OnceLock<[u8; 32]>>;

struct RealityHook {
    timestamp: u32,
    server_public: [u8; 32],
    short_id: Vec<u8>,
    auth_key: AuthKeySlot,
}

impl ClientHelloHook for RealityHook {
    fn on_client_hello(&mut self, draft: &mut ClientHelloDraft<'_>) -> Tls13Result<()> {
        let shared = client_shared_secret(draft.key_share_private, &self.server_public);
        if shared == [0; 32] {
            return Err(Tls13Error::InvalidConfig(
                "Invalid REALITY public key".into(),
            ));
        }
        let auth_key = derive_auth_key(&shared, draft.random);
        let meta = SessionMeta {
            version: client_version(),
            timestamp: self.timestamp,
            short_id_len: self.short_id.len() as u8,
        };
        seal_session_id(&auth_key, draft.random, draft.raw, &meta, &self.short_id)
            .map_err(Tls13Error::from)?;
        self.auth_key
            .set(auth_key)
            .map_err(|_| Tls13Error::Protocol("Repeated REALITY ClientHello".into()))
    }
}

struct RealityAuth {
    auth_key: AuthKeySlot,
}

impl ServerAuth for RealityAuth {
    fn required_signature_scheme(&self) -> Option<u16> {
        Some(crate::protocol::tls13::codec::SIG_ED25519)
    }

    fn verify_certificate(
        &mut self,
        _leaf_der: &[u8],
        leaf: &Certificate,
        _chain: &[Vec<u8>],
    ) -> Tls13Result<()> {
        let auth_key = self.auth_key.get().ok_or_else(|| {
            Tls13Error::Certificate(
                "REALITY: certificate received before the session id was sealed".into(),
            )
        })?;
        if verify_ephemeral_certificate(auth_key, &leaf.spki.key, &leaf.signature) {
            return Ok(());
        }
        Err(Tls13Error::Certificate(
            "REALITY authentication failed: missing or invalid ephemeral certificate proof".into(),
        ))
    }
}

/// Perform a REALITY handshake over `stream` and return the relay stream.
///
/// `alpn` is what the tunnel negotiates with the server (the decoy site's
/// protocols are what the reference offers, so `h2` + `http/1.1` are the
/// defaults).
pub fn connect(
    stream: TcpStream,
    options: RealityClientOptions,
    alpn: Vec<String>,
) -> RealityResult<BoxStream> {
    connect_shared(
        crate::common::shared_socket::SharedTcpStream::new(stream),
        options,
        alpn,
    )
}

pub(crate) fn connect_shared(
    socket: crate::common::shared_socket::SharedTcpStream,
    options: RealityClientOptions,
    alpn: Vec<String>,
) -> RealityResult<BoxStream> {
    let _ = &options.spider_x; // parsed for compatibility; see the module docs

    let stream = socket.socket();
    let _ = stream.set_nodelay(true);
    let wire = |error: std::io::Error| RealityError::Wire(error.to_string());
    let read = stream
        .read_timeout()
        .map_err(wire)?
        .unwrap_or(HANDSHAKE_TIMEOUT)
        .min(HANDSHAKE_TIMEOUT);
    let write = stream
        .write_timeout()
        .map_err(wire)?
        .unwrap_or(WRITE_TIMEOUT)
        .min(WRITE_TIMEOUT);
    stream.set_read_timeout(Some(read)).map_err(wire)?;
    stream.set_write_timeout(Some(write)).map_err(wire)?;

    let reader = socket.clone();
    let writer = socket.clone();
    let control = socket.clone();
    let hook_socket = socket.clone();
    let shutdown_hook = Some(
        Arc::new(move |how: std::net::Shutdown| hook_socket.shutdown(how))
            as Arc<dyn Fn(std::net::Shutdown) -> std::io::Result<()> + Send + Sync>,
    );

    let config = Tls13ClientConfig {
        shutdown_hook,
        ..options.tls_config(alpn, unix_now_i64())
    };

    let end = std::time::Instant::now() + read;
    let deadline = crate::common::stream::handshake::socket_deadline(&stream, end).map_err(wire)?;
    let handshake = tls13_connect(reader, writer, config);
    drop(deadline);
    crate::common::stream::handshake::left(end).map_err(wire)?;
    let tls = handshake.map_err(|e| match e {
        Tls13Error::Certificate(m) => RealityError::Fallback(m),
        other => RealityError::Wire(other.to_string()),
    })?;

    control
        .set_read_timeout(Some(RELAY_READ_TIMEOUT.min(read)))
        .map_err(wire)?;

    Ok(Box::new(tls.with_socket(control)) as BoxStream)
}

fn unix_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_encodings_are_exact_and_do_not_mix_alphabets() {
        let key = [0xfb; 32];
        let standard = courierust::courierust_crypto::base64::encode(&key);
        let url = standard
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        for text in [&standard, &url, &crate::crypto::codec::hex_encode(&key)] {
            assert_eq!(decode_public_key(text).unwrap(), key);
        }
        for invalid in [
            url.replacen('-', "+", 1),
            url[1..].to_owned(),
            format!("{standard}="),
            "00".repeat(31),
        ] {
            assert!(decode_public_key(&invalid).is_err());
        }
    }
}
