//! Tailscale key encodings and Curve25519 key helpers.
//!
//! Tailscale serializes 32-byte Curve25519 keys as typed lowercase hex:
//! machine (`mkey:`), node (`nodekey:`), disco (`discokey:`) public keys and
//! `privkey:` for private keys. On the wire (JSON) the typed form is used;
//! configuration also accepts raw hex or standard base64.

use alloc::string::String;

use crate::crypto::codec::{base64_decode, hex_decode, hex_encode};
use crate::crypto::dh::{public_key, x25519};
use crate::protocol::ProtocolError;
use crate::protocol::random::EntropySource;

/// Capability / control protocol version advertised in ts2021.
///
/// Matches tailscale.com/tailcfg.CurrentCapabilityVersion at the time of
/// implementation. The value is mixed into the Noise handshake prologue.
pub const CAPABILITY_VERSION: u16 = 154;

/// Clamp a 32-byte Curve25519 scalar the way Tailscale's key constructors do.
pub fn clamp(mut key: [u8; 32]) -> [u8; 32] {
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    key
}

/// Generate a fresh clamped Curve25519 private key.
pub fn generate_private_key() -> Result<[u8; 32], ProtocolError> {
    let mut key = [0u8; 32];
    crate::protocol::random::fill(&mut key)?;
    Ok(clamp(key))
}

/// Generate a fresh private key with caller-provided board entropy.
pub fn generate_private_key_with<R: EntropySource>(
    random: &mut R,
) -> Result<[u8; 32], ProtocolError> {
    let mut key = [0u8; 32];
    random.fill_bytes(&mut key)?;
    Ok(clamp(key))
}

/// Derive the public key for a private key.
pub fn public_from_private(private: &[u8; 32]) -> [u8; 32] {
    public_key(private)
}

/// X25519 shared secret, rejecting the all-zero low-order output.
pub fn shared_secret(private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
    let shared = x25519(private, public);
    if shared.iter().all(|&b| b == 0) {
        return Err(ProtocolError::Crypto("X25519 low-order public key".into()));
    }
    Ok(shared)
}

fn strip_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .strip_prefix(prefix)
        .or_else(|| value.strip_prefix(&prefix.to_ascii_uppercase()))
}

fn decode_32(value: &str) -> Result<[u8; 32], ProtocolError> {
    let value = value.trim();
    let raw = if let Some(hex) = strip_prefix(value, "mkey:")
        .or_else(|| strip_prefix(value, "nodekey:"))
        .or_else(|| strip_prefix(value, "discokey:"))
        .or_else(|| strip_prefix(value, "privkey:"))
    {
        hex_decode(hex.as_bytes())
            .map_err(|_| ProtocolError::Protocol("invalid Tailscale key hex".into()))?
    } else if let Ok(hex) = hex_decode(value.as_bytes()) {
        hex
    } else {
        base64_decode(value).ok_or(ProtocolError::Protocol("invalid Tailscale key".into()))?
    };
    raw.try_into()
        .map_err(|_| ProtocolError::Protocol("Tailscale key must be 32 bytes".into()))
}

/// Parse a machine (`mkey:`), node (`nodekey:`) or disco (`discokey:`) public key.
pub fn parse_public_key(value: &str) -> Result<[u8; 32], ProtocolError> {
    decode_32(value)
}

/// Parse a private key (`privkey:`, raw hex or base64).
pub fn parse_private_key(value: &str) -> Result<[u8; 32], ProtocolError> {
    let key = decode_32(value)?;
    if key.iter().all(|&b| b == 0) {
        return Err(ProtocolError::Protocol(
            "Tailscale private key is zero".into(),
        ));
    }
    Ok(key)
}

/// Format a machine public key for the control plane (`mkey:<hex>`).
pub fn format_machine_public(key: &[u8; 32]) -> String {
    format!("mkey:{}", hex_encode(key))
}

/// Format a node public key for JSON requests (`nodekey:<hex>`).
pub fn format_node_public(key: &[u8; 32]) -> String {
    format!("nodekey:{}", hex_encode(key))
}

/// Format a disco public key for JSON requests (`discokey:<hex>`).
pub fn format_disco_public(key: &[u8; 32]) -> String {
    format!("discokey:{}", hex_encode(key))
}

/// Format a private key for persistent state (`privkey:<hex>`).
pub fn format_private(key: &[u8; 32]) -> String {
    format!("privkey:{}", hex_encode(key))
}

/// Parse an address:port string from a MapResponse endpoint.
pub fn parse_endpoint(value: &str) -> Option<core::net::SocketAddr> {
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_keys_roundtrip() {
        let key = [0x11u8; 32];
        assert_eq!(parse_public_key(&format_machine_public(&key)).unwrap(), key);
        assert_eq!(parse_public_key(&format_node_public(&key)).unwrap(), key);
        assert_eq!(parse_public_key(&format_disco_public(&key)).unwrap(), key);
        assert_eq!(parse_private_key(&format_private(&key)).unwrap(), key);
        assert_eq!(parse_private_key(&hex_encode(&key)).unwrap(), key);
        let b64 = courierust::courierust_crypto::base64::encode(&key);
        assert_eq!(parse_private_key(&b64).unwrap(), key);
    }

    #[test]
    fn public_key_matches_rfc7748_basepoint() {
        // RFC 7748 section 6.1 Alice private key.
        let alice = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let expected = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        assert_eq!(public_from_private(&alice), expected);
    }
}
