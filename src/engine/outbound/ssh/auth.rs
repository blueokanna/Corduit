//! Pinned Ed25519 host identities and RFC 4252 user authentication.
use super::packet::{Fields, invalid, string};
use crate::crypto::codec::base64_decode;
use crate::engine::error::{Error, Result};
use ring::digest::{SHA256, digest};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::io;

pub(super) const ED25519: &[u8] = b"ssh-ed25519";

pub(super) fn public_key(blob: &[u8]) -> io::Result<&[u8]> {
    let mut fields = Fields(blob);
    let algorithm = fields.string()?;
    let key = fields.string()?;
    fields.end()?;
    if algorithm != ED25519 || key.len() != 32 {
        return Err(invalid("Expected an SSH Ed25519 public key"));
    }
    Ok(key)
}

pub(super) fn parse_pin(text: &str) -> Result<[u8; 32]> {
    let bad = || {
        Error::config(
            "SSH host-key must be an OpenSSH SHA256 fingerprint or ssh-ed25519 public key",
        )
    };
    if text.len() > 4096 || text.trim().contains(['\r', '\n', '\0']) {
        return Err(bad());
    }
    if let Some(pin) = text.trim().strip_prefix("SHA256:") {
        return base64_decode(pin)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(bad);
    }
    let mut words = text.split_ascii_whitespace();
    if words.next() != Some("ssh-ed25519") {
        return Err(bad());
    }
    let blob = words.next().and_then(base64_decode).ok_or_else(bad)?;
    public_key(&blob).map_err(|_| bad())?;
    Ok(digest(&SHA256, &blob).as_ref().try_into().unwrap())
}

pub(super) enum Credential {
    Password(String),
    Key(Box<Ed25519KeyPair>),
}

impl Credential {
    pub fn parse(password: Option<&str>, key: Option<&str>) -> Result<Self> {
        match (password, key) {
            (Some(p), None) if (1..=4096).contains(&p.len()) && !p.contains('\0') => {
                Ok(Self::Password(p.into()))
            }
            (None, Some(pem)) => parse_key(pem)
                .map(|key| Self::Key(Box::new(key)))
                .map_err(|_| {
                    Error::config(
                        "SSH private-key must be an inline unencrypted OpenSSH Ed25519 key",
                    )
                }),
            _ => Err(Error::config(
                "SSH requires exactly one private-key or password (1..=4096 bytes, no NUL)",
            )),
        }
    }

    pub fn request(&self, username: &str, session_id: &[u8]) -> Vec<u8> {
        let mut request = vec![50];
        string(&mut request, username.as_bytes());
        string(&mut request, b"ssh-connection");
        match self {
            Self::Password(password) => {
                string(&mut request, b"password");
                request.push(0);
                string(&mut request, password.as_bytes());
            }
            Self::Key(key) => {
                string(&mut request, b"publickey");
                request.push(1);
                string(&mut request, ED25519);
                let mut blob = Vec::new();
                string(&mut blob, ED25519);
                string(&mut blob, key.public_key().as_ref());
                string(&mut request, &blob);
                let mut signed = Vec::new();
                string(&mut signed, session_id);
                signed.extend_from_slice(&request);
                let mut signature = Vec::new();
                string(&mut signature, ED25519);
                string(&mut signature, key.sign(&signed).as_ref());
                string(&mut request, &signature);
            }
        }
        request
    }
}

fn parse_key(pem: &str) -> io::Result<Ed25519KeyPair> {
    let bad = || invalid("Invalid SSH private key");
    if pem.len() > 16384 {
        return Err(bad());
    }
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")
        .and_then(|s| s.strip_suffix("-----END OPENSSH PRIVATE KEY-----"))
        .ok_or_else(bad)?;
    let decoded =
        base64_decode(&body.split_ascii_whitespace().collect::<String>()).ok_or_else(bad)?;
    let mut outer = Fields(decoded.strip_prefix(b"openssh-key-v1\0").ok_or_else(bad)?);
    if outer.string()? != b"none"
        || outer.string()? != b"none"
        || !outer.string()?.is_empty()
        || outer.uint()? != 1
    {
        return Err(bad());
    }
    let public = public_key(outer.string()?)?;
    let mut inner = Fields(outer.string()?);
    outer.end()?;
    if !inner.0.len().is_multiple_of(8)
        || inner.uint()? != inner.uint()?
        || inner.string()? != ED25519
        || inner.string()? != public
    {
        return Err(bad());
    }
    let pair = inner.string()?;
    let _comment = inner.string()?;
    if pair.len() != 64
        || &pair[32..] != public
        || inner.0.len() > 8
        || !inner.0.iter().copied().eq((1..).take(inner.0.len()))
    {
        return Err(bad());
    }
    Ed25519KeyPair::from_seed_and_public_key(&pair[..32], public).map_err(|_| bad())
}
