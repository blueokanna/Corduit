//! Pinned SSH host identities and OpenSSH credential import.
use super::OutboundConfig;
use crate::crypto::codec::base64_decode;
use crate::engine::error::{Error, Result};
use crate::engine::ssh_wire::{ED25519, Fields, invalid, public_key};
use ring::digest::{SHA256, digest};
use ring::signature::Ed25519KeyPair;
use std::io;

pub(in crate::engine) fn parse_pin(text: &str) -> Result<[u8; 32]> {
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

pub(in crate::engine) enum Credential {
    Password(Vec<u8>),
    Key(Box<Ed25519KeyPair>),
}

impl Credential {
    fn parse(password: Option<&str>, key: Option<&str>) -> Result<Self> {
        match (password, key) {
            (Some(p), None) if (1..=4096).contains(&p.len()) && !p.contains('\0') => {
                Ok(Self::Password(p.as_bytes().to_vec()))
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
}

impl Drop for Credential {
    fn drop(&mut self) {
        if let Self::Password(bytes) = self {
            crate::crypto::util::zeroize(bytes);
        }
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
    let encoded = body.split_ascii_whitespace().collect::<String>();
    let decoded = base64_decode(&encoded);
    crate::crypto::util::zeroize(&mut encoded.into_bytes());
    let mut decoded = decoded.ok_or_else(bad)?;
    let result = decode_key(&decoded);
    crate::crypto::util::zeroize(&mut decoded);
    result
}

fn decode_key(decoded: &[u8]) -> io::Result<Ed25519KeyPair> {
    let bad = || invalid("Invalid SSH private key");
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

pub(in crate::engine) fn valid_host(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

pub(in crate::engine) struct SshOptions<'a> {
    pub server: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub pin: [u8; 32],
    pub credential: Credential,
}

impl<'a> SshOptions<'a> {
    pub(in crate::engine) fn parse(config: &'a OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .as_deref()
            .filter(|s| valid_host(s))
            .ok_or_else(|| Error::config("Invalid SSH server"))?;
        let port = config
            .port
            .filter(|&p| p != 0)
            .ok_or_else(|| Error::config("Invalid SSH port"))?;
        let option = |name: &str| {
            config
                .options
                .get(name)
                .map(|value| {
                    value
                        .as_str()
                        .ok_or_else(|| Error::config(format!("SSH {name} must be a string")))
                })
                .transpose()
        };
        let username = option("username")?
            .filter(|s| (1..=255).contains(&s.len()) && !s.contains('\0'))
            .ok_or_else(|| Error::config("SSH username must be 1..=255 bytes without NUL"))?;
        let pin = parse_pin(
            option("host-key")?.ok_or_else(|| Error::config("SSH host-key pin required"))?,
        )?;
        let credential = Credential::parse(option("password")?, option("private-key")?)?;
        if config
            .options
            .get("udp")
            .is_some_and(|v| v.as_bool() != Some(false))
        {
            return Err(Error::config("SSH direct-tcpip does not support UDP"));
        }
        Ok(Self {
            server,
            port,
            username,
            pin,
            credential,
        })
    }
}
