use crate::common::roots::system_root_store;
use crate::crypto::util::zeroize;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use courierust::courierust_tls::{
    ClientConfig, Identity, RootStore, TlsConnector, TlsVersion, x509,
};
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const MIN_MTU: usize = 576;
pub(super) const MAX_MTU: usize = 1500;
const MAX_PEM: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Proto {
    Tcp,
    Udp,
}

pub(super) struct Options {
    pub server: String,
    pub port: u16,
    pub proto: Proto,
    pub sni: String,
    pub mtu: usize,
    pub credentials: Option<(String, Vec<u8>)>,
    pub protection: Option<std::sync::Arc<super::protection::Keys>>,
    roots: Option<RootStore>,
    identity: Option<Identity>,
}

impl Drop for Options {
    fn drop(&mut self) {
        if let Some((_, password)) = &mut self.credentials {
            zeroize(password);
        }
    }
}

pub(super) fn pem(value: &str) -> Result<String> {
    if value.len() > MAX_PEM {
        return Err(Error::config("OpenVPN PEM too large"));
    }
    if value.contains("-----BEGIN ") {
        return Ok(value.to_owned());
    }
    let mut text = String::new();
    std::fs::File::open(value)
        .and_then(|file| file.take(MAX_PEM as u64 + 1).read_to_string(&mut text))
        .map_err(|e| Error::config(format!("OpenVPN cannot read PEM file: {e}")))?;
    if text.len() > MAX_PEM {
        return Err(Error::config("OpenVPN PEM file too large"));
    }
    Ok(text)
}

impl Options {
    pub(super) fn parse(config: &OutboundConfig) -> Result<Self> {
        let text = |name: &str| {
            config
                .options
                .get(name)
                .map(|v| {
                    v.as_str()
                        .filter(|s| !s.is_empty() && !s.contains('\0'))
                        .ok_or_else(|| Error::config(format!("Invalid OpenVPN {name}")))
                })
                .transpose()
        };
        let valid_name = |s: &str| {
            !s.is_empty()
                && s.len() <= 253
                && !s.contains(char::is_control)
                && !s.contains(char::is_whitespace)
        };
        let server = config
            .server
            .as_deref()
            .filter(|s| valid_name(s))
            .ok_or_else(|| Error::config("Invalid OpenVPN server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid OpenVPN port"))?;
        let sni = text("sni")?.unwrap_or(server);
        if !valid_name(sni) || sni.contains('*') {
            return Err(Error::config("Invalid OpenVPN server certificate name"));
        }
        if config
            .options
            .get("skip-cert-verify")
            .is_some_and(|v| v.as_bool() != Some(false))
        {
            return Err(Error::config("OpenVPN requires certificate verification"));
        }
        let proto = match text("proto")?.unwrap_or("tcp") {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => return Err(Error::config("OpenVPN proto must be tcp or udp")),
        };
        let mtu = match config.options.get("mtu") {
            None => 1400,
            Some(value) => value
                .as_u64()
                .or_else(|| value.as_str()?.parse().ok())
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| (MIN_MTU..=MAX_MTU).contains(n))
                .ok_or_else(|| Error::config("OpenVPN mtu must be 576..=1500"))?,
        };
        let credentials = match (text("username")?, text("password")?) {
            (None, None) => None,
            (Some(user), Some(pass))
                if user.len() <= 127
                    && pass.len() <= 127
                    && !user.contains(char::is_control)
                    && !pass.contains(char::is_control) =>
            {
                Some((user.to_owned(), pass.as_bytes().to_vec()))
            }
            _ => {
                return Err(Error::config(
                    "OpenVPN needs paired username and password of 1..=127 bytes each",
                ));
            }
        };
        let identity = match (text("client-cert")?, text("client-key")?) {
            (None, None) => None,
            (Some(cert), Some(key)) => {
                let cert = pem(cert)?;
                let key = pem(key)?;
                let identity = Identity::from_pem(&cert, &key);
                zeroize(&mut key.into_bytes());
                Some(identity.map_err(|_| {
                    Error::config("Invalid or mismatched OpenVPN client certificate and key")
                })?)
            }
            _ => {
                return Err(Error::config(
                    "OpenVPN client-cert and client-key must be paired",
                ));
            }
        };
        if credentials.is_none() && identity.is_none() {
            return Err(Error::config("OpenVPN requires client authentication"));
        }
        let roots = if let Some(value) = text("ca-cert")? {
            let certs = x509::parse_pem_certificates(&pem(value)?)
                .map_err(|_| Error::config("Invalid OpenVPN ca-cert PEM"))?;
            if certs.is_empty() {
                return Err(Error::config("Empty OpenVPN ca-cert"));
            }
            let mut store = RootStore::new();
            for cert in certs {
                x509::parse_certificate(&cert)
                    .map_err(|_| Error::config("Invalid OpenVPN CA certificate"))?;
                store.add_der(cert);
            }
            Some(store)
        } else {
            None
        };
        Ok(Self {
            server: server.to_owned(),
            port,
            proto,
            sni: sni.to_owned(),
            mtu,
            credentials,
            protection: super::protection::Keys::parse(config)?,
            roots,
            identity,
        })
    }

    pub(super) fn connector(&self) -> Result<TlsConnector> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::network("Invalid system clock for OpenVPN TLS"))?
            .as_secs() as i64;
        let roots = self
            .roots
            .clone()
            .unwrap_or_else(|| system_root_store().clone());
        if roots.is_empty() {
            return Err(Error::config("OpenVPN requires a trusted CA"));
        }
        Ok(TlsConnector::new(ClientConfig {
            roots,
            verify: true,
            alpn: Vec::new(),
            now,
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            identity: self.identity.clone(),
            profile: None,
        }))
    }
}
