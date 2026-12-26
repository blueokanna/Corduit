use crate::crypto::util::zeroize;
use crate::engine::config::{OutboundConfig, OutboundType, validate_node_options};
use crate::engine::error::{Error, Result};
use courierust::courierust_tls::{Identity, RootStore, crypto::ecdsa::Curve, x509};
use std::io::Read;
use std::sync::Arc;

pub(in crate::engine) const MIN_MTU: usize = 576;
pub(in crate::engine) const MAX_MTU: usize = 1500;
const MAX_PEM: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) enum Proto {
    Tcp,
    Udp,
}

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub proto: Proto,
    pub sni: String,
    pub mtu: usize,
    pub credentials: Option<(String, Vec<u8>)>,
    pub protection: Option<Arc<Keys>>,
    pub roots: Option<RootStore>,
    pub identity: Option<ClientIdentity>,
}

pub(in crate::engine) struct ClientIdentity {
    pub certificate: Identity,
    pub curve: Option<Curve>,
}

impl Drop for Options {
    fn drop(&mut self) {
        if let Some((_, password)) = &mut self.credentials {
            zeroize(password);
        }
    }
}

fn pem(value: &str) -> Result<String> {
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
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        if config.outbound_type != OutboundType::OpenVpn {
            return Err(Error::config("Expected an OpenVPN outbound"));
        }
        validate_node_options(config, &config.tag)?;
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
            Some(value) => crate::common::json_map::exact_u64(value)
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
                let certificate = identity.map_err(|_| {
                    Error::config("Invalid or mismatched OpenVPN client certificate and key")
                })?;
                let curve = certificate
                    .leaf_certificate()
                    .map_err(|_| Error::config("Invalid OpenVPN client certificate"))?
                    .spki
                    .ec_curve;
                if curve == Some(Curve::P521) {
                    return Err(Error::config(
                        "OpenVPN client certificates support ECDSA P-256 and P-384",
                    ));
                }
                Some(ClientIdentity { certificate, curve })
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
            protection: Keys::parse(config)?,
            roots,
            identity,
        })
    }
}

const BEGIN: &str = "-----BEGIN OpenVPN Static key V1-----";
const END: &str = "-----END OpenVPN Static key V1-----";

#[derive(Clone, Copy, PartialEq)]
pub(in crate::engine) enum Mode {
    AuthSha1,
    AuthSha256,
    AuthSha384,
    AuthSha512,
    Crypt,
}

pub(in crate::engine) struct Keys {
    pub slots: [[u8; 128]; 2],
    pub mode: Mode,
    pub tx: usize,
    pub rx: usize,
}

impl Drop for Keys {
    fn drop(&mut self) {
        zeroize(self.slots.as_flattened_mut());
    }
}

impl Keys {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Option<Arc<Self>>> {
        let opts = &config.options;
        let direction = opts.get("key-direction");
        let digest = opts.get("auth");
        let (value, mode, tx, rx) = match (opts.get("tls-auth"), opts.get("tls-crypt")) {
            (Some(_), Some(_)) => {
                return Err(Error::config(
                    "OpenVPN tls-auth and tls-crypt are mutually exclusive",
                ));
            }
            (None, _) if direction.is_some() || digest.is_some() => {
                return Err(Error::config(
                    "OpenVPN auth and key-direction require tls-auth",
                ));
            }
            (None, None) => return Ok(None),
            (None, Some(value)) => (value, Mode::Crypt, 1, 0),
            (Some(value), None) => {
                use crate::common::json_map::exact_u64;
                let (tx, rx) = match direction {
                    None => (0, 0),
                    Some(v) if exact_u64(v) == Some(0) || v.as_str() == Some("0") => (0, 1),
                    Some(v) if exact_u64(v) == Some(1) || v.as_str() == Some("1") => (1, 0),
                    _ => return Err(Error::config("Invalid OpenVPN key-direction")),
                };
                let mode = match digest
                    .map(|v| v.as_str().unwrap_or_default().to_ascii_uppercase())
                    .as_deref()
                {
                    None | Some("SHA1") => Mode::AuthSha1,
                    Some("SHA256") => Mode::AuthSha256,
                    Some("SHA384") => Mode::AuthSha384,
                    Some("SHA512") => Mode::AuthSha512,
                    _ => return Err(Error::config("Unsupported OpenVPN tls-auth digest")),
                };
                (value, mode, tx, rx)
            }
        };
        let text = value
            .as_str()
            .filter(|v| !v.is_empty() && !v.contains('\0'))
            .ok_or_else(|| Error::config("Invalid OpenVPN control key"))?;
        let text = pem(text)?;
        let mut keys = Arc::new(Self {
            slots: [[0; 128]; 2],
            mode,
            tx,
            rx,
        });
        let result = Arc::get_mut(&mut keys).unwrap().load(&text);
        zeroize(&mut text.into_bytes());
        result?;
        Ok(Some(keys))
    }

    fn load(&mut self, text: &str) -> Result<()> {
        let invalid = || Error::config("Expected one 2048-bit OpenVPN Static key V1");
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        if lines.next() != Some(BEGIN) {
            return Err(invalid());
        }
        let mut dst = self.slots.as_flattened_mut().iter_mut();
        let mut high = None;
        while let Some(line) = lines.next() {
            if line == END {
                if high.is_some() || dst.len() != 0 || lines.next().is_some() {
                    return Err(invalid());
                }
                return Ok(());
            }
            for c in line.chars() {
                let nibble = c.to_digit(16).ok_or_else(invalid)? as u8;
                if let Some(upper) = high.take() {
                    *dst.next().ok_or_else(invalid)? = (upper << 4) | nibble;
                } else {
                    high = Some(nibble);
                }
            }
        }
        Err(invalid())
    }
}
