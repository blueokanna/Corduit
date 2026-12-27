use super::{CA_NAMES, option};
use crate::engine::config::chain_options::ikev2_address;
use crate::engine::config::{OutboundConfig, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::protocol::cert::SigningKey;
use crate::protocol::ikev2::message::id_type;
use crate::protocol::ikev2::session::{AuthConfig, ClientAuth};
use std::net::IpAddr;
use std::sync::Arc;

pub(in crate::engine) struct Options {
    pub server: String,
    pub port: u16,
    pub auth: AuthConfig,
    pub local_address: Option<IpAddr>,
    pub mtu: usize,
    pub force_nat_t: bool,
    pub disable_nat_t: bool,
}

fn read_pem_certs(value: &str, field: &str) -> Result<Vec<Vec<u8>>> {
    let text = if value.contains("-----BEGIN") {
        value.to_string()
    } else {
        std::fs::read_to_string(value)
            .map_err(|e| Error::config(format!("IKEv2 {field} '{value}': {e}")))?
    };
    courierust::courierust_tls::x509::parse_pem_certificates(&text)
        .map_err(|e| Error::config(format!("IKEv2 {field}: {e}")))
}

fn read_cert_chain(value: &str, field: &str) -> Result<Vec<Vec<u8>>> {
    if value.contains("-----BEGIN") || !std::path::Path::new(value).exists() {
        return read_pem_certs(value, field);
    }
    let bytes =
        std::fs::read(value).map_err(|e| Error::config(format!("IKEv2 {field} '{value}': {e}")))?;
    if bytes.starts_with(b"-----BEGIN") {
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::config(format!("IKEv2 {field} is not UTF-8 PEM")))?;
        return read_pem_certs(&text, field);
    }
    Ok(vec![bytes])
}

fn read_key(value: &str, field: &str) -> Result<SigningKey> {
    let bytes = if value.contains("-----BEGIN") {
        value.as_bytes().to_vec()
    } else {
        std::fs::read(value).map_err(|e| Error::config(format!("IKEv2 {field} '{value}': {e}")))?
    };
    SigningKey::from_pem_or_der(&bytes).map_err(|e| Error::config(format!("IKEv2 {field}: {e}")))
}

fn parse_local_id(value: &str) -> (u8, Vec<u8>) {
    if let Ok(ip) = value.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip) => (id_type::IPV4_ADDR, ip.octets().to_vec()),
            IpAddr::V6(ip) => (id_type::IPV6_ADDR, ip.octets().to_vec()),
        }
    } else {
        (id_type::FQDN, value.as_bytes().to_vec())
    }
}

impl Options {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        validate_node_options(config, &config.tag)?;
        let server = config
            .server
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("Invalid IKEv2 server"))?;
        let port = config.port.unwrap_or(500);
        if port == 0 {
            return Err(Error::config("Invalid IKEv2 port"));
        }
        let method = option(config, &["auth", "auth-method", "method"])
            .unwrap_or("")
            .to_ascii_lowercase();
        let psk = option(
            config,
            &[
                "psk",
                "preshared-key",
                "pre-shared-key",
                "preSharedKey",
                "shared-secret",
                "secret",
            ],
        );
        let username = option(config, &["username", "user", "eap-username"]);
        let password = option(config, &["password", "eap-password"]);
        let cert = option(
            config,
            &["client-cert", "client-certificate", "certificate", "cert"],
        );
        let key = option(config, &["client-key", "private-key", "privateKey", "key"]);
        let auth_kind = if !method.is_empty() {
            method.as_str()
        } else if cert.is_some() || key.is_some() {
            "cert"
        } else if username.is_some() && password.is_some() {
            "eap"
        } else if psk.is_some() {
            "psk"
        } else {
            return Err(Error::config(
                "IKEv2 requires psk, eap credentials (username/password), or client cert/key",
            ));
        };
        let auth = match auth_kind {
            "psk" | "shared-key" | "shared" => {
                let psk = psk
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .ok_or_else(|| Error::config("IKEv2 PSK authentication requires psk"))?
                    .as_bytes()
                    .to_vec();
                ClientAuth::Psk(psk)
            }
            "cert" | "certificate" | "x509" => {
                let cert_value = cert
                    .ok_or_else(|| Error::config("IKEv2 certificate auth requires client-cert"))?;
                let key_value =
                    key.ok_or_else(|| Error::config("IKEv2 certificate auth requires client-key"))?;
                let chain = read_cert_chain(cert_value, "client-cert")?;
                let signing_key = read_key(key_value, "client-key")?;
                ClientAuth::Certificate {
                    cert_chain_der: chain,
                    key: Arc::new(signing_key),
                }
            }
            "eap" | "eap-mschapv2" | "mschapv2" | "eap_mschapv2" => {
                let username = username
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .ok_or_else(|| Error::config("IKEv2 EAP requires username"))?;
                let password = password
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .ok_or_else(|| Error::config("IKEv2 EAP requires password"))?;
                ClientAuth::EapMschapV2 {
                    username: username.to_string(),
                    password: password.to_string(),
                }
            }
            other => {
                return Err(Error::config(format!(
                    "Unsupported IKEv2 authentication method '{other}'"
                )));
            }
        };
        let server_roots = match option(config, CA_NAMES) {
            Some(value) => read_cert_chain(value, "ca-cert")?,
            None => Vec::new(),
        };
        if matches!(auth, ClientAuth::EapMschapV2 { .. }) && server_roots.is_empty() {
            return Err(Error::config(
                "IKEv2 EAP requires ca-cert for responder authentication",
            ));
        }
        if matches!(auth, ClientAuth::Certificate { .. }) && server_roots.is_empty() {
            return Err(Error::config(
                "IKEv2 certificate authentication requires ca-cert for responder verification",
            ));
        }
        let local_id_value = option(config, &["local-id", "local-identity", "identity"])
            .or(username)
            .unwrap_or(&config.tag);
        let (local_id_type, local_id) = parse_local_id(local_id_value);
        let remote_id = option(config, &["server-id", "remote-id", "remote-identity"])
            .or((!server_roots.is_empty()).then_some(server.as_str()))
            .map(|name| {
                let name = name.strip_suffix('.').unwrap_or(name);
                if name.is_empty()
                    || !name.is_ascii()
                    || name
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
                    || name.contains('*')
                {
                    return Err(Error::config(
                        "IKEv2 server-id must be a DNS name or IP address",
                    ));
                }
                Ok(parse_local_id(name))
            })
            .transpose()?;
        let local_address = ikev2_address(config)?;
        let mtu = config
            .options
            .get("mtu")
            .map_or(Some(1400), crate::common::json_map::exact_u64)
            .filter(|n| (576..=65535).contains(n))
            .ok_or_else(|| Error::config("Invalid IKEv2 MTU"))? as usize;
        let nat_option = config
            .options
            .get("nat-t")
            .and_then(nextjson::Value::as_bool);
        let force_nat_t = port == 4500 || nat_option == Some(true);
        let disable_nat_t = nat_option == Some(false) && port != 4500;
        let request_internal_ipv4 = config
            .options
            .get("request-internal-ip")
            .and_then(nextjson::Value::as_bool)
            .unwrap_or(true);
        let auth = AuthConfig {
            auth,
            local_id_type,
            local_id,
            remote_id,
            server_roots,
            request_internal_ipv4,
            local_ts: Vec::new(),
            remote_ts: Vec::new(),
            initial_contact: true,
            child_spi: None,
        };
        Ok(Self {
            server,
            port,
            auth,
            local_address,
            mtu,
            force_nat_t,
            disable_nat_t,
        })
    }
}
