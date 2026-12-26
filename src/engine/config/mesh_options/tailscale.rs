use super::{hostname, option, option_bool};
use crate::engine::config::{OutboundConfig, OutboundType, validate_node_options};
use crate::engine::error::{Error, Result};
use crate::protocol::tailscale::{control::ControlEndpoint, key};
use nextjson::Value;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;

const MAX_CA_BYTES: u64 = 4 << 20;
const MAX_MAPPINGS: usize = 64;
const CONTROL_URL: &[&str] = &[
    "control-url",
    "controlUrl",
    "control-server",
    "server-url",
    "serverUrl",
    "login-server",
];
const AUTH_KEY: &[&str] = &[
    "auth-key",
    "authKey",
    "authkey",
    "preauth-key",
    "preAuthKey",
];
const CONTROL_KEY: &[&str] = &[
    "control-key",
    "controlKey",
    "server-public-key",
    "serverPublicKey",
];
const LOCAL_ADDRESS: &[&str] = &["local-address", "localAddress", "ip", "ipv6"];

pub(in crate::engine) enum TailscaleOptions {
    Static(OutboundConfig),
    Control(Box<ControlOptions>),
}

pub(in crate::engine) struct ControlOptions {
    pub endpoint: ControlEndpoint,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub state_file: Option<PathBuf>,
    pub machine_key: Option<[u8; 32]>,
    pub node_key: Option<[u8; 32]>,
    pub disco_key: Option<[u8; 32]>,
    pub server_key_override: Option<[u8; 32]>,
    pub extra_roots: Vec<Vec<u8>>,
    pub advertise_exit_node: bool,
    pub mtu: usize,
    pub mappings: Vec<PortMapping>,
}

pub(in crate::engine) struct PortMapping {
    pub protocol: u8,
    pub port: u16,
    pub target: SocketAddr,
}

impl TailscaleOptions {
    pub(in crate::engine) fn parse(config: &OutboundConfig) -> Result<Self> {
        validate_node_options(config, &config.tag)?;
        let mappings = port_mappings(config)?;
        if option(config, CONTROL_URL).is_none() && option(config, AUTH_KEY).is_none() {
            let peer = option(
                config,
                &[
                    "peer-public-key",
                    "peerPublicKey",
                    "public-key",
                    "static-peer",
                ],
            );
            if let Some(key) = peer.and_then(|text| key::parse_public_key(text).ok()) {
                return static_peer(config, key).map(Self::Static);
            }
            if config.server.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return Err(Error::config(
                    "Tailscale requires auth-key/control-url (official control plane or Headscale) or a static WireGuard peer (peer-public-key/private-key/server/port)",
                ));
            }
            if peer.is_some() {
                return Err(Error::config("Invalid Tailscale peer-public-key"));
            }
        }
        Ok(Self::Control(Box::new(ControlOptions::parse(
            config, mappings,
        )?)))
    }
}

fn static_peer(config: &OutboundConfig, peer_key: [u8; 32]) -> Result<OutboundConfig> {
    let private_text = option(
        config,
        &["private-key", "privateKey", "node-key", "nodeKey"],
    )
    .ok_or_else(|| Error::config("Tailscale static mode requires private-key"))?;
    let private_key = key::parse_private_key(private_text)
        .map_err(|_| Error::config("Invalid Tailscale static private key"))?;
    let endpoint = config
        .server
        .as_deref()
        .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
        .zip(config.port.filter(|p| *p != 0));
    let (server, port) = match endpoint {
        Some((server, port)) => (server.to_owned(), port),
        None => option(config, &["endpoint", "static-peer"])
            .and_then(parse_host_port)
            .ok_or_else(|| {
                Error::config("Tailscale static mode requires server/port or endpoint")
            })?,
    };
    let mut options = HashMap::new();
    let b64 = |bytes: &[u8; 32]| courierust::courierust_crypto::base64::encode(bytes);
    options.insert("private-key".to_string(), Value::from(b64(&private_key)));
    options.insert("public-key".to_string(), Value::from(b64(&peer_key)));
    if let Some(psk) = option(config, &["preshared-key", "presharedKey", "pre-shared-key"]) {
        let psk = key::parse_private_key(psk)
            .map_err(|_| Error::config("Invalid Tailscale preshared-key"))?;
        options.insert("preshared-key".to_string(), Value::from(b64(&psk)));
    }
    options.insert(
        "local-address".to_string(),
        Value::from(option(config, LOCAL_ADDRESS).unwrap_or("100.64.0.2")),
    );
    if let Some(mtu) = config.options.get("mtu") {
        options.insert("mtu".to_string(), mtu.clone());
    }
    Ok(OutboundConfig {
        outbound_type: OutboundType::Wireguard,
        tag: config.tag.clone(),
        server: Some(server),
        port: Some(port),
        options,
    })
}

fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let port = suffix.strip_prefix(':')?.parse::<u16>().ok()?;
        return (port != 0 && !host.is_empty()).then(|| (host.to_string(), port));
    }
    let (host, port) = value.rsplit_once(':')?;
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    (port != 0).then(|| (host.to_string(), port))
}

fn endpoint(config: &OutboundConfig) -> Result<ControlEndpoint> {
    let raw_url = option(config, CONTROL_URL)
        .map(str::to_owned)
        .or_else(|| {
            config
                .server
                .as_ref()
                .filter(|s| !s.trim().is_empty())
                .map(|server| {
                    if server.contains("://") {
                        server.clone()
                    } else if let Some(port) = config.port.filter(|p| *p != 0) {
                        format!("https://{server}:{port}")
                    } else {
                        format!("https://{server}")
                    }
                })
        })
        .unwrap_or_else(|| "https://controlplane.tailscale.com".to_string());
    ControlEndpoint::parse(&raw_url)
        .map_err(|e| Error::config(format!("Tailscale control URL: {e}")))
}

impl ControlOptions {
    fn parse(config: &OutboundConfig, mappings: Vec<PortMapping>) -> Result<Self> {
        let endpoint = endpoint(config)?;
        let auth_key = option(config, AUTH_KEY)
            .filter(|s| !s.is_empty() && !s.contains(char::is_control))
            .map(str::to_owned);
        if option(config, LOCAL_ADDRESS).is_some() {
            return Err(Error::config(
                "Tailscale control mode obtains its address from the control plane; \
                 local-address is only valid in static WireGuard mode",
            ));
        }
        let state_file = option(config, &["state", "state-file", "stateFile"])
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        // Validate existing identity fields even when inline keys override them.
        let mut machine_key = None;
        let mut node_key = None;
        let mut disco_key = None;
        if let Some(path) = &state_file
            && path.exists()
        {
            let text = std::fs::read_to_string(path)
                .map_err(|e| Error::config(format!("Tailscale state '{}': {e}", path.display())))?;
            let value: Value = nextjson::from_str(&text)
                .map_err(|e| Error::config(format!("Tailscale state JSON: {e}")))?;
            let parse_field = |name: &str| -> Result<Option<[u8; 32]>> {
                match value.get(name).and_then(Value::as_str) {
                    Some(text) => key::parse_private_key(text).map(Some).map_err(|_| {
                        Error::config(format!("Tailscale state field '{name}' invalid"))
                    }),
                    None => Ok(None),
                }
            };
            machine_key = parse_field("machine_key")?;
            node_key = parse_field("node_key")?;
            disco_key = parse_field("disco_key")?;
        }
        if let Some(text) = option(config, &["machine-key", "machineKey"]) {
            machine_key = Some(
                key::parse_private_key(text)
                    .map_err(|_| Error::config("Invalid Tailscale machine-key"))?,
            );
        }
        if let Some(text) = option(
            config,
            &["node-key", "nodeKey", "private-key", "privateKey"],
        ) {
            node_key = Some(
                key::parse_private_key(text)
                    .map_err(|_| Error::config("Invalid Tailscale node-key"))?,
            );
        }
        let server_key_override = option(config, CONTROL_KEY)
            .map(|text| {
                key::parse_public_key(text)
                    .map_err(|_| Error::config("Invalid Tailscale control-key"))
            })
            .transpose()?;
        let extra_roots = read_roots(config)?;
        let mtu = config
            .options
            .get("mtu")
            .map_or(Some(1280), crate::common::json_map::exact_u64)
            .filter(|n| (576..=65472).contains(n))
            .ok_or_else(|| Error::config("Invalid Tailscale MTU"))?;
        Ok(Self {
            endpoint,
            auth_key,
            hostname: hostname(config, &["hostname"]),
            state_file,
            machine_key,
            node_key,
            disco_key,
            server_key_override,
            extra_roots,
            advertise_exit_node: option_bool(config, &["advertise-exit-node", "advertiseExitNode"]),
            mtu: mtu as usize,
            mappings,
        })
    }
}

fn read_roots(config: &OutboundConfig) -> Result<Vec<Vec<u8>>> {
    let Some(value) = option(
        config,
        &[
            "ca-cert",
            "ca",
            "server-ca",
            "server-cert",
            "root-ca",
            "control-ca",
            "ca-certificate",
        ],
    ) else {
        return Ok(Vec::new());
    };
    if value.len() > MAX_CA_BYTES as usize {
        return Err(Error::config("Tailscale ca-cert value is too large"));
    }
    if value.contains("-----BEGIN") {
        return courierust::courierust_tls::x509::parse_pem_certificates(value)
            .map_err(|e| Error::config(format!("Tailscale ca-cert: {e}")));
    }
    let metadata = std::fs::metadata(value)
        .map_err(|e| Error::config(format!("Tailscale ca-cert '{value}': {e}")))?;
    if metadata.len() > MAX_CA_BYTES {
        return Err(Error::config("Tailscale ca-cert file is too large"));
    }
    let bytes = std::fs::read(value)
        .map_err(|e| Error::config(format!("Tailscale ca-cert '{value}': {e}")))?;
    if bytes.starts_with(b"-----BEGIN") {
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::config("Tailscale ca-cert is not UTF-8 PEM"))?;
        courierust::courierust_tls::x509::parse_pem_certificates(&text)
            .map_err(|e| Error::config(format!("Tailscale ca-cert: {e}")))
    } else {
        Ok(vec![bytes])
    }
}

/// Check the service declarations independently of identity and CA files.
pub(in crate::engine) fn port_mappings(config: &OutboundConfig) -> Result<Vec<PortMapping>> {
    let Some(value) = config.options.get("mesh-inbound") else {
        return Ok(vec![]);
    };
    let invalid = |why: &str| Error::config(format!("{}.mesh-inbound: {why}", config.tag));
    if [
        "peer-public-key",
        "peerPublicKey",
        "public-key",
        "publicKey",
        "static-peer",
        "endpoint",
        "local-address",
        "localAddress",
        "ip",
        "ipv6",
    ]
    .iter()
    .any(|key| config.options.contains_key(*key))
    {
        return Err(invalid(
            "requires Tailscale control mode without static peer options",
        ));
    }
    if endpoint(config)?.scheme == "http"
        && !option(config, CONTROL_KEY)
            .and_then(|text| key::parse_public_key(text).ok())
            .is_some_and(|key| key != [0; 32])
    {
        return Err(invalid("HTTP control requires a pinned control-key"));
    }
    let rules = value
        .as_array()
        .filter(|rules| (1..=MAX_MAPPINGS).contains(&rules.len()))
        .ok_or_else(|| invalid("expected 1 to 64 port mappings"))?;
    let mut seen = HashSet::new();
    rules
        .iter()
        .map(|rule| {
            if !rule.as_object().is_some_and(|obj| obj.len() == 3) {
                return Err(invalid("expected exactly network, port and target"));
            }
            let protocol = match rule.get("network").and_then(Value::as_str) {
                Some("tcp") => 6,
                Some("udp") => 17,
                _ => return Err(invalid("network must be tcp or udp")),
            };
            let port = rule
                .get("port")
                .and_then(crate::common::json_map::exact_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid("port must be an integer in 1..=65535"))?;
            if !seen.insert((protocol, port)) {
                return Err(invalid("duplicate network and port"));
            }
            let target = rule
                .get("target")
                .and_then(Value::as_str)
                .filter(|text| !text.contains('%'))
                .and_then(|text| text.parse::<SocketAddr>().ok())
                .filter(|target| target.port() != 0 && target.ip().is_loopback())
                .ok_or_else(|| {
                    invalid("target must be a numeric loopback socket address with nonzero port")
                })?;
            Ok(PortMapping {
                protocol,
                port,
                target,
            })
        })
        .collect()
}
