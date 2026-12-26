use super::{OutboundConfig, proxy_options::flag};
use crate::crypto::{
    codec::{hex_decode, hex_encode},
    hash::Sha256,
    util::zeroize as wipe_bytes,
};
use crate::engine::error::{Error, Result};
use crate::protocol::sudoku::Layout;
use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(crate) struct Directions {
    pub uplink: Layout,
    pub downlink: Layout,
    pub hint: Option<[u8; 4]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionMode {
    Stream,
    Poll,
    Auto,
}

pub(crate) struct SessionOptions {
    pub mode: SessionMode,
    pub authority: String,
    pub prefix: String,
    pub tls_name: Option<String>,
    pub reuse: bool,
}

pub(crate) enum HttpMask {
    Raw,
    Legacy(Box<[u8]>),
    Session(SessionOptions),
    StreamOne {
        request: Box<[u8]>,
        tls_name: Option<String>,
    },
    WebSocket {
        authority: String,
        path: String,
        tls_name: Option<String>,
    },
}

impl HttpMask {
    pub fn tls_name(&self) -> Option<&str> {
        match self {
            Self::Session(options) => options.tls_name.as_deref(),
            Self::WebSocket { tls_name, .. } | Self::StreamOne { tls_name, .. } => {
                tls_name.as_deref()
            }
            _ => None,
        }
    }

    pub fn requires_entry(&self) -> bool {
        matches!(self, Self::Session(_)) || self.tls_name().is_some()
    }
}

pub(crate) struct Options {
    pub host: String,
    pub port: u16,
    pub mask: HttpMask,
    pub seed: String,
    pub user: [u8; 8],
    pub aes: bool,
    pub layouts: Box<[Directions]>,
    pub packed_uplink: bool,
    pub pure: bool,
    pub min: u8,
    pub max: u8,
    pub udp: bool,
}

impl Drop for Options {
    fn drop(&mut self) {
        wipe_bytes(&mut std::mem::take(&mut self.seed).into_bytes());
    }
}

impl Options {
    pub fn parse(node: &OutboundConfig) -> Result<Self> {
        use Layout::*;
        let (host, port) = node.server_endpoint(&node.tag)?;
        let string = |k: &str| node.options.get(k).and_then(nextjson::Value::as_str);
        if node
            .options
            .get("transport")
            .is_some_and(|v| v.as_str() != Some("tcp"))
        {
            return Err(Error::config("Sudoku requires TCP"));
        }
        let (mask, port) = http_mask(node, host, port)?;
        let aes = match string("aead") {
            None | Some("chacha20-poly1305") => false,
            Some("aes-128-gcm") => true,
            _ => return Err(Error::config("Unsupported Sudoku AEAD")),
        };
        let (seed, user) = public_seed(string("key"))?;
        let directions = |layout, pattern: &str| {
            let (uplink, downlink) = match string("ascii") {
                None | Some("prefer_entropy" | "entropy") => (layout, layout),
                Some("prefer_ascii" | "ascii") => (Ascii, Ascii),
                Some("up_ascii_down_entropy") => (Ascii, layout),
                Some("up_entropy_down_ascii") => (layout, Ascii),
                _ => return Err(Error::config("Unsupported Sudoku layout")),
            };
            // All ASCII uplinks look identical to the upstream table probe. The
            // optional KIP hint disambiguates their different downlink layouts.
            let hint = if matches!((uplink, downlink), (Ascii, Custom(_))) {
                let label = format!(
                    "sudoku-table-hint\0{}\0up_ascii_down_entropy\0\0{}",
                    seed,
                    pattern.trim().to_ascii_lowercase()
                );
                Some(Sha256::digest(label.as_bytes())[..4].try_into().unwrap())
            } else {
                None
            };
            Ok(Directions {
                uplink,
                downlink,
                hint,
            })
        };
        let custom = |value: &nextjson::Value| {
            let pattern = value.as_str().unwrap_or_default();
            let layout = Layout::custom(pattern)
                .ok_or_else(|| Error::config("Invalid Sudoku X/P/V layout"))?;
            directions(layout, pattern)
        };
        let layouts = match (
            node.options.get("custom-table"),
            node.options.get("custom-tables"),
        ) {
            (None, None) => vec![directions(Entropy, "")?],
            (Some(value), None) => vec![custom(value)?],
            (None, Some(nextjson::Value::Array(list))) if (1..=32).contains(&list.len()) => {
                list.iter().map(custom).collect::<Result<Vec<_>>>()?
            }
            _ => {
                return Err(Error::config(
                    "Expected one Sudoku layout or 1..=32 rotation entries",
                ));
            }
        }
        .into_boxed_slice();
        let padding = |k: &str, default: u8| {
            node.options.get(k).map_or(Ok(default), |v| {
                crate::common::json_map::exact_u64(v)
                    .filter(|&n| n <= 100)
                    .map(|n| n as u8)
                    .ok_or_else(|| Error::config("Invalid Sudoku padding percentage"))
            })
        };
        let min = padding("padding-min", 0)?;
        let max = padding("padding-max", min)?;
        if max < min {
            return Err(Error::config("Sudoku padding-max is below padding-min"));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            mask,
            seed,
            user,
            aes,
            layouts,
            packed_uplink: flag(node, "packed-uplink", false)?,
            min,
            max,
            pure: flag(node, "enable-pure-downlink", false)?,
            udp: flag(node, "udp", true)?,
        })
    }
}

/// An HTTP Host override changes the authority and possibly the dial port.
/// The original server address remains the only TCP destination.
fn http_authority(name: &str, port: u16) -> Result<(String, u16)> {
    let bad = || Error::config("Invalid Sudoku HTTP authority");
    let (name, suffix) = if let Some(literal) = name.strip_prefix('[') {
        let (addr, tail) = literal.split_once(']').ok_or_else(bad)?;
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        (
            addr,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or_else(bad)?)
            },
        )
    } else if name.parse::<std::net::Ipv6Addr>().is_ok() {
        (name, None)
    } else {
        name.split_once(':')
            .map_or((name, None), |(name, value)| (name, Some(value)))
    };
    let port = match suffix {
        None => port,
        Some(value) if value.bytes().all(|b| b.is_ascii_digit()) => value
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    Ok((super::transport::server_name(name)?, port))
}

fn http_mask(node: &OutboundConfig, host: &str, port: u16) -> Result<(HttpMask, u16)> {
    use nextjson::Value;
    let invalid = || Error::config("Invalid Sudoku HTTP mask settings");
    let mask = node.options.get("http-mask");
    let fields = mask.and_then(Value::as_object);
    let option = |key: &str| fields.and_then(|obj| obj.get(key));
    if let Some(options) = fields
        && (options.keys().any(|key| {
            !matches!(
                key,
                "mode" | "disable" | "path-root" | "path_root" | "multiplex" | "tls" | "host"
            )
        }) || (options.contains_key("path-root") && options.contains_key("path_root"))
            || (options.contains_key("multiplex") && node.options.contains_key("multiplex")))
    {
        return Err(invalid());
    }
    let enabled = match mask {
        None => false,
        Some(Value::Bool(enabled)) => *enabled,
        Some(Value::Object(_)) => match option("disable") {
            None => true,
            Some(disable) => !disable.as_bool().ok_or_else(invalid)?,
        },
        _ => return Err(invalid()),
    };
    let root = match option("path-root").or_else(|| option("path_root")) {
        Some(root) => root.as_str().ok_or_else(invalid)?.trim().trim_matches('/'),
        None => "",
    };
    if root.len() > 255
        || !root
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(invalid());
    }
    let mode = match option("mode").map_or(Some("legacy"), Value::as_str) {
        Some("legacy") => "legacy",
        Some(mode @ ("ws" | "stream-one" | "stream" | "poll" | "auto")) if enabled => mode,
        _ => return Err(invalid()),
    };
    let session = match mode {
        "stream" => Some(SessionMode::Stream),
        "poll" => Some(SessionMode::Poll),
        "auto" => Some(SessionMode::Auto),
        _ => None,
    };
    let reuse = match option("multiplex")
        .or_else(|| node.options.get("multiplex"))
        .map_or(Some("auto"), Value::as_str)
    {
        Some("auto") => true,
        Some("on") if session.is_some() => true,
        Some("off") => false,
        _ => return Err(invalid()),
    };
    let tls = option("tls")
        .map_or(Some(false), Value::as_bool)
        .ok_or_else(invalid)?;
    let name = option("host")
        .map_or(Some(""), Value::as_str)
        .ok_or_else(invalid)?;
    if mode != "legacy" {
        let (name, port) = http_authority(if name.is_empty() { host } else { name }, port)?;
        let mut authority = if name.contains(':') {
            format!("[{name}]")
        } else {
            name.clone()
        };
        if port != if tls { 443 } else { 80 } {
            authority.push_str(&format!(":{port}"));
        }
        let prefix = if root.is_empty() {
            String::new()
        } else {
            format!("/{root}")
        };
        if let Some(mode) = session {
            return Ok((
                HttpMask::Session(SessionOptions {
                    mode,
                    authority,
                    prefix,
                    tls_name: tls.then_some(name),
                    reuse,
                }),
                port,
            ));
        }
        if mode == "stream-one" {
            let request = format!(
                "POST {prefix}/api/v1/upload HTTP/1.1\r\nHost: {authority}\r\nX-Sudoku-Tunnel: stream\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nAccept-Encoding: identity\r\n\r\n"
            );
            return Ok((
                HttpMask::StreamOne {
                    request: request.into_bytes().into_boxed_slice(),
                    tls_name: tls.then_some(name),
                },
                port,
            ));
        }
        return Ok((
            HttpMask::WebSocket {
                authority,
                path: format!("{prefix}/ws"),
                tls_name: tls.then_some(name),
            },
            port,
        ));
    }
    if tls || !name.is_empty() {
        return Err(Error::config(
            "Sudoku Host and TLS require an HTTP tunnel or WebSocket",
        ));
    }
    if !enabled {
        return Ok((HttpMask::Raw, port));
    }
    let host = super::transport::server_name(host)?;
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let slash = if root.is_empty() { "" } else { "/" };
    let header = format!(
        "GET /{root}{slash} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n"
    );
    Ok((
        HttpMask::Legacy(header.into_bytes().into_boxed_slice()),
        port,
    ))
}

fn public_seed(key: Option<&str>) -> Result<(String, [u8; 8])> {
    let invalid = || Error::config("Expected a canonical Sudoku master or split private key");
    let key = key
        .filter(|v| matches!(v.len(), 64 | 128))
        .ok_or_else(invalid)?;
    let raw = Zeroizing::new(hex_decode(key.as_bytes()).map_err(|_| invalid())?);
    let user = Sha256::digest(&raw)[..8].try_into().unwrap();
    let mut scalar = Zeroizing::new(Scalar::ZERO);
    for bytes in raw.as_chunks::<32>().0 {
        let part = Zeroizing::new(
            Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes)).ok_or_else(invalid)?,
        );
        *scalar += &*part;
    }
    if *scalar == Scalar::ZERO {
        return Err(invalid());
    }
    Ok((
        hex_encode(EdwardsPoint::mul_base(&scalar).compress().as_bytes()),
        user,
    ))
}
