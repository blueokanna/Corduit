//! Stream transport settings shared by strict import, native profiles and outbound setup.
use super::OutboundConfig;
use super::proxy_options::flag;
use crate::engine::error::{Error, Result};
use courierust::courierust_ws::handshake::is_token;
use nextjson::{Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

pub(in crate::engine) enum Transport {
    Tcp,
    WebSocket(HttpOptions),
    HttpUpgrade(HttpOptions),
    Http2(Arc<H2Config>),
}

pub(in crate::engine) struct HttpOptions {
    pub host: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

fn text<'a>(value: Option<&'a Value>, key: &str) -> Result<Option<&'a str>> {
    value
        .map(|v| {
            v.as_str()
                .ok_or_else(|| Error::config(format!("{key} must be a string")))
        })
        .transpose()
}

pub(super) fn valid_alpn(protocol: &str) -> bool {
    (1..=usize::from(u8::MAX)).contains(&protocol.len())
        && protocol.bytes().all(|b| b.is_ascii_graphic())
}

pub(in crate::engine) fn tls_settings(
    config: &OutboundConfig,
    tls: bool,
) -> Result<(Option<String>, bool, bool)> {
    let options = &config.options;
    let security = text(options.get("security"), "security")?;
    let reality = security.is_some_and(|s| s.eq_ignore_ascii_case("reality"));
    if security.is_some_and(|s| !s.eq_ignore_ascii_case("tls") && !reality) {
        return Err(Error::config("Unsupported transport security"));
    }
    let mut sni = None;
    for key in ["sni", "servername", "server-name", "server_name"] {
        if let Some(value) = text(options.get(key), key)?
            && sni.replace(server_name(value)?).is_some()
        {
            return Err(Error::config("Conflicting TLS server names"));
        }
    }
    let skip = flag(config, "skip-cert-verify", false)?;
    let fingerprint = text(options.get("fingerprint"), "fingerprint")?;
    if fingerprint.is_some_and(|s| s.trim().is_empty()) {
        return Err(Error::config("Empty TLS fingerprint"));
    }
    if !tls
        && (security.is_some()
            || fingerprint.is_some()
            || sni.is_some()
            || skip
            || options.contains_key("alpn"))
    {
        return Err(Error::config("TLS options require TLS"));
    }
    for key in [
        "public-key",
        "public_key",
        "short-id",
        "short_id",
        "mldsa65-verify",
        "mldsa65_verify",
        "spider-x",
        "spider_x",
    ] {
        if text(options.get(key), key)?.is_some() && !reality {
            return Err(Error::config("REALITY settings require security=reality"));
        }
    }
    Ok((sni, skip, reality))
}

fn authority(host: &str) -> Result<String> {
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Ok(format!("[{ip}]"));
    }
    let valid = if let Some(literal) = host.strip_prefix('[') {
        literal.split_once(']').is_some_and(|(address, rest)| {
            address.parse::<Ipv6Addr>().is_ok()
                && (rest.is_empty() || rest.strip_prefix(':').is_some_and(valid_port))
        })
    } else {
        let (name, port) = host
            .split_once(':')
            .map_or((host, None), |(n, p)| (n, Some(p)));
        !name.is_empty()
            && name.len() <= 254
            && port.is_none_or(valid_port)
            && name.trim_end_matches('.').split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && !name.ends_with("..")
    };
    if !valid {
        return Err(Error::config("Invalid HTTP authority"));
    }
    Ok(host.to_owned())
}

fn valid_port(p: &str) -> bool {
    p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0)
}

impl HttpOptions {
    fn parse(opts: &Map, default_host: &str, xhttp: bool) -> Result<Self> {
        let mut host = text(opts.get("host"), "host")?;
        let mut path = text(opts.get("path"), "path")?.unwrap_or("/").to_owned();
        if path.len() > 2048
            || path.contains(['#', '\\'])
            || !path.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::config("Invalid HTTP request path"));
        }
        if !path.starts_with('/') {
            if !xhttp {
                return Err(Error::config("HTTP request path must start with /"));
            }
            path.insert(0, '/');
        }
        if xhttp {
            let end = path.find('?').unwrap_or(path.len());
            if !path[..end].ends_with('/') {
                path.insert(end, '/');
            }
        }
        let mut headers = HashMap::new();
        if let Some(raw) = opts.get("headers") {
            let fields = raw
                .as_object()
                .ok_or_else(|| Error::config("HTTP headers must be an object"))?;
            let mut size = 0;
            for (name, value) in fields.iter() {
                let value = value
                    .as_str()
                    .ok_or_else(|| Error::config("HTTP header value must be a string"))?;
                size += 32 + name.len() + value.len();
                if size > 4096
                    || !is_token(name)
                    || value.trim() != value
                    || value.bytes().any(|b| b.is_ascii_control())
                {
                    return Err(Error::config("Invalid or oversized HTTP headers"));
                }
                let key = name.to_ascii_lowercase();
                if key == "host" && !xhttp && host.is_none() {
                    host = Some(value);
                    continue;
                }
                if matches!(
                    key.as_str(),
                    "host"
                        | "connection"
                        | "upgrade"
                        | "transfer-encoding"
                        | "content-length"
                        | "proxy-connection"
                        | "keep-alive"
                        | "te"
                        | "trailer"
                        | "expect"
                        | "accept-encoding"
                        | "content-encoding"
                ) || key.starts_with("sec-websocket-")
                    || (xhttp && matches!(key.as_str(), "referer" | "content-type"))
                    || headers.insert(key, value.to_owned()).is_some()
                {
                    return Err(Error::config("Reserved or duplicate HTTP header"));
                }
            }
        }
        let host = authority(host.unwrap_or(default_host))?;
        Ok(Self {
            host,
            path,
            headers,
        })
    }
}

pub(in crate::engine) fn server_name(name: &str) -> Result<String> {
    let host = authority(name)?;
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Ok(ip.to_string());
    }
    if host.contains(':') && host.parse::<IpAddr>().is_err() {
        return Err(Error::config("server and SNI must omit the port"));
    }
    Ok(host)
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub(in crate::engine) enum XhttpMode {
    One,
    Split,
    Packet,
}

pub(in crate::engine) struct Xhttp {
    pub http: HttpOptions,
    pub mode: XhttpMode,
    pub no_grpc: bool,
    pub padding: usize,
    pub max_post: usize,
    pub interval: Duration,
}

pub(in crate::engine) enum H2Config {
    Xhttp(Xhttp),
    Grpc(Grpc),
    Http(HttpTunnel),
}

pub(in crate::engine) struct HttpTunnel {
    pub hosts: Vec<String>,
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

impl HttpTunnel {
    fn parse(opts: &Map, inline: bool) -> Result<Self> {
        for key in opts.keys() {
            if !(matches!(key, "host" | "method" | "path" | "headers") || inline && key == "type") {
                return Err(Error::config("Unsupported HTTP/2 tunnel option"));
            }
        }
        let method = text(opts.get("method"), "method")?.unwrap_or("PUT");
        if !is_token(method) || method.len() > 32 || matches!(method, "CONNECT" | "HEAD" | "TRACE")
        {
            return Err(Error::config("Invalid HTTP/2 tunnel method"));
        }
        let mut fields = opts.clone();
        let mut hosts = Vec::new();
        if let Some(list) = opts.get("host").and_then(Value::as_array) {
            if !(1..=32).contains(&list.len()) {
                return Err(Error::config("Expected 1..32 HTTP/2 authorities"));
            }
            for value in list {
                hosts.push(authority(
                    value
                        .as_str()
                        .ok_or_else(|| Error::config("Invalid HTTP/2 authority"))?,
                )?);
            }
            fields.insert("host".into(), Value::from(hosts[0].as_str()));
        }
        // sing-box v2rayhttp.dialHTTP2 uses a fixed default independent of SNI.
        let http = HttpOptions::parse(&fields, "www.example.com", false)?;
        if hosts.is_empty() {
            hosts.push(http.host);
        }
        Ok(Self {
            hosts,
            method: method.into(),
            path: http.path,
            headers: http.headers,
        })
    }
}

pub(in crate::engine) struct Grpc {
    pub host: String,
    pub path: String,
    pub multi: bool,
}

impl Grpc {
    pub(in crate::engine) fn parse(options: &Map, sni: &str, inline: bool) -> Result<Self> {
        let mut service = None;
        let mut multi = None;
        let mut host = sni;
        for (key, value) in options.iter() {
            match key {
                "type" if inline => (),
                "authority" => {
                    host = value
                        .as_str()
                        .ok_or_else(|| Error::config("Invalid gRPC authority"))?
                }
                "grpc-service-name" | "serviceName" if service.is_none() => {
                    service = Some(
                        value
                            .as_str()
                            .ok_or_else(|| Error::config("Invalid gRPC service name"))?,
                    );
                }
                "multiMode" if multi.is_none() => {
                    multi = Some(
                        value
                            .as_bool()
                            .ok_or_else(|| Error::config("Invalid gRPC multiMode"))?,
                    );
                }
                "grpc-mode" if multi.is_none() => {
                    multi = Some(match value.as_str() {
                        Some("gun") => false,
                        Some("multi") => true,
                        _ => return Err(Error::config("Invalid gRPC mode")),
                    });
                }
                _ => return Err(Error::config("Unsupported or conflicting gRPC option")),
            }
        }
        let multi = multi.unwrap_or(false);
        let service = service.unwrap_or("");
        let valid = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
        if service.len() > 1024
            || !service.bytes().all(|b| valid(b) || b == b'/')
            || service.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err(Error::config("Invalid gRPC service path"));
        }
        let path = if let Some(custom) = service.strip_prefix('/') {
            if !custom.contains('/') || custom.split('/').any(str::is_empty) {
                return Err(Error::config("Expected a full gRPC method path"));
            }
            service.to_owned()
        } else {
            let method = if multi { "TunMulti" } else { "Tun" };
            format!("/{}/{method}", service.replace('/', "%2F"))
        };
        Ok(Self {
            host: authority(host)?,
            path,
            multi,
        })
    }
}

impl Transport {
    pub(in crate::engine) fn parse(
        config: &OutboundConfig,
        sni: &str,
        reality: bool,
    ) -> Result<Self> {
        let options = &config.options;
        let transport = options.get("transport");
        let inline = transport.and_then(Value::as_object);
        let network = text(options.get("network"), "network")?;
        if network.is_some() && transport.is_some() {
            return Err(Error::config(
                "network and transport are mutually exclusive",
            ));
        }
        let name = if let Some(obj) = inline {
            text(obj.get("type"), "transport.type")?
                .ok_or_else(|| Error::config("Missing transport.type"))?
        } else {
            network.or(text(transport, "transport")?).unwrap_or("tcp")
        };
        let normalized = name.to_ascii_lowercase();
        let name = normalized.as_str();
        let xhttp = matches!(name, "xhttp" | "splithttp");
        let ws = matches!(name, "ws" | "websocket");
        let upgrade = matches!(name, "httpupgrade" | "http-upgrade");
        let grpc = name == "grpc";
        let h2 = matches!(name, "h2" | "http2") || (inline.is_some() && name == "http");
        for (key, selected) in [
            ("ws-opts", ws),
            ("httpupgrade-opts", upgrade),
            ("xhttp-opts", xhttp),
            ("grpc-opts", grpc),
            ("h2-opts", h2),
        ] {
            if options.contains_key(key) && (!selected || inline.is_some()) {
                return Err(Error::config(format!("Conflicting {key}")));
            }
        }
        if (matches!(name, "tcp" | "raw")
            || (name.is_empty()
                && config.outbound_type == crate::engine::config::OutboundType::Vmess
                && inline.is_none()))
            && inline.is_none_or(|m| m.len() == 1)
        {
            return Ok(Self::Tcp);
        }
        let key = if h2 {
            "h2-opts"
        } else if xhttp {
            "xhttp-opts"
        } else if grpc {
            "grpc-opts"
        } else if ws {
            "ws-opts"
        } else if upgrade {
            "httpupgrade-opts"
        } else {
            return Err(Error::config("Unsupported transport or TCP options"));
        };
        let empty = Map::new();
        let opts = match (inline, options.get(key)) {
            (Some(map), _) => map,
            (None, Some(v)) => v
                .as_object()
                .ok_or_else(|| Error::config(format!("{key} must be an object")))?,
            (None, None) => &empty,
        };
        if h2 {
            let http = HttpTunnel::parse(opts, inline.is_some())?;
            return Ok(Self::Http2(Arc::new(H2Config::Http(http))));
        }
        if grpc {
            let grpc = Grpc::parse(opts, sni, inline.is_some())?;
            return Ok(Self::Http2(Arc::new(H2Config::Grpc(grpc))));
        }
        let expanded;
        let opts = if xhttp && let Some(extra) = opts.get("extra") {
            let extra = extra
                .as_object()
                .ok_or_else(|| Error::config("XHTTP extra must be an object"))?;
            let mut merged = Map::new();
            for (key, value) in extra.iter() {
                if !matches!(
                    key,
                    "headers"
                        | "noGRPCHeader"
                        | "scMaxEachPostBytes"
                        | "scMinPostsIntervalMs"
                        | "xPaddingBytes"
                ) || opts.contains_key(key)
                {
                    return Err(Error::config("Unsupported or duplicate XHTTP extra option"));
                }
                merged.insert(key.to_owned(), value.clone());
            }
            for (key, value) in opts.iter().filter(|(key, _)| *key != "extra") {
                merged.insert(key.to_owned(), value.clone());
            }
            expanded = merged;
            &expanded
        } else {
            opts
        };
        for field in opts.keys() {
            if !(matches!(field, "host" | "path" | "headers")
                || (inline.is_some() && field == "type")
                || (xhttp
                    && matches!(
                        field,
                        "mode"
                            | "noGRPCHeader"
                            | "scMaxEachPostBytes"
                            | "scMinPostsIntervalMs"
                            | "xPaddingBytes"
                    )))
            {
                return Err(Error::config(format!("Unsupported {key}.{field}")));
            }
        }
        let http = HttpOptions::parse(opts, sni, xhttp)?;
        if ws {
            return Ok(Self::WebSocket(http));
        }
        if upgrade {
            return Ok(Self::HttpUpgrade(http));
        }
        let mode = match text(opts.get("mode"), "xhttp.mode")?.unwrap_or("auto") {
            "auto" if reality => XhttpMode::One,
            "auto" | "packet-up" => XhttpMode::Packet,
            "stream-one" => XhttpMode::One,
            "stream-up" => XhttpMode::Split,
            _ => return Err(Error::config("Unsupported XHTTP mode")),
        };
        let integer = |name, default: u64, min, max| -> Result<u64> {
            let Some(value) = opts.get(name) else {
                return Ok(default);
            };
            crate::common::json_map::exact_u64(value)
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| Error::config(format!("Invalid XHTTP {name}")))
        };
        let no_grpc = opts
            .get("noGRPCHeader")
            .map(|v| {
                v.as_bool()
                    .ok_or_else(|| Error::config("XHTTP noGRPCHeader must be boolean"))
            })
            .transpose()?
            .unwrap_or(false);
        if mode != XhttpMode::Packet
            && (opts.get("scMaxEachPostBytes").is_some()
                || opts.get("scMinPostsIntervalMs").is_some())
        {
            return Err(Error::config("XHTTP POST limits require packet-up"));
        }
        if mode == XhttpMode::Packet && no_grpc {
            return Err(Error::config("noGRPCHeader requires a streaming POST"));
        }
        Ok(Self::Http2(Arc::new(H2Config::Xhttp(Xhttp {
            http,
            mode,
            no_grpc,
            padding: integer("xPaddingBytes", 0, 1, 2048)? as usize,
            max_post: integer("scMaxEachPostBytes", 1_000_000, 1, 1_000_000)? as usize,
            interval: Duration::from_millis(integer("scMinPostsIntervalMs", 30, 1, 1000)?),
        }))))
    }

    pub(in crate::engine) fn alpn(&self, config: &OutboundConfig) -> Result<Vec<String>> {
        let required = match self {
            Self::Tcp => None,
            Self::WebSocket(_) | Self::HttpUpgrade(_) => Some("http/1.1"),
            Self::Http2(_) => Some("h2"),
        };
        let Some(value) = config.options.get("alpn") else {
            return Ok(required.map_or_else(
                || crate::engine::tls::default_alpn(false),
                |p| vec![p.into()],
            ));
        };
        let list = value
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::config("alpn must be a nonempty array"))?;
        let alpn = list
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| valid_alpn(s))
                    .map(String::from)
                    .ok_or_else(|| Error::config("Invalid ALPN protocol"))
            })
            .collect::<Result<Vec<_>>>()?;
        if required.is_some_and(|protocol| alpn != [protocol]) {
            return Err(Error::config("ALPN conflicts with the transport"));
        }
        Ok(alpn)
    }
}
