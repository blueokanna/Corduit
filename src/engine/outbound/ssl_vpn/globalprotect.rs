//! GlobalProtect gateway configuration and HTTPS tunnel setup. Login, SSO,
//! MFA and any required host information profile belong to the host.
use super::{
    Assignment, Duration, Error, Instant, IpAddr, Options, Result, SocketAddr, connect_ip_unicast,
};
use crate::common::stream::SyncStream;
use crate::common::stream::handshake::Handshake;
use crate::engine::config::vpn_options::ssl_vpn::GlobalProtect;
use courierust::courierust_h1 as h1;
use courierust::courierust_io::{BufReader, Read as CourierRead};
use ipnet::IpNet;
use roxmltree::{Document, Node, ParsingOptions};
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MAX_CONFIG: usize = 256 << 10;
const TUNNEL: &str = "/ssl-tunnel-connect.sslvpn";

pub(super) struct Config {
    pub settings: Assignment,
    pub path: String,
}

fn invalid() -> Error {
    Error::protocol("Invalid GlobalProtect gateway configuration")
}

fn text<'a>(node: Node<'a, '_>) -> Result<&'a str> {
    let mut children = node.children();
    let child = children.next().ok_or_else(invalid)?;
    if !child.is_text() || children.next().is_some() {
        return Err(invalid());
    }
    child
        .text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)
}

fn address(value: &str, v6: bool) -> Result<IpAddr> {
    let raw = match value.split_once('/') {
        Some((ip, suffix))
            if suffix
                .parse::<u8>()
                .is_ok_and(|n| n <= if v6 { 128 } else { 32 }) =>
        {
            ip
        }
        Some(_) => return Err(invalid()),
        None => value,
    };
    raw.parse::<IpAddr>()
        .ok()
        .filter(|ip| ip.is_ipv6() == v6 && connect_ip_unicast(*ip))
        .ok_or_else(invalid)
}

fn parse(xml: &[u8], requested: usize) -> Result<Config> {
    let doc = Document::parse_with_options(
        std::str::from_utf8(xml).map_err(|_| invalid())?,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 8192,
            entity_resolver: None,
        },
    )
    .map_err(|_| invalid())?;
    let root = doc.root_element();
    if !root.has_tag_name("response")
        || root.tag_name().namespace().is_some()
        || root.attribute("status").is_some_and(|s| s != "success")
    {
        return Err(invalid());
    }
    let mut settings = Assignment {
        framing: super::Framing::Gpst,
        dpd: Some(Duration::from_secs(10)),
        keepalive: Some(Duration::from_secs(10)),
        mtu: requested,
        ..Default::default()
    };
    let mut path = None;
    let mut seen = std::collections::HashSet::new();
    for item in root.children().filter(Node::is_element) {
        let field = item.tag_name().name();
        match field {
            "ip-address" | "ip-address-v6" | "ipv6-address" => {
                match address(text(item)?, field != "ip-address")? {
                    IpAddr::V4(ip) if settings.ipv4.is_none() => settings.ipv4 = Some(ip),
                    IpAddr::V6(ip) if settings.ipv6.is_none() => settings.ipv6 = Some(ip),
                    _ => return Err(invalid()),
                }
            }
            "mtu" => {
                let mtu = text(item)?.parse::<u16>().map_err(|_| invalid())?;
                if mtu != 0 {
                    settings.mtu = requested.min(usize::from(mtu));
                }
            }
            "timeout" | "lifetime" => {
                let value = text(item)?.parse::<u32>().map_err(|_| invalid())?;
                if value != 0 {
                    let duration = Duration::from_secs(u64::from(value));
                    settings.lifetime =
                        Some(settings.lifetime.map_or(duration, |old| old.min(duration)));
                }
            }
            "need-tunnel" => {
                if !matches!(text(item)?, "yes" | "true" | "1") {
                    return Err(invalid());
                }
            }
            "ssl-tunnel-url" => {
                let url = text(item)?;
                // Never send a session credential to a URL or a different authority.
                if url.len() > 512
                    || !url.starts_with('/')
                    || !url.ends_with(".sslvpn")
                    || url[1..]
                        .split('/')
                        .any(|s| s.is_empty() || matches!(s, "." | ".."))
                    || !url
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
                {
                    return Err(invalid());
                }
                path = Some(url.to_owned());
            }
            "dns"
            | "dns-v6"
            | "access-routes"
            | "access-routes-v6"
            | "exclude-access-routes"
            | "exclude-access-routes-v6" => {
                for child in item.children() {
                    if child.is_comment()
                        || (child.is_text() && child.text().is_some_and(|s| s.trim().is_empty()))
                    {
                        continue;
                    }
                    if !child.has_tag_name("member") || child.tag_name().namespace().is_some() {
                        return Err(invalid());
                    }
                    let value = text(child)?;
                    if field.starts_with("dns") {
                        let server = SocketAddr::new(value.parse().map_err(|_| invalid())?, 53);
                        if !settings.dns.contains(&server) && settings.dns.len() < 8 {
                            settings.dns.push(server);
                        }
                    } else {
                        let net = value.parse::<IpNet>().map_err(|_| invalid())?;
                        if net.addr().is_ipv6() != field.ends_with("-v6") {
                            return Err(invalid());
                        }
                        settings
                            .routes
                            .insert(net, field.starts_with("exclude-"))
                            .ok_or_else(invalid)?;
                    }
                }
            }
            "error" | "errors" => return Err(invalid()),
            _ => continue,
        }
        if item.tag_name().namespace().is_some() || !seen.insert(field) {
            return Err(invalid());
        }
    }
    if !settings.finalize() {
        return Err(invalid());
    }
    Ok(Config {
        settings,
        path: path.unwrap_or_else(|| TUNNEL.to_owned()),
    })
}

fn encode(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 15)] as char);
        }
    }
}

fn credentials(out: &mut String, login: &GlobalProtect) {
    out.reserve(32 + 3 * (login.username.len() + login.authcookie.len()));
    out.push_str("user=");
    encode(out, &login.username);
    out.push_str("&authcookie=");
    encode(out, &login.authcookie);
}

struct Response<'a>(Handshake<'a>);

impl CourierRead for Response<'_> {
    fn read(&mut self, dst: &mut [u8]) -> courierust::Result<usize> {
        self.0.read(dst).map_err(Into::into)
    }
}

pub(super) fn get_config(
    stream: &mut dyn SyncStream,
    options: &Options,
    login: &GlobalProtect,
    end: Instant,
) -> Result<Config> {
    let mut body = Zeroizing::new(format!(
        "client-type=1&protocol-version=p1&app-version={}&clientos=",
        env!("CARGO_PKG_VERSION")
    ));
    body.push_str(match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "Mac",
        "ios" => "iOS",
        "android" => "Android",
        _ => "Linux",
    });
    for (key, field) in [
        ("portal", &login.portal),
        ("domain", &login.domain),
        ("computer", &login.computer),
    ] {
        if let Some(value) = field {
            body.push('&');
            body.push_str(key);
            body.push('=');
            encode(&mut body, value);
        }
    }
    body.push('&');
    credentials(&mut body, login);
    let mut io = Handshake { io: stream, end };
    write!(
        io,
        "POST /ssl-vpn/getconfig.esp HTTP/1.1\r\nHost: {}\r\nUser-Agent: Corduit/{}\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        options.authority(),
        env!("CARGO_PKG_VERSION"),
        body.len()
    )?;
    io.write_all(body.as_bytes())?;
    io.flush()?;
    drop(body);
    let mut reader = BufReader::new(Response(io), 4096);
    let line = reader.read_until(b'\n', 8192).map_err(|_| invalid())?;
    let (status, _) = h1::parse_status_line(line.strip_suffix(b"\r\n").ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    if status.as_u16() != 200 {
        return Err(Error::auth("GlobalProtect gateway refused configuration"));
    }
    let headers = h1::read_headers(&mut reader).map_err(|_| invalid())?;
    if headers.get("content-encoding").is_some() || headers.get("location").is_some() {
        return Err(invalid());
    }
    let bytes = match h1::body_length(&headers, None, Some(status)).map_err(|_| invalid())? {
        h1::BodyLen::Length(size) => h1::read_body_fixed(&mut reader, size, MAX_CONFIG),
        h1::BodyLen::Chunked => h1::read_body_chunked(&mut reader, MAX_CONFIG),
        h1::BodyLen::None => return Err(invalid()),
    }
    .map_err(|_| invalid())?;
    parse(&bytes, options.mtu)
}

pub(super) fn start(
    stream: &mut dyn SyncStream,
    path: &str,
    login: &GlobalProtect,
    end: Instant,
) -> Result<()> {
    let mut request = Zeroizing::new(format!("GET {path}?"));
    credentials(&mut request, login);
    request.push_str(" HTTP/1.1\r\n\r\n");
    let mut io = Handshake { io: stream, end };
    io.write_all(request.as_bytes())?;
    io.flush()?;
    drop(request);
    let mut marker = [0; 12];
    io.read_exact(&mut marker)?;
    if &marker != b"START_TUNNEL" {
        return Err(Error::auth("GlobalProtect tunnel refused"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpst_routes_constrain_destinations_and_gateway_dns() {
        let xml = br#"<response><ip-address>10.1.0.2</ip-address><mtu>0</mtu>
            <lifetime>600</lifetime><timeout>90</timeout>
            <dns><member>10.1.0.1</member><member>10.1.0.2</member><member>192.0.2.1</member><member>10.1.0.9</member></dns>
            <access-routes><member>10.1.0.0/24</member></access-routes>
            <exclude-access-routes><member>10.1.0.9/32</member></exclude-access-routes></response>"#;
        let cfg = parse(xml, 1360).unwrap();
        assert_eq!(cfg.path, TUNNEL);
        let s = cfg.settings;
        assert_eq!(s.mtu, 1360);
        assert_eq!(s.lifetime, Some(Duration::from_secs(90)));
        assert_eq!(s.dns, ["10.1.0.1:53".parse::<SocketAddr>().unwrap()]);
        assert!(s.accepts([10, 1, 0, 7].into()));
        assert!(!s.accepts([10, 1, 0, 9].into()));
        assert!(!s.accepts([192, 0, 2, 1].into()));
    }

    #[test]
    fn gpst_rejects_ambiguous_xml_external_paths_and_invalid_addresses() {
        let valid = "<ip-address>10.1.0.2</ip-address>";
        for field in [
            valid,
            "<error>expired</error>",
            "<need-tunnel>no</need-tunnel>",
            "<ip-address-v6>fd00::2/129</ip-address-v6>",
            "<ip-address-v6>::1</ip-address-v6>",
            "<mtu>1280</mtu><mtu>1280</mtu>",
            "<mtu>1024</mtu><ipv6-address>fd00::1</ipv6-address>",
            "<access-routes>10.0.0.0/8</access-routes>",
            "<exclude-access-routes><member>invalid</member></exclude-access-routes>",
            "<ssl-tunnel-url>//evil.test/request.sslvpn</ssl-tunnel-url>",
            "<ssl-tunnel-url>/a/../b.sslvpn</ssl-tunnel-url>",
            "<ssl-tunnel-url>/a?b.sslvpn</ssl-tunnel-url>",
            "<ssl-tunnel-url>/a&#10;X-Header.sslvpn</ssl-tunnel-url>",
        ] {
            assert!(
                parse(
                    format!("<response>{valid}{field}</response>").as_bytes(),
                    1400
                )
                .is_err(),
                "{field}"
            );
        }
        for xml in [
            "<response/>",
            "<response status='error'><ip-address>10.1.0.2</ip-address></response>",
            "<!DOCTYPE response [<!ENTITY ip '10.1.0.2'>]><response><ip-address>&ip;</ip-address></response>",
        ] {
            assert!(parse(xml.as_bytes(), 1400).is_err());
        }
    }
}
