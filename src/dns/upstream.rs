//! Upstream server strings: what an operator writes, and what RecurseX needs.
//!
//! A profile names its resolvers with a scheme and an optional port:
//!
//! | Spelling | Transport |
//! |---|---|
//! | `8.8.8.8`, `8.8.8.8:53`, `8.8.8.8@53` | UDP |
//! | `udp://8.8.8.8`, `tcp://8.8.8.8:53` | UDP / TCP |
//! | `system://physical` | UDP to the current physical network's DNS servers |
//! | `tls://dns.google`, `tls://8.8.8.8:853#dns.google` | DoT |
//! | `https://dns.google/dns-query` | DoH |
//! | `h3://dns.google/dns-query` | DoH3 |
//! | `quic://dns.adguard.com` | DoQ |
//! | `masque://192.0.2.1/192.0.2.53:53#proxy.example` | DNS via CONNECT-UDP |
//!
//! [`crate::dns::engine_resolver`] resolves each upstream hostname before
//! building one RecurseX forwarder per address. An explicit `#name` sets the
//! TLS verification identity. Otherwise the identity is the configured host.
//! An IP identity must match the pinned address. No parsing step performs I/O.

use std::fmt;
use std::net::IpAddr;

use recurse_x::Error;
use recurse_x::forward::Forwarder;
use recurse_x::upstream::{Endpoint, Proto};

/// The transport an upstream string names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamProtocol {
    /// Host-supplied physical DNS addresses, expanded when building a resolver.
    Physical,
    /// Plain DNS over UDP.
    Udp,
    /// Plain DNS over TCP (length-prefixed).
    Tcp,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484), over HTTP/1.1 or HTTP/2.
    Https,
    /// DNS over HTTPS over HTTP/3.
    Http3,
    /// DNS over QUIC (RFC 9250).
    Quic,
    /// DNS through an authenticated CONNECT-UDP proxy (RFC 9298).
    Masque,
}

impl UpstreamProtocol {
    /// The scheme as it is written in a profile.
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Physical => "system",
            UpstreamProtocol::Udp => "udp",
            UpstreamProtocol::Tcp => "tcp",
            UpstreamProtocol::Tls => "tls",
            UpstreamProtocol::Https => "https",
            UpstreamProtocol::Http3 => "h3",
            UpstreamProtocol::Quic => "quic",
            UpstreamProtocol::Masque => "masque",
        }
    }

    /// The port used when the string names none.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Physical | Self::Udp | Self::Tcp => 53,
            UpstreamProtocol::Tls | UpstreamProtocol::Quic => 853,
            UpstreamProtocol::Https | UpstreamProtocol::Http3 | UpstreamProtocol::Masque => 443,
        }
    }

    /// Whether the transport is encrypted, and therefore needs an identity to
    /// verify the peer against.
    pub fn is_encrypted(self) -> bool {
        !matches!(self, Self::Physical | Self::Udp | Self::Tcp)
    }

    /// Whether the scheme carries a URI path.
    pub fn takes_path(self) -> bool {
        matches!(self, Self::Https | Self::Http3 | Self::Masque)
    }

    fn from_scheme(scheme: &str) -> Option<Self> {
        Some(match scheme {
            "udp" => UpstreamProtocol::Udp,
            "tcp" => UpstreamProtocol::Tcp,
            "tls" => UpstreamProtocol::Tls,
            "https" => UpstreamProtocol::Https,
            "h3" => UpstreamProtocol::Http3,
            "quic" => UpstreamProtocol::Quic,
            "masque" => UpstreamProtocol::Masque,
            _ => return None,
        })
    }
}

impl fmt::Display for UpstreamProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.scheme())
    }
}

/// One upstream server, split into the pieces this crate reasons about.
#[derive(Clone, PartialEq, Eq)]
pub struct Upstream {
    protocol: UpstreamProtocol,
    host: String,
    port: u16,
    path: Option<String>,
    tls_name: Option<String>,
}

impl Upstream {
    pub const PHYSICAL: &'static str = "system://physical";

    /// Parse one upstream string.
    ///
    /// The address is *not* required to be an IP literal here — resolving that
    /// is the caller's job, because only the caller knows where to get an
    /// address from. Use [`Upstream::needs_bootstrap`] to find out.
    pub fn parse(s: &str) -> recurse_x::Result<Self> {
        let s = s.trim();
        if s == Self::PHYSICAL {
            return Ok(Self {
                protocol: UpstreamProtocol::Physical,
                host: String::new(),
                port: 53,
                path: None,
                tls_name: None,
            });
        }
        if s.is_empty() {
            return Err(Error::config("empty upstream string"));
        }

        let (rest, tls_name) = match s.split_once('#') {
            Some((rest, name)) if is_plausible_host(name) => (rest, Some(name.to_owned())),
            Some(_) => return Err(Error::config("invalid upstream TLS identity")),
            None => (s, None),
        };
        let (protocol, rest) = match rest.split_once("://") {
            Some((scheme, rest)) => (
                UpstreamProtocol::from_scheme(&scheme.to_ascii_lowercase())
                    .ok_or_else(|| Error::config("unsupported DNS upstream scheme"))?,
                rest,
            ),
            None => (UpstreamProtocol::Udp, rest),
        };
        if !protocol.is_encrypted() && tls_name.is_some() {
            return Err(Error::config("plain DNS cannot specify a TLS identity"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) if protocol.takes_path() => (&rest[..i], Some(rest[i..].to_owned())),
            Some(_) => return Err(Error::config("unexpected DNS upstream path")),
            None => (rest, None),
        };
        let (host, port) = split_authority(authority)
            .ok_or_else(|| Error::config("invalid DNS upstream address or port"))?;
        if !is_plausible_host(host) {
            return Err(Error::config("invalid DNS upstream hostname or IP literal"));
        }
        let upstream = Self {
            protocol,
            host: host.to_owned(),
            port: port.unwrap_or_else(|| protocol.default_port()),
            path,
            tls_name,
        };
        // Only an IP identity needs an address for offline validation. Check
        // it again against every actual bootstrap result before publication.
        let address = host
            .parse()
            .ok()
            .or_else(|| upstream.tls_name()?.parse().ok())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        upstream.forwarder(address)?;
        Ok(upstream)
    }

    pub(super) fn forwarder(&self, address: IpAddr) -> recurse_x::Result<Forwarder> {
        let proto = match self.protocol {
            UpstreamProtocol::Physical => {
                return Err(Error::config("expected a physical DNS snapshot"));
            }
            UpstreamProtocol::Udp => Proto::Udp,
            UpstreamProtocol::Tcp => Proto::Tcp,
            UpstreamProtocol::Tls => Proto::Tls,
            UpstreamProtocol::Https => Proto::DoH,
            UpstreamProtocol::Http3 => Proto::DoH3,
            UpstreamProtocol::Quic => Proto::DoQ,
            UpstreamProtocol::Masque => {
                let proxy = self
                    .host
                    .parse::<IpAddr>()
                    .map_err(|_| Error::config("MASQUE proxy must be an IP literal"))?;
                let identity = self
                    .tls_name
                    .as_deref()
                    .ok_or_else(|| Error::config("MASQUE requires an explicit TLS identity"))?;
                let target = self
                    .path()
                    .and_then(|path| path.strip_prefix('/'))
                    .filter(|target| !target.contains('%'))
                    .and_then(|target| target.parse::<std::net::SocketAddr>().ok())
                    .ok_or_else(|| {
                        Error::config("MASQUE requires a numeric DNS target and port")
                    })?;
                if proxy != address
                    || !unicast(proxy)
                    || !unicast(target.ip())
                    || target.port() == 0
                {
                    return Err(Error::config("invalid MASQUE proxy or DNS target"));
                }
                let forwarder = Forwarder::masque((proxy, self.port).into(), identity, target);
                forwarder
                    .validate()
                    .map_err(|_| Error::config("invalid MASQUE endpoint or TLS identity"))?;
                return Ok(forwarder);
            }
        };
        let endpoint = Endpoint::new(address, self.port, proto);
        let mut forwarder = match self.tls_name() {
            Some(name) => {
                if proto == Proto::DoQ
                    && (name.contains('_') || name.parse::<IpAddr>().is_ok_and(|ip| ip != address))
                {
                    return Err(Error::config("invalid DoQ server identity"));
                }
                Forwarder::encrypted(endpoint, name)
            }
            None => Forwarder::plain(endpoint),
        };
        // RecurseX treats a bare slash as the default /dns-query endpoint.
        if let Some(path) = self.path().filter(|path| *path != "/") {
            forwarder = forwarder.with_path(path);
        }
        forwarder.validate().map_err(|_| {
            Error::config("invalid DNS transport, TLS identity or DoH path for this endpoint")
        })?;
        Ok(forwarder)
    }

    /// The transport.
    pub fn protocol(&self) -> UpstreamProtocol {
        self.protocol
    }

    /// The configured host: an IP literal or a name.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The configured port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The URI path, for the schemes that carry one.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The identity a certificate is verified against — `Some` exactly when the
    /// transport is encrypted.
    ///
    /// Defaults to the configured host when the profile omits `#name`.
    pub fn tls_name(&self) -> Option<&str> {
        if self.protocol.is_encrypted() {
            Some(self.tls_name.as_deref().unwrap_or(&self.host))
        } else {
            None
        }
    }

    /// Whether the host is already an address, so no lookup stands between this
    /// resolver and its first query.
    pub fn is_literal(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    /// Whether reaching this server requires resolving its own name first.
    ///
    /// A `true` here is not a problem to report, it is a dependency to break:
    /// `default-nameserver` exists to break it, and the system resolver is the
    /// documented last resort when the profile names none.
    pub fn needs_bootstrap(&self) -> bool {
        self.protocol != UpstreamProtocol::Physical && !self.is_literal()
    }

    /// Render the string RecurseX's config parser accepts, with the host
    /// replaced by `address`.
    ///
    /// Supply the bootstrap result for a hostname or `None` to retain the
    /// configured host. The resulting string may contain credentials.
    pub fn render(&self, address: Option<IpAddr>) -> String {
        if self.protocol == UpstreamProtocol::Physical {
            return Self::PHYSICAL.to_owned();
        }
        match address {
            Some(ip) => self.render_host(&bracket(ip)),
            None => self.render_host(&bracket_or_host(&self.host)),
        }
    }

    fn render_host(&self, host: &str) -> String {
        let mut out = String::with_capacity(64);
        out.push_str(self.protocol.scheme());
        out.push_str("://");
        out.push_str(host);
        out.push(':');
        out.push_str(&self.port.to_string());
        if let Some(path) = &self.path {
            out.push_str(path);
        }
        if let Some(name) = self.tls_name() {
            out.push('#');
            out.push_str(name);
        }
        out
    }
}

fn unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

/// An IPv6 literal must be bracketed, or its last colon reads as a port
/// separator — so an unbracketed one is not a cosmetic problem but a different
/// server: `2001:db8::1` with the default port renders as
/// `2001:db8::1:853`, and every parser in this stack would read port `853`
/// from it, which happens to be right for `tls://` and wrong for everything
/// else.
fn bracket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// [`bracket`] for a host that is still a string, leaving names untouched.
fn bracket_or_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) => bracket(ip),
        Err(_) => host.to_string(),
    }
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("protocol", &self.protocol)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Upstream {
    /// Full configuration text. DoH paths may carry credentials.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(None))
    }
}

/// Whether `host` could name a server at all.
///
/// An address is an IP literal or a hostname; anything else — a space, a
/// control character, a stray `%` — is a typo, and reporting it as "a hostname
/// that could not be resolved" would send the operator to the wrong layer.
/// The accepted set is deliberately narrow: the characters a hostname may
/// carry in practice.
fn is_plausible_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (host.len() <= 253
            && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }))
}

/// Split `host[:port]` or `host@port`, tolerating a bracketed IPv6 literal.
fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let port = |text: &str| {
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse::<u16>().ok().filter(|&value| value != 0)
    };
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        return match tail {
            "" => Some((host, None)),
            _ => Some((host, Some(port(tail.strip_prefix([':', '@'])?)?))),
        };
    }
    if let Some((host, text)) = authority.rsplit_once('@') {
        return Some((host, Some(port(text)?)));
    }
    // An unbracketed IPv6 literal has no port suffix.
    if let Some((host, text)) = authority.rsplit_once(':')
        && !host.contains(':')
    {
        return Some((host, Some(port(text)?)));
    }
    Some((authority, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(s: &str) -> Upstream {
        Upstream::parse(s).unwrap_or_else(|e| panic!("{s:?} should parse: {e}"))
    }

    fn render_of(s: &str, address: Option<&str>) -> String {
        parsed(s).render(address.map(|a| a.parse().expect("address literal")))
    }

    #[test]
    fn a_bare_address_is_plain_udp() {
        let u = parsed("8.8.8.8");
        assert_eq!(u.protocol(), UpstreamProtocol::Udp);
        assert_eq!(u.host(), "8.8.8.8");
        assert_eq!(u.port(), 53);
        assert!(u.is_literal());
        assert!(!u.needs_bootstrap());
        assert_eq!(u.render(None), "udp://8.8.8.8:53");
    }

    #[test]
    fn ports_are_accepted_after_a_colon_or_an_at() {
        assert_eq!(parsed("8.8.8.8:5353").port(), 5353);
        assert_eq!(parsed("8.8.8.8@5353").port(), 5353);
        assert_eq!(parsed("udp://8.8.8.8:5353").port(), 5353);
        assert_eq!(parsed("tcp://8.8.8.8").port(), 53);
        assert_eq!(parsed("tls://8.8.8.8").port(), 853);
        assert_eq!(parsed("quic://8.8.8.8").port(), 853);
        assert_eq!(parsed("https://8.8.8.8/dns-query").port(), 443);
        assert_eq!(parsed("h3://8.8.8.8/dns-query").port(), 443);
    }

    /// The previous parser split on the last colon and could not read an IPv6
    /// literal at all; `::1` became host `::` port `1`.
    #[test]
    fn ipv6_literals_are_read_and_rendered_in_brackets() {
        let u = parsed("tls://[2001:db8::1]:853#dns.example");
        assert_eq!(u.host(), "2001:db8::1");
        assert_eq!(u.port(), 853);
        assert_eq!(u.tls_name(), Some("dns.example"));
        assert_eq!(u.render(None), "tls://[2001:db8::1]:853#dns.example");

        let bare = parsed("2606:4700:4700::1111");
        assert_eq!(bare.host(), "2606:4700:4700::1111");
        assert_eq!(bare.port(), 53);
        assert_eq!(bare.render(None), "udp://[2606:4700:4700::1111]:53");
        assert_eq!(bare.to_string(), "udp://[2606:4700:4700::1111]:53");

        let unbracketed = Upstream::parse("udp://2606:4700:4700::1111:53").expect("parses");
        assert_eq!(unbracketed.host(), "2606:4700:4700::1111:53");
        assert_eq!(unbracketed.port(), 53);
    }

    #[test]
    fn a_hostname_upstream_needs_a_bootstrap_and_renders_with_one() {
        let u = parsed("https://dns.google/dns-query");
        assert_eq!(u.protocol(), UpstreamProtocol::Https);
        assert_eq!(u.host(), "dns.google");
        assert_eq!(u.path(), Some("/dns-query"));
        assert!(u.needs_bootstrap());
        assert_eq!(u.tls_name(), Some("dns.google"));
        assert_eq!(
            u.render(Some("8.8.8.8".parse().unwrap())),
            "https://8.8.8.8:443/dns-query#dns.google"
        );
    }

    /// The rendered form must be exactly what RecurseX's own parser accepts —
    /// that round trip is the whole contract of this module.
    #[test]
    fn every_rendering_round_trips_through_recursex() {
        let cases: &[(&str, Option<&str>)] = &[
            ("8.8.8.8", None),
            ("1.1.1.1:5353", None),
            ("udp://1.1.1.1@5353", None),
            ("tcp://1.1.1.1:53", None),
            ("tls://dns.google", Some("8.8.8.8")),
            ("tls://1.1.1.1#one.one.one.one", None),
            ("https://dns.google/dns-query", Some("8.8.8.8")),
            ("https://1.1.1.1/dns-query#one.one.one.one", None),
            ("https://dns.google", Some("8.8.8.8")),
            ("https://dns.test/", Some("192.0.2.53")),
            (
                "https://dns.test/custom?client=abc#tls.test",
                Some("2001:db8::53"),
            ),
            ("h3://dns.google/dns-query", Some("8.8.8.8")),
            ("quic://dns.adguard.com", Some("94.140.14.14")),
            ("tls://[2001:db8::1]:853#dns.example", None),
            ("https://[2001:db8::1]/dns-query#dns.example", None),
            (
                "masque://[2001:db8::5]/[2001:db8::53]:5353#proxy.test",
                None,
            ),
            ("masque://192.0.2.4:9443/192.0.2.53:53#proxy.test", None),
        ];

        for (input, address) in cases {
            let upstream = parsed(input);
            let rendered = render_of(input, *address);
            assert_eq!(
                upstream.render(address.map(|a| a.parse().unwrap())),
                rendered
            );
            let expected = recurse_x::config::parse_upstream(&rendered).unwrap_or_else(|e| {
                panic!("{input:?} rendered as {rendered:?}, which RecurseX rejects: {e}")
            });
            let actual = upstream.forwarder(expected.endpoint.ip).unwrap();
            assert_eq!(actual.endpoint, expected.endpoint);
            assert_eq!(actual.host, expected.host);
            assert_eq!(actual.path, expected.path);
            assert_eq!(actual.target, expected.target);
        }
    }

    #[test]
    fn a_path_on_a_scheme_that_has_none_is_rejected() {
        for input in [
            "udp://8.8.8.8/dns-query",
            "tcp://8.8.8.8/x",
            "tls://8.8.8.8/dns-query",
        ] {
            assert!(
                Upstream::parse(input).is_err(),
                "{input} should be rejected"
            );
        }
    }

    #[test]
    fn a_tls_identity_on_a_plain_transport_is_rejected() {
        assert!(Upstream::parse("udp://8.8.8.8#dns.google").is_err());
        assert!(Upstream::parse("tcp://8.8.8.8#dns.google").is_err());
    }

    #[test]
    fn malformed_strings_are_rejected_with_a_reason() {
        assert!(Upstream::parse("").is_err());
        assert!(Upstream::parse("   ").is_err());
        assert!(Upstream::parse("https://8.8.8.8#").is_err());
        assert!(Upstream::parse("ftp://8.8.8.8").is_err());
        assert!(Upstream::parse("https://").is_err());
        assert!(Upstream::parse("udp://8.8.8.8:0").is_err());
        // A space can appear in neither an address nor a hostname; reporting it
        // as an unresolvable hostname would send the operator to the wrong
        // layer.
        assert!(Upstream::parse("not a dns server").is_err());
        assert!(Upstream::parse("dns.google/").is_err());
    }

    /// A profile that omits `#name` still gets a usable string: the host
    /// becomes the identity, which is what the previous implementation sent.
    #[test]
    fn a_missing_tls_name_falls_back_to_the_host() {
        assert_eq!(parsed("tls://1.1.1.1").tls_name(), Some("1.1.1.1"));
        assert_eq!(
            parsed("quic://dns.adguard.com").tls_name(),
            Some("dns.adguard.com")
        );
        // ...and a plain transport has no identity at all.
        assert_eq!(parsed("1.1.1.1").tls_name(), None);
        assert_eq!(parsed("tcp://1.1.1.1").tls_name(), None);
    }

    #[test]
    fn rejects_invalid_endpoints_before_bootstrap_without_echoing_doh_secrets() {
        for invalid in [
            "https://dns.test:abc/private-token",
            "dns.test:",
            "masque://proxy.test/192.0.2.53:53#proxy.test",
            "masque://192.0.2.1/192.0.2.53:53",
            "masque://192.0.2.1/192.0.2.53:0#proxy.test",
            "masque://192.0.2.1/224.0.0.1:53#proxy.test",
            "masque://192.0.2.1/[fe80::1%2]:53#proxy.test",
            "masque://192.0.2.1/dns.test:53#proxy.test",
            "masque://192.0.2.1/192.0.2.53:53#192.0.2.2",
            "masque://192.0.2.1/192.0.2.53:53?private-token#proxy.test",
            "tcp://dns.test:65536",
            "udp://dns.test@+53",
            "tcp://[dns.test]:53",
            "2001:db8:::53",
            "dns..test",
            "https://private-token@dns.test/dns-query",
            "https://user:private-token@dns.test/dns-query",
            &format!("{}.test", "x".repeat(64)),
            "https://dns.test/path with spaces",
            "h3://dns.test/path\\segment",
            "https://dns.test/path\r\nX-Header: private-token",
            "tls://1.1.1.1#1.0.0.1",
            "quic://dns.test#bad#identity",
            "tls://dns.test#bad..test",
            &format!("https://dns.test/{}", "x".repeat(8192)),
        ] {
            let err = Upstream::parse(invalid).expect_err("invalid upstream");
            assert!(!err.to_string().contains("private-token"));
        }
        let upstream = parsed("https://dns.test/private-token/dns-query?id=private-token");
        assert!(!format!("{upstream:?}").contains("private-token"));
        assert_eq!(
            upstream.path(),
            Some("/private-token/dns-query?id=private-token")
        );
    }

    #[test]
    fn the_scheme_is_case_insensitive() {
        assert_eq!(parsed("TLS://dns.google").protocol(), UpstreamProtocol::Tls);
        assert_eq!(
            parsed("HTTPS://dns.google/dns-query").protocol(),
            UpstreamProtocol::Https
        );
    }

    #[test]
    fn display_is_the_config_as_written() {
        assert_eq!(
            parsed("tls://1.1.1.1#one.one.one.one").to_string(),
            "tls://1.1.1.1:853#one.one.one.one"
        );
        // A hostname cannot be rendered for RecurseX yet, so `Display` shows it
        // as configured rather than inventing an address for it.
        assert_eq!(
            parsed("https://dns.google/dns-query").to_string(),
            "https://dns.google:443/dns-query#dns.google"
        );
    }
}
