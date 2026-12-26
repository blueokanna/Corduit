//! HTTP proxy outbound: `CONNECT` tunnelling, optionally over TLS (an
//! "HTTPS proxy").
//!
//! ```text
//! CONNECT host:port HTTP/1.1
//! Host: host:port
//! Proxy-Authorization: Basic <base64(user:pass)>
//!                                  -> HTTP/1.1 200 Connection Established
//! ```
//!
//! # One outbound, two transports
//!
//! An `https://` proxy is a TLS-wrapped HTTP/1.1 proxy: the proxy hop is
//! authenticated and encrypted while the tunnel stays opaque byte relay.
//! `tls: true` (or `security: tls`) selects it. The request, the auth header
//! and the relay are identical either way, so this is one type with an
//! optional transport rather than two files that would drift apart.
//!
//! # Why HTTP/1.1 and not h2
//!
//! A proxy that offers `h2` over ALPN expects `CONNECT` as an HTTP/2 request
//! and is entitled to treat HTTP/1.1 framing as a protocol error. The default
//! ALPN offer is `http/1.1` alone. If a custom offer results in another
//! protocol, reject it before sending any proxy credentials.
//!
//! # The over-read
//!
//! The response head ends at a blank line, and no read can stop exactly there.
//! Whatever the last read took past the delimiter already belongs to the
//! tunnel: the peer has sent it and will not send it again. Dropping it —
//! which `BufReader::into_inner` does — is invisible for request/response
//! protocols and fatal for greeting-first ones, where the server speaks before
//! the client does (MySQL, SMTP, SSH, FTP). The bytes are carried into a
//! [`PrefixedStream`](crate::common::stream::PrefixedStream) instead.
//!
//! # The latency probe and a second TLS layer
//!
//! `test_http_latency` measures the whole path: `CONNECT`, then a real HTTP
//! request through the tunnel, which for an `https://` test URL means a second
//! TLS handshake *inside* the tunnel. The inner TLS connector checks the
//! target certificate independently of the proxy's TLS settings.

use crate::common::shared_socket::SharedTcpStream;
use crate::common::stream::{BoxStream, PrefixedStream};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};
use crate::engine::tls::{AdvancedTlsOptions, ClientConfig, TlsConnector};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// TCP connect + `CONNECT` exchange budget.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest response head accepted: status line plus headers. The head is
/// entirely peer-controlled and a proxy has no reason to send more.
const MAX_HEAD: usize = 16 * 1024;

/// TLS parameters for an HTTPS proxy hop.
struct HttpTls {
    sni: String,
    skip_cert_verify: bool,
    alpn: Vec<String>,
    connector: TlsConnector,
    advanced: AdvancedTlsOptions,
}

/// HTTP outbound proxy (HTTP `CONNECT` tunnel), plain or TLS-wrapped.
pub struct HttpOutbound {
    uot: Option<super::uot::Client>,
    config: OutboundConfig,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: Option<HttpTls>,
}

impl HttpOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        use crate::engine::config::proxy_options::{HttpOptions, HttpTlsOptions};
        let HttpOptions {
            uot,
            server,
            port,
            username,
            password,
            tls,
        } = HttpOptions::parse(&config)?;
        let tls = if let Some(HttpTlsOptions {
            sni,
            skip_cert_verify,
            alpn,
            advanced,
        }) = tls
        {
            let connector = TlsConnector::new(ClientConfig {
                server_name: Some(sni.clone()),
                alpn: alpn.clone(),
                skip_cert_verify,
                enable_sni: true,
            })
            .map_err(|e| Error::Tls {
                message: format!("HTTP proxy TLS connector: {e}"),
                source: None,
            })?;

            Some(HttpTls {
                sni,
                skip_cert_verify,
                alpn,
                connector,
                advanced,
            })
        } else {
            None
        };

        Ok(Self {
            uot: uot.map(super::uot::Client::new),
            config,
            server,
            port,
            username,
            password,
            tls,
        })
    }

    fn connect_proxy(&self, timeout: Duration) -> Result<TcpStream> {
        crate::common::socket::connect_host(&self.server, self.port, timeout)
            .map_err(|e| Error::network_io("Failed to connect to HTTP proxy", e))
    }

    /// Wrap a dialled socket in the proxy hop's TLS layer.
    fn wrap_tls(&self, stream: SharedTcpStream) -> Result<BoxStream> {
        let Some(tls) = &self.tls else {
            return Ok(Box::new(stream) as BoxStream);
        };
        let transport = if tls.advanced.is_empty() {
            tls.connector
                .connect_shared(stream.socket(), &tls.sni, &[])
                .map(|(io, _)| io)
                .map_err(crate::engine::tls::handshake_error)
        } else {
            crate::engine::tls::connect_advanced_tls_shared(
                stream,
                &tls.sni,
                &tls.alpn,
                tls.skip_cert_verify,
                &tls.advanced,
            )
        }?;
        if transport
            .negotiated_protocol()
            .is_some_and(|p| p != b"http/1.1")
        {
            return Err(Error::protocol("HTTP CONNECT requires HTTP/1.1 ALPN"));
        }
        Ok(transport)
    }

    /// Send `CONNECT` for `target` and read the verdict, returning the bytes
    /// that were read past the response head.
    ///
    /// `deadline` bounds the read loop, not the transport: TLS streams install
    /// a short relay poll interval, and treating that poll as a failed
    /// handshake would break a proxy that takes two seconds to answer.
    pub(super) fn connect_over<S: Read + Write>(
        &self,
        stream: &mut S,
        target: &TargetAddr,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        let target_str = http_authority(target)?;
        let mut request = format!("CONNECT {target_str} HTTP/1.1\r\nHost: {target_str}\r\n");
        request.push_str("Proxy-Connection: keep-alive\r\n");
        if let (Some(user), Some(pass)) = (&self.username, &self.password) {
            let credentials = format!("{user}:{pass}");
            let encoded = courierust::courierust_crypto::base64::encode(credentials.as_bytes());
            request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        request.push_str("\r\n");

        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| Error::network_io("Failed to send CONNECT request", e))?;

        read_head(stream, deadline, |status, _| {
            if (200..300).contains(&status) {
                return Ok(());
            }
            Err(connect_failure(
                status,
                format!("HTTP CONNECT to {target_str} failed with status {status}"),
            ))
        })
    }

    pub(super) fn uot_version(&self) -> Option<crate::engine::config::proxy_options::UotVersion> {
        self.uot.as_ref().and_then(super::uot::Client::version)
    }

    fn udp_client(&self) -> Result<&super::uot::Client> {
        self.uot
            .as_ref()
            .ok_or_else(|| Error::protocol("HTTP CONNECT UDP-over-TCP is disabled"))
    }

    fn open_uot(&self, magic: &TargetAddr, end: Instant) -> Result<BoxStream> {
        self.open_tunnel(magic, crate::common::stream::handshake::left(end)?)
    }

    /// Establish a tunnel and return a stream positioned at the first
    /// tunnelled byte.
    fn open_tunnel(&self, target: &TargetAddr, timeout: Duration) -> Result<BoxStream> {
        self.open_with_cancel(target, timeout, &crate::common::CancellationToken::new())
    }

    fn open_with_cancel(
        &self,
        target: &TargetAddr,
        timeout: Duration,
        cancel: &crate::common::CancellationToken,
    ) -> Result<BoxStream> {
        use crate::common::stream::handshake::{interrupt_owned, left};
        super::tcp::check_cancelled(cancel)?;
        let deadline = Instant::now() + timeout;
        let tcp = self.connect_proxy(left(deadline)?)?;
        let guard = interrupt_owned(tcp, deadline, cancel)?;
        super::tcp::check_cancelled(cancel)?;
        let tcp = guard.socket.as_ref().clone();
        tcp.set_read_timeout(Some(left(deadline)?))?;
        tcp.set_write_timeout(Some(left(deadline)?))?;

        tracing::debug!(
            "HTTP proxy: connected to {}:{} for target {}",
            self.server,
            self.port,
            target
        );

        let stream = super::tcp::SocketHandshake::handshake_socket(self, tcp, target, deadline);
        super::tcp::check_cancelled(cancel)?;
        left(deadline)?;
        let stream = stream?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        tracing::debug!("HTTP proxy: tunnel established to {target}");
        Ok(stream)
    }

    fn establish(
        &self,
        mut stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        use crate::common::stream::handshake::Handshake;
        let leftover = self.connect_over(
            &mut Handshake {
                io: &mut *stream,
                end,
            },
            target,
            end,
        )?;
        Ok(if leftover.is_empty() {
            stream
        } else {
            Box::new(PrefixedStream::new(leftover, stream))
        })
    }
}

impl super::tcp::SocketHandshake for HttpOutbound {
    fn handshake_socket(
        &self,
        socket: SharedTcpStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.establish(self.wrap_tls(socket)?, target, end)
    }
}

impl super::StreamHandshake for HttpOutbound {
    fn accepts_target(&self, _: &TargetAddr) -> bool {
        self.tls.is_none()
    }

    fn tunnel_over(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        if self.tls.is_some() {
            return Err(Error::config(
                "HTTPS CONNECT requires the first relay position",
            ));
        }
        self.establish(stream, target, end)
    }
}

/// Keep the proxy's verdict intact through nested groups and static chains.
/// Retrying a refused request through another proxy can bypass its policy.
pub(super) fn connect_failure(status: u16, message: String) -> Error {
    match status {
        401 | 407 => Error::auth(message),
        400..=499 => std::io::Error::new(std::io::ErrorKind::PermissionDenied, message).into(),
        500..=599 => Error::network(message),
        _ => Error::protocol(message),
    }
}

pub(super) fn http_authority(target: &TargetAddr) -> Result<String> {
    // HTTP inbounds and probe URLs can carry an IPv6 literal as a bare host
    // with a separate port. The HTTP authority requires brackets around it.
    if let TargetAddr::Domain(host, _) = target
        && (host.is_empty()
            || host.len() > 255
            || host
                .bytes()
                .any(|b| b <= 32 || b == 127 || b"/?#@\\".contains(&b))
            || (host.contains([':', '[', ']'])
                && host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host)
                    .parse::<std::net::Ipv6Addr>()
                    .is_err()))
    {
        return Err(Error::protocol("Invalid HTTP CONNECT authority"));
    }
    Ok(match target {
        TargetAddr::Domain(host, port) if host.contains(':') && !host.starts_with('[') => {
            format!("[{host}]:{port}")
        }
        _ => target.to_string(),
    })
}

impl OutboundProxy for HttpOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Http(self, self.tls.is_some()))
    }

    fn connect(&self) -> Result<()> {
        use crate::common::stream::handshake::{interrupt_owned, left};
        let end = Instant::now() + HANDSHAKE_TIMEOUT;
        let tcp = self.connect_proxy(left(end)?)?;
        if self.tls.is_some() {
            let guard = interrupt_owned(tcp, end, &crate::common::CancellationToken::new())?;
            guard.socket.set_read_timeout(Some(left(end)?))?;
            guard.socket.set_write_timeout(Some(left(end)?))?;
            self.wrap_tls(guard.socket.as_ref().clone())?;
            left(end)?;
        }
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(uot) = &self.uot {
            uot.disconnect();
        }
        Ok(())
    }

    fn supports_udp(&self) -> bool {
        self.uot.is_some()
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.udp_client()?
            .exchange(target, data, |magic, end| self.open_uot(magic, end))
    }
    fn udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &std::sync::Arc<super::UdpReplySink>,
    ) -> Result<()> {
        self.udp_client()?
            .submit(target, data, sink, |magic, end| self.open_uot(magic, end))
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe =
            crate::common::http_probe::HttpProbe::new(test_url, timeout.min(HANDSHAKE_TIMEOUT))?;
        let target = TargetAddr::from(&probe);
        let tunnel = self.open_tunnel(&target, probe.remaining()?)?;
        probe.finish_stream(probe.bound_stream(tunnel))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::TcpDialer for HttpOutbound {
    fn dial_tcp(
        &self,
        cancel: &crate::common::CancellationToken,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        self.open_with_cancel(target, HANDSHAKE_TIMEOUT, cancel)
    }
}

// ---------------------------------------------------------------------------
// Response head
// ---------------------------------------------------------------------------

/// Validate the final response and preserve every byte read past its head.
/// Informational responses share the same byte limit and deadline. A 101
/// switches protocols and must be checked by the caller (MASQUE Upgrade).
///
/// An idle poll is retried until `deadline` rather than reported as a failure:
/// the transport under a TLS stream carries a short read timeout so the relay
/// can poll, and that timeout is not a statement about this handshake.
pub(super) fn read_head(
    stream: &mut dyn Read,
    deadline: Instant,
    validate: impl FnOnce(u16, &str) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let (mut start, mut scan) = (0, 0);
    loop {
        if Instant::now() >= deadline {
            return Err(Error::network(
                "timed out waiting for the HTTP proxy response head",
            ));
        }
        if let Some(offset) = find_head_end(&buf[scan..]) {
            let end = scan + offset;
            if end > MAX_HEAD {
                return Err(Error::protocol("HTTP proxy response head too large"));
            }
            let head = String::from_utf8_lossy(&buf[start..end]);
            let status = parse_status_line(&head)?;
            if status < 200 && status != 101 {
                start = end;
                scan = end;
                continue;
            }
            validate(status, &head)?;
            return Ok(buf.split_off(end));
        }
        if buf.len() >= MAX_HEAD {
            return Err(Error::protocol(format!(
                "HTTP proxy response head exceeded {MAX_HEAD} bytes without a blank line"
            )));
        }
        // Only a delimiter straddling the next read can start in old data.
        scan = start.max(buf.len().saturating_sub(3));
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(Error::network(
                    "HTTP proxy closed the connection before finishing its response head",
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if is_idle_poll(&e) => {
                if Instant::now() >= deadline {
                    return Err(Error::network(
                        "timed out waiting for the HTTP proxy response head",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(Error::network_io("Failed to read HTTP proxy response", e));
            }
        }
    }
}

/// Index just past the blank line that ends a head, if one is present.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Parse `HTTP/1.x <status>` and reject anything that is not an HTTP response.
fn parse_status_line(head: &str) -> Result<u16> {
    let line = head
        .split("\r\n")
        .next()
        .ok_or_else(|| Error::protocol("HTTP proxy sent an empty response"))?;
    let mut parts = line.split_ascii_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| Error::protocol("HTTP proxy response has no status line"))?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(Error::protocol(
            "the proxy's response does not start with an HTTP version",
        ));
    }
    let code = parts
        .next()
        .ok_or_else(|| Error::protocol("HTTP proxy response has no status code"))?;
    if code.len() != 3
        || !code.bytes().all(|c| c.is_ascii_digit())
        || !matches!(code.as_bytes()[0], b'1'..=b'5')
    {
        return Err(Error::protocol("Invalid HTTP proxy status code"));
    }
    code.parse::<u16>()
        .map_err(|_| Error::protocol(format!("HTTP proxy status code `{code}` is not a number")))
}

/// Whether the error is a socket timeout meaning "no bytes yet" rather than a
/// failure.
fn is_idle_poll(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::net::TcpListener;

    fn config(options: &[(&str, nextjson::Value)]) -> OutboundConfig {
        let mut map = HashMap::new();
        for (k, v) in options {
            map.insert((*k).to_string(), v.clone());
        }
        OutboundConfig {
            tag: "http-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Http,
            server: Some("127.0.0.1".to_string()),
            port: Some(8080),
            options: map,
        }
    }

    fn local(port: u16, options: &[(&str, nextjson::Value)]) -> OutboundConfig {
        let mut c = config(options);
        c.port = Some(port);
        c
    }

    fn string(value: &str) -> nextjson::Value {
        nextjson::Value::String(value.to_string())
    }

    #[test]
    fn a_plain_profile_stays_plaintext() {
        assert!(HttpOutbound::new(config(&[])).unwrap().tls.is_none());
    }

    #[test]
    fn tls_can_be_asked_for_by_flag_or_by_security() {
        for options in [
            vec![("tls", nextjson::Value::Bool(true))],
            vec![("security", string("TLS"))],
        ] {
            assert!(
                HttpOutbound::new(config(&options)).unwrap().tls.is_some(),
                "{options:?}"
            );
        }
    }

    #[test]
    fn an_explicit_false_wins_over_security_tls() {
        let out = HttpOutbound::new(config(&[
            ("tls", nextjson::Value::Bool(false)),
            ("security", string("tls")),
        ]))
        .unwrap();
        assert!(out.tls.is_none());
    }

    #[test]
    fn the_default_alpn_offer_is_http11_only() {
        let out = HttpOutbound::new(config(&[("tls", nextjson::Value::Bool(true))])).unwrap();
        let tls = out.tls.expect("tls");
        // Offering `h2` would let the peer answer CONNECT with HTTP/2 framing,
        // which this outbound does not speak.
        assert_eq!(tls.alpn, vec!["http/1.1".to_string()]);
        assert_eq!(tls.sni, "127.0.0.1", "SNI defaults to the server address");
    }

    #[test]
    fn sni_and_alpn_overrides_are_honoured() {
        let out = HttpOutbound::new(config(&[
            ("tls", nextjson::Value::Bool(true)),
            ("sni", string("proxy.example")),
            (
                "alpn",
                nextjson::Value::Array(vec![string("http/1.1"), string("h2")]),
            ),
        ]))
        .unwrap();
        let tls = out.tls.expect("tls");
        assert_eq!(tls.sni, "proxy.example");
        assert_eq!(tls.alpn, vec!["http/1.1".to_string(), "h2".to_string()]);
    }

    #[test]
    fn credentials_that_could_inject_a_header_are_refused() {
        let err = HttpOutbound::new(config(&[("username", string("a\r\nX-Evil: 1"))]))
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(err.contains("CR or LF"), "{err}");
        assert!(
            HttpOutbound::new(config(&[
                ("username", string("a")),
                ("password", string("b\nc")),
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_head_is_split_at_the_blank_line_and_the_rest_kept() {
        let raw = b"HTTP/1.1 200 Connection established\r\nServer: p\r\n\r\n\x16\x03\x01payload";
        let mut cursor = Cursor::new(raw.to_vec());
        let leftover = read_head(
            &mut cursor,
            Instant::now() + Duration::from_secs(1),
            |status, head| {
                assert!(head.starts_with("HTTP/1.1 200"));
                assert_eq!(status, 200);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(leftover, b"\x16\x03\x01payload");
    }

    #[test]
    fn a_head_that_never_ends_is_capped_rather_than_grown() {
        struct Endless;
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'A');
                Ok(buf.len())
            }
        }
        let err = read_head(
            &mut Endless,
            Instant::now() + Duration::from_secs(1),
            |_, _| Ok(()),
        )
        .map(|_| ())
        .unwrap_err()
        .to_string();
        assert!(err.contains("exceeded"), "{err}");
    }

    #[test]
    fn an_idle_poll_is_retried_until_the_deadline() {
        struct Idle;
        impl Read for Idle {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "poll"))
            }
        }
        let start = Instant::now();
        let err = read_head(&mut Idle, start + Duration::from_millis(30), |_, _| Ok(()))
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(start.elapsed() >= Duration::from_millis(25), "it must wait");
        assert!(err.contains("timed out"), "{err}");
    }

    #[test]
    fn a_connection_closed_before_the_head_is_an_error() {
        let mut empty = Cursor::new(Vec::new());
        let err = read_head(
            &mut empty,
            Instant::now() + Duration::from_secs(1),
            |_, _| Ok(()),
        )
        .map(|_| ())
        .unwrap_err()
        .to_string();
        assert!(err.contains("closed the connection"), "{err}");
    }

    #[test]
    fn malformed_status_lines_do_not_expose_peer_text() {
        let err = parse_status_line("SSH-2.0-OpenSSH_9.6\r\n\r\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not start with an HTTP version"), "{err}");
        assert!(!err.contains("OpenSSH"));
        assert!(parse_status_line("HTTP/1.1 099").is_err());
        assert!(parse_status_line("HTTP/1.1 600").is_err());
        assert!(parse_status_line("HTTP/1.1 abc").is_err());
        assert!(parse_status_line("HTTP/fake 200 OK").is_err());
        assert!(parse_status_line("HTTP/1.1 0200 OK").is_err());
        assert!(parse_status_line("").is_err());
        assert_eq!(parse_status_line("HTTP/1.1 200 OK").unwrap(), 200);
    }

    #[test]
    fn informational_heads_share_limits_and_preserve_the_final_prefix_at_every_split() {
        let input = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: test\r\n\r\nHTTP/1.1 201 Created\r\n\r\n\x00\xffdata";
        for split in 0..=input.len() {
            let mut stream = input[..split].chain(&input[split..]);
            let mut prefix = read_head(
                &mut stream,
                Instant::now() + Duration::from_secs(1),
                |status, head| {
                    assert_eq!(status, 201);
                    assert_eq!(head, "HTTP/1.1 201 Created\r\n\r\n");
                    Ok(())
                },
            )
            .unwrap();
            stream.read_to_end(&mut prefix).unwrap();
            assert_eq!(prefix, b"\x00\xffdata");
        }
        let mut repeated = Cursor::new(b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(800));
        assert!(matches!(
            read_head(
                &mut repeated,
                Instant::now() + Duration::from_secs(1),
                |_, _| panic!()
            ),
            Err(Error::Protocol { .. })
        ));
    }

    /// The full path over a real socket, including the over-read: the fake
    /// proxy answers the CONNECT and *immediately* pushes a greeting, exactly
    /// as a MySQL or SSH server behind it would.
    #[test]
    fn a_tunnel_keeps_the_bytes_read_past_the_connect_response() {
        let target = TargetAddr::Domain("2001:db8::42".to_string(), 3306);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut b = [0u8; 1];
            while sock.read_exact(&mut b).is_ok() {
                seen.push(b[0]);
                if seen.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&seen).to_string();
            assert!(
                head.starts_with("CONNECT [2001:db8::42]:3306 HTTP/1.1"),
                "{head}"
            );
            assert!(head.contains("\r\nHost: [2001:db8::42]:3306\r\n"), "{head}");
            assert!(head.contains("Proxy-Authorization: Basic "), "{head}");
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n\x4a\x00\x00\x00GREETING")
                .unwrap();
        });

        let out = HttpOutbound::new(local(
            port,
            &[("username", string("u")), ("password", string("p"))],
        ))
        .unwrap();

        let mut tunnel = out
            .tcp_dialer()
            .unwrap()
            .dial_tcp(&crate::common::CancellationToken::new(), &target)
            .unwrap();
        let mut greeting = [0u8; 12];
        tunnel.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"\x4a\x00\x00\x00GREETING");
    }

    /// A greeting-first service reached over an **HTTP/1.1** tunnel, where the
    /// probe can wrap the socket: the CONNECT head is already consumed, and
    /// the GET on top of it is what gets measured.
    #[test]
    fn an_http_probe_reports_an_http_status() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut b = [0u8; 1];
            while sock.read_exact(&mut b).is_ok() {
                seen.push(b[0]);
                if seen.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            // Then read the tunnelled GET and answer 204.
            let mut get = Vec::new();
            let mut b = [0u8; 1];
            while sock.read_exact(&mut b).is_ok() {
                get.push(b[0]);
                if get.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&get).to_string();
            assert!(text.starts_with("GET /generate_204 HTTP/1.1"), "{text}");
            let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
        });

        let out = HttpOutbound::new(local(port, &[])).unwrap();
        let elapsed = out
            .test_http_latency(
                "http://cp.cloudflare.com/generate_204",
                Duration::from_secs(5),
            )
            .unwrap();
        assert!(elapsed < Duration::from_secs(5));
    }

    #[test]
    fn cancellation_interrupts_plain_connect_and_the_proxy_tls_handshake() {
        use crate::common::CancellationToken;
        use crate::engine::outbound::{TcpDialer, test_peer};
        for tls in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy = HttpOutbound::new(local(
                listener.local_addr().unwrap().port(),
                &[("tls", tls.into())],
            ))
            .unwrap();
            let cancel = CancellationToken::new();
            let token = cancel.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let result = proxy.dial_tcp(&token, &TargetAddr::Domain("target.test".into(), 443));
                tx.send(result.err().unwrap().to_string()).unwrap();
            });
            let mut peer = test_peer::accept(&listener, Duration::from_secs(5));
            let expected: &[u8] = if tls {
                b"\x16\x03"
            } else {
                b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\nProxy-Connection: keep-alive\r\n\r\n"
            };
            let mut wire = vec![0; expected.len()];
            peer.read_exact(&mut wire).unwrap();
            assert_eq!(wire, expected);
            cancel.cancel();
            let error = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(error.contains("cancelled"), "tls={tls}: {error}");
            worker.join().unwrap();
        }
    }

    #[test]
    fn https_handshake_cancellation_expires_before_the_established_tunnel() {
        use crate::common::CancellationToken;
        use crate::engine::outbound::{TcpDialer, test_peer, test_tls};
        use courierust::courierust_io::{BufReader, Write as CourierWrite};
        for complete in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut proxy = HttpOutbound::new(local(
                listener.local_addr().unwrap().port(),
                &[("tls", true.into()), ("sni", string("localhost"))],
            ))
            .unwrap();
            proxy
                .tls
                .as_mut()
                .unwrap()
                .connector
                .trust_fixture(test_tls::CERT);
            let cancel = CancellationToken::new();
            let token = cancel.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let result = proxy.dial_tcp(&token, &TargetAddr::Domain("target.test".into(), 443));
                assert!(tx.send(result).is_ok());
            });
            let socket = test_peer::accept(&listener, Duration::from_secs(5));
            let acceptor = test_tls::acceptor(b"http/1.1");
            let mut tls = acceptor.accept(&socket, &socket).unwrap();
            let mut reader = BufReader::new(&mut tls, 4096);
            assert_eq!(
                reader.read_until(b'\n', 1024).unwrap(),
                b"CONNECT target.test:443 HTTP/1.1\r\n"
            );
            while reader.read_until(b'\n', 1024).unwrap() != b"\r\n" {}
            if complete {
                tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                tls.flush().unwrap();
                let mut tunnel = rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
                assert_eq!(cancel.pending_hooks(), 0);
                cancel.cancel();
                tunnel
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                tls.write_all(b"pong").unwrap();
                tls.flush().unwrap();
                let mut reply = [0; 4];
                tunnel.read_exact(&mut reply).unwrap();
                assert_eq!(&reply, b"pong");
            } else {
                cancel.cancel();
                assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap().is_err());
            }
            worker.join().unwrap();
        }
    }

    #[test]
    fn https_proxy_probes_verify_the_destination_and_its_final_status() {
        use crate::engine::outbound::test_tls;
        use courierust::courierust_io::{BufReader, Write as CourierWrite};
        for scheme in ["https", "http"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut proxy = HttpOutbound::new(local(
                listener.local_addr().unwrap().port(),
                &[
                    ("tls", nextjson::Value::Bool(true)),
                    ("sni", string("localhost")),
                ],
            ))
            .unwrap();
            proxy
                .tls
                .as_mut()
                .unwrap()
                .connector
                .trust_fixture(test_tls::CERT);
            let server = std::thread::spawn(move || {
                let socket = listener.accept().unwrap().0;
                socket
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let acceptor = test_tls::acceptor(b"http/1.1");
                let mut tls = acceptor.accept(&socket, &socket).unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                let line = reader.read_until(b'\n', 1024).unwrap();
                assert!(line.starts_with(b"CONNECT target.invalid:"));
                while reader.read_until(b'\n', 1024).unwrap() != b"\r\n" {}
                tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                tls.flush().unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                if scheme == "https" {
                    // The destination must see TLS even inside the outer TLS tunnel.
                    assert_eq!(reader.read_exact(2).unwrap(), [0x16, 3]);
                    return;
                }
                assert_eq!(
                    reader.read_until(b'\n', 1024).unwrap(),
                    b"GET /path?v=1 HTTP/1.1\r\n"
                );
                tls.write_all(b"HTTP/1.1 503 Unavailable\r\n\r\n").unwrap();
                tls.flush().unwrap();
            });
            let err = proxy
                .test_http_latency(
                    &format!("{scheme}://target.invalid/path?v=1"),
                    Duration::from_secs(5),
                )
                .unwrap_err()
                .to_string();
            server.join().unwrap();
            assert!(
                err.contains(if scheme == "https" {
                    "Probe TLS handshake failed"
                } else {
                    "HTTP 503"
                }),
                "{err}"
            );
        }
    }

    #[test]
    fn a_rejected_connect_names_the_status() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut b = [0u8; 1];
            while sock.read_exact(&mut b).is_ok() {
                seen.push(b[0]);
                if seen.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        });

        let out = HttpOutbound::new(local(port, &[])).unwrap();
        let err = out
            .open_tunnel(
                &TargetAddr::Ip("1.2.3.4:80".parse().unwrap()),
                Duration::from_secs(5),
            )
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(err, Error::Auth { username: None, .. }));
        assert!(err.to_string().contains("407"), "{err}");
    }
}
