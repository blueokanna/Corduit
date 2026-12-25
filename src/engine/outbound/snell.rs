//! Snell v3–v6 client for TCP and UDP.

mod udp;

use super::udp_sessions::UdpSessions;
use super::{OutboundProxy, RelayEntry, TargetAddr, TcpDialer, TcpHop, UdpReplySink, tcp};
use crate::common::CancellationToken;
use crate::common::stream::handshake::{BoundedStream, cancel_handshake, left};
use crate::common::stream::{BoxStream, SyncStream};
use crate::engine::config::OutboundConfig;
#[cfg(test)]
use crate::engine::config::snell_options::DEFAULT_TLS_OBFS_HOST;
use crate::engine::config::snell_options::{SnellConfig, SnellObfs, SnellOptions};
use crate::engine::error::{Error, Result};
use crate::protocol::obfs::{HttpObfsStream, TlsObfsStream};
use crate::protocol::salts::SaltHistory;
use crate::protocol::snell::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, COMMAND_PING, COMMAND_UDP, MAX_PAYLOAD_LEN,
    REQUEST_VERSION, SnellStream, V6Codec,
};
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::debug;

/// TCP connect budget.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub struct SnellOutbound {
    tag: String,
    settings: SnellConfig,
    v6: Option<V6Codec>,
    salts: Arc<SaltHistory>,
    sessions: Option<UdpSessions<udp::Session>>,
}

impl SnellOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let SnellOptions { settings, udp } = SnellOptions::parse(&config)?;
        debug!(
            "Creating Snell outbound: server={}:{}, version={}, obfs={:?}",
            settings.server, settings.port, settings.version, settings.obfs
        );

        Ok(Self {
            tag: config.tag,
            v6: settings
                .v6_mode
                .map(|mode| V6Codec::new(mode, settings.psk.as_bytes())),
            settings,
            salts: Arc::default(),
            sessions: udp.then(UdpSessions::new),
        })
    }

    /// The parsed settings, for introspection and tests.
    pub fn snell_config(&self) -> &SnellConfig {
        &self.settings
    }

    fn dial(&self, timeout: Duration) -> Result<TcpStream> {
        let stream =
            crate::common::socket::connect_host(&self.settings.server, self.settings.port, timeout)
                .map_err(|e| Error::network_io("Failed to connect to Snell server", e))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| Error::network(format!("set read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| Error::network(format!("set write timeout: {e}")))?;

        Ok(stream)
    }

    fn transport(
        &self,
        stream: impl SyncStream + 'static,
        deadline: Instant,
    ) -> Result<SnellStream> {
        let stream = BoundedStream::new(stream, deadline);
        let inner: BoxStream = match &self.settings.obfs {
            SnellObfs::None => Box::new(stream),
            SnellObfs::Http { host, uri } => Box::new(
                HttpObfsStream::snell(Box::new(stream), host.clone(), uri.clone())
                    .map_err(|e| Error::config(format!("Snell obfs: {e}")))?,
            ),
            SnellObfs::Tls { host } => Box::new(
                TlsObfsStream::new(Box::new(stream), host.clone())
                    .map_err(|e| Error::config(format!("Snell obfs: {e}")))?,
            ),
        };
        if let Some(codec) = &self.v6 {
            return Ok(SnellStream::new_v6(
                inner,
                self.settings.psk.as_bytes(),
                self.salts.clone(),
                codec.clone(),
            ));
        }
        Ok(SnellStream::new(
            inner,
            self.settings.psk.as_bytes(),
            self.settings.version,
            self.salts.clone(),
        ))
    }
}

impl SnellOutbound {
    fn connect_request(&self, target: &TargetAddr) -> Result<Vec<u8>> {
        let command = if self.settings.version == 3 {
            COMMAND_CONNECT
        } else {
            COMMAND_CONNECT_V2
        };
        encode_request(command, &self.settings.client_id, Some(target))
    }

    fn negotiate(
        &self,
        transport: impl SyncStream + 'static,
        request: &[u8],
        end: Instant,
    ) -> Result<BoxStream> {
        let mut stream = self.transport(transport, end)?;
        stream.write_request(request)?;
        stream.flush()?;
        stream.expect_connect_reply()?;
        left(end)?;
        Ok(Box::new(stream))
    }
}

impl super::StreamHandshake for SnellOutbound {
    fn tunnel_over(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.negotiate(stream, &self.connect_request(target)?, end)
    }
}

impl RelayEntry for SnellOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        tcp::check_cancelled(cancel)?;
        let end = end.min(Instant::now() + CONNECT_TIMEOUT);
        let request = self.connect_request(target)?;
        let socket = self.dial(left(end)?)?;
        let _guard = cancel_handshake(&socket, cancel)?;
        tcp::check_cancelled(cancel)?;
        let stream = self.negotiate(socket, &request, end)?;
        tcp::check_cancelled(cancel)?;
        left(end)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }
}

impl OutboundProxy for SnellOutbound {
    fn connect(&self) -> Result<()> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut stream = self.transport(self.dial(CONNECT_TIMEOUT)?, deadline)?;
        stream.write_request(&encode_request(
            COMMAND_PING,
            &self.settings.client_id,
            None,
        )?)?;
        stream.read_reply(true)
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(sessions) = &self.sessions {
            sessions.disconnect();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.settings.server.clone(), self.settings.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.sessions.is_some()
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.exchange_udp(target, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.submit_udp(target, data, sink)
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let target = TargetAddr::from(&probe);
        let stream = self.dial_entry(
            &CancellationToken::new(),
            &target,
            Instant::now() + probe.remaining()?,
        )?;
        probe.finish_stream(probe.bound_stream(stream))
    }

    fn tcp_hop(&self) -> Option<TcpHop<'_>> {
        Some(TcpHop::Stream(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
}

#[test]
#[ignore = "set CORDUIT_SING_BOX to the release pinned in scripts/check_sing_box.py"]
fn sing_box_snell_tcp_and_udp() {
    snell_interop(5, "", &[4, 5]);
}

#[test]
#[ignore = "requires a sing-box release with Snell v6 such as 1.14.11"]
fn sing_box_snell_v6_tcp_and_udp() {
    for mode in ["default", "unshaped", "unsafe-raw"] {
        snell_interop(6, &format!(r#", "mode":"{mode}""#), &[6]);
    }
}

#[cfg(test)]
fn snell_interop(server_version: u8, mode: &str, client_versions: &[u8]) {
    use super::{test_peer, uot::interop};
    use std::io::Read;
    use std::net::{TcpListener, UdpSocket};
    let wait = Duration::from_secs(5);
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp6 = UdpSocket::bind("[::1]:0").unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let inbound = format!(
        r#""type":"snell","version":{server_version},"psk":"loopback-test","listen":"127.0.0.1","listen_port":{port}{mode}"#
    );
    let target = tcp.local_addr().unwrap();
    let settings = test_peer::addressed_settings(
        &inbound,
        target.port(),
        udp.local_addr().unwrap().port(),
        udp6.local_addr().unwrap().port(),
    );
    let (_peer, _dir) = test_peer::temporary(settings);
    for &version in client_versions {
        eprintln!("Snell v{version} to sing-box v{server_version} listener {mode}");
        let config = nextjson::from_str(&format!(r#"{{"type":"snell","tag":"peer","version":{version},"psk":"loopback-test","server":"127.0.0.1","port":{port}{mode}}}"#)).unwrap();
        let out = SnellOutbound::new(config).unwrap();
        let mut stream = out
            .dial_entry(
                &CancellationToken::new(),
                &TargetAddr::Ip(target),
                Instant::now() + wait,
            )
            .unwrap();
        stream.set_read_timeout(Some(wait)).unwrap();
        stream.set_write_timeout(Some(wait)).unwrap();
        stream.write_all(b"ping").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let end = Instant::now() + wait;
        let mut origin = loop {
            match tcp.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("Snell TCP origin failed: {e}"),
            }
        };
        origin.set_nonblocking(false).unwrap();
        origin.set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0; 4];
        origin.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        origin.write_all(b"pong").unwrap();
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        if version == 6 {
            let sent: Vec<_> = (0..33_013).map(|i| (i % 251) as u8).collect();
            let mut received = vec![0; sent.len()];
            stream.write_all(&sent).unwrap();
            origin.read_exact(&mut received).unwrap();
            assert_eq!(received, sent);
            stream.finish_write().unwrap();
            assert_eq!(origin.read(&mut [0]).unwrap(), 0);
            origin.write_all(&sent).unwrap();
            stream.read_exact(&mut received).unwrap();
            assert_eq!(received, sent);
        }
        for socket in [&udp, &udp6] {
            interop::check_associations(&out, socket);
            interop::check_remote_name(&out, socket);
        }
        out.disconnect().unwrap();
    }
}

/// The request body: `[0x01][command][u8 cid len][cid][u8 host len][host][u16 port]`
///
/// The host is a SOCKS-style length-prefixed string even when it is an address
/// literal, which is what the reference's `WriteConnectAddress` does.
fn encode_request(command: u8, client_id: &[u8], target: Option<&TargetAddr>) -> Result<Vec<u8>> {
    let len =
        u8::try_from(client_id.len()).map_err(|_| Error::protocol("Snell client ID too long"))?;
    let mut out = vec![REQUEST_VERSION, command, len];
    out.extend_from_slice(client_id);
    if let Some(target) = target {
        let host = target.host();
        let len =
            u8::try_from(host.len()).map_err(|_| Error::protocol("Snell hostname too long"))?;
        if len == 0 || target.port() == 0 {
            return Err(Error::protocol("Invalid Snell destination"));
        }
        out.push(len);
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&target.port().to_be_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Read;

    fn config(options: &[(&str, nextjson::Value)]) -> OutboundConfig {
        let mut map = HashMap::new();
        for (k, v) in options {
            map.insert((*k).to_string(), v.clone());
        }
        OutboundConfig {
            tag: "snell-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Snell,
            server: Some("snell.example".to_string()),
            port: Some(443),
            options: map,
        }
    }

    fn string(value: &str) -> nextjson::Value {
        nextjson::Value::String(value.to_string())
    }

    fn build(options: &[(&str, nextjson::Value)]) -> Result<SnellConfig> {
        SnellOutbound::new(config(options)).map(|o| o.snell_config().clone())
    }

    fn psk() -> Vec<(&'static str, nextjson::Value)> {
        vec![("psk", string("test-psk"))]
    }

    #[test]
    fn debug_omits_credentials_and_device_identifiers() {
        let node = build(&[("psk", string("test-secret")), ("client-id", string("abc"))]).unwrap();
        let debug = format!("{node:?}");
        assert!(!debug.contains("test-secret"));
        assert!(!debug.contains("client_id"));
    }

    #[test]
    fn the_request_is_the_documented_byte_layout() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let request = encode_request(COMMAND_CONNECT_V2, b"cid", Some(&target)).unwrap();
        assert_eq!(request[0], REQUEST_VERSION);
        assert_eq!(request[1], COMMAND_CONNECT_V2);
        assert_eq!(request[2], 3, "client id length");
        assert_eq!(&request[3..6], b"cid");
        assert_eq!(request[6], 11, "host length");
        assert_eq!(&request[7..18], b"example.com");
        assert_eq!(&request[18..20], &443u16.to_be_bytes());
        assert_eq!(request.len(), 20);
    }

    #[test]
    fn invalid_tcp_requests_are_rejected_without_truncation() {
        for target in [
            TargetAddr::Domain(String::new(), 443),
            TargetAddr::Domain("x".repeat(256), 443),
            TargetAddr::Domain("example".into(), 0),
        ] {
            assert!(encode_request(COMMAND_CONNECT, &[], Some(&target)).is_err());
        }
        assert!(encode_request(COMMAND_PING, &[0; 256], None).is_err());
    }

    #[test]
    fn an_address_literal_goes_out_as_text_in_the_same_field() {
        let target = TargetAddr::Ip("1.2.3.4:53".parse().unwrap());
        let request = encode_request(COMMAND_CONNECT_V2, b"", Some(&target)).unwrap();
        assert_eq!(request[2], 0, "empty client id");
        assert_eq!(request[3], 7, "host length");
        assert_eq!(&request[4..11], b"1.2.3.4");
        assert_eq!(&request[11..13], &53u16.to_be_bytes());
    }

    #[test]
    fn the_psk_is_required() {
        let err = build(&[]).unwrap_err().to_string();
        assert!(err.contains("psk"), "{err}");
        assert!(build(&[("psk", string(""))]).is_err());
        assert!(
            build(&[("password", string("x"))]).is_ok(),
            "alias accepted"
        );
    }

    #[test]
    fn versions_three_through_six_are_supported() {
        assert_eq!(build(&psk()).unwrap().version, 4, "default");
        assert_eq!(
            build(&[
                ("psk", string("x")),
                (
                    "version",
                    nextjson::Value::Number(nextjson::Number::from(5))
                )
            ])
            .unwrap()
            .version,
            5
        );

        let six = build(&[
            ("psk", string("x")),
            (
                "version",
                nextjson::Value::Number(nextjson::Number::from(6)),
            ),
        ])
        .unwrap();
        assert_eq!(six.v6_mode, Some(crate::protocol::snell_v6::Mode::Default));

        let three = build(&[
            ("psk", string("x")),
            (
                "version",
                nextjson::Value::Number(nextjson::Number::from(3)),
            ),
        ])
        .unwrap();
        assert_eq!(three.version, 3);
        for value in [
            nextjson::Value::Number(2.into()),
            string("3"),
            nextjson::Value::Bool(false),
        ] {
            assert!(build(&[("psk", string("x")), ("version", value)]).is_err());
        }
        assert!(build(&[("psk", string("x")), ("reuse", nextjson::Value::Bool(true))]).is_err());
        assert!(
            build(&[
                ("psk", string("x")),
                ("version", nextjson::Value::Number(3.into())),
                ("client-id", string("a"))
            ])
            .is_err()
        );
        assert!(
            build(&[
                ("psk", string("x")),
                ("client-id", string(&"x".repeat(256)))
            ])
            .is_err()
        );
    }

    #[test]
    fn http_and_tls_obfs_are_accepted_with_their_defaults() {
        let cfg = build(&[("psk", string("x")), ("obfs", string("HTTP"))]).unwrap();
        assert_eq!(
            cfg.obfs,
            SnellObfs::Http {
                host: "bing.com".to_string(),
                uri: "/".to_string()
            }
        );

        let cfg = build(&[
            ("psk", string("x")),
            ("obfs", string("http")),
            ("obfs-host", string("cdn.example")),
            ("obfs-uri", string("/ws")),
        ])
        .unwrap();
        assert_eq!(
            cfg.obfs,
            SnellObfs::Http {
                host: "cdn.example".to_string(),
                uri: "/ws".to_string()
            }
        );

        let tls = build(&[("psk", string("x")), ("obfs", string("tls"))]).unwrap();
        assert_eq!(
            tls.obfs,
            SnellObfs::Tls {
                host: DEFAULT_TLS_OBFS_HOST.to_string()
            }
        );

        let tls = build(&[
            ("psk", string("x")),
            ("obfs", string("tls")),
            ("obfs-host", string("cdn.example")),
        ])
        .unwrap();
        assert_eq!(
            tls.obfs,
            SnellObfs::Tls {
                host: "cdn.example".to_string()
            }
        );

        let other = build(&[("psk", string("x")), ("obfs", string("plain"))])
            .unwrap_err()
            .to_string();
        assert!(other.contains("Unknown Snell obfs"), "{other}");
    }

    /// A relative URI and a value that could rewrite the fabricated request
    /// are refused at build time: the head is assembled by text substitution,
    /// so a silent fallback would hide a profile that can never work.
    #[test]
    fn obfs_values_that_cannot_sit_in_the_head_are_refused() {
        let relative = build(&[
            ("psk", string("x")),
            ("obfs", string("http")),
            ("obfs-uri", string("ws")),
        ])
        .unwrap_err()
        .to_string();
        assert!(relative.contains("must start with '/'"), "{relative}");

        let injected = build(&[
            ("psk", string("x")),
            ("obfs", string("http")),
            ("obfs-host", string("ok.example\r\nX-Injected: 1")),
        ])
        .unwrap_err()
        .to_string();
        assert!(injected.contains("obfs host"), "{injected}");

        let long = build(&[
            ("psk", string("x")),
            ("obfs", string("tls")),
            ("obfs-host", string(&"a".repeat(300))),
        ])
        .unwrap_err()
        .to_string();
        assert!(long.contains("obfs host"), "{long}");
    }

    #[test]
    fn the_client_id_is_configurable_and_empty_by_default() {
        assert!(build(&psk()).unwrap().client_id.is_empty());
        let cfg = build(&[("psk", string("x")), ("client-id", string("user1"))]).unwrap();
        assert_eq!(cfg.client_id, b"user1");
    }

    /// A full round trip against a server written from the same layout: the
    /// request bytes on the wire, both directions' salts, the record framing,
    /// the padding swap and the nonce accounting all have to agree.
    ///
    /// This does not prove interop with a real Snell server — only the
    /// byte-exact tests above can pin the layout, and only a real server can
    /// confirm it. It does prove the two halves of *this* implementation are
    /// consistent, which is where the framing bugs live.
    #[test]
    fn a_full_session_round_trips_against_a_mirror_server() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut conn = SnellStream::new(Box::new(tcp), b"test-psk", 4, Arc::default());
            let mut head = [0u8; 3];
            conn.read_exact(&mut head).unwrap();
            assert_eq!(head[0], REQUEST_VERSION);
            assert_eq!(head[1], COMMAND_CONNECT_V2);
            let mut client_id = vec![0u8; usize::from(head[2])];
            conn.read_exact(&mut client_id).unwrap();
            let mut host_len = [0u8; 1];
            conn.read_exact(&mut host_len).unwrap();
            let mut tail = vec![0u8; usize::from(host_len[0]) + 2];
            conn.read_exact(&mut tail).unwrap();
            assert_eq!(&tail[..tail.len() - 2], b"target.example");
            assert_eq!(&tail[tail.len() - 2..], &80u16.to_be_bytes());

            conn.write_all(b"\x00HELLO").unwrap();
            conn.flush().unwrap();

            let mut buf = [0u8; 32];
            let n = conn.read(&mut buf).unwrap();
            conn.write_all(&buf[..n]).unwrap();
            conn.flush().unwrap();
        });

        let out = SnellOutbound::new(OutboundConfig {
            tag: "snell".to_string(),
            outbound_type: crate::engine::config::OutboundType::Snell,
            server: Some("127.0.0.1".to_string()),
            port: Some(port),
            options: HashMap::from([("psk".to_string(), string("test-psk"))]),
        })
        .unwrap();

        let mut stream = out
            .tcp_dialer()
            .unwrap()
            .dial_tcp(
                &CancellationToken::new(),
                &TargetAddr::Domain("target.example".to_string(), 80),
            )
            .expect("session opens");

        let mut greeting = [0u8; 5];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"HELLO");

        stream.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");

        server.join().unwrap();
    }

    #[test]
    fn a_v3_refusal_stops_setup_without_exposing_the_server_message() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn = SnellStream::new(Box::new(tcp), b"test-psk", 3, Arc::default());
            assert_eq!(conn.record().unwrap().unwrap()[1], COMMAND_CONNECT);
            conn.write_all(b"\x02\x05\x04nope").unwrap();
            conn.flush().unwrap();
        });

        let out = SnellOutbound::new(OutboundConfig {
            tag: "snell".to_string(),
            outbound_type: crate::engine::config::OutboundType::Snell,
            server: Some("127.0.0.1".to_string()),
            port: Some(port),
            options: HashMap::from([
                ("psk".to_string(), string("test-psk")),
                ("version".into(), 3u64.into()),
            ]),
        })
        .unwrap();

        let err = out
            .dial_entry(
                &CancellationToken::new(),
                &TargetAddr::Domain("target.example".to_string(), 80),
                Instant::now() + Duration::from_secs(5),
            )
            .err()
            .unwrap();
        server.join().unwrap();
        assert!(err.denied() && !err.retryable_dial());
        let err = err.to_string();
        assert!(err.contains("code 5"), "{err}");
        assert!(!err.contains("nope"), "{err}");
    }
}
