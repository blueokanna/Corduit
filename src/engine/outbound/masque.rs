//! RFC 9298 CONNECT-UDP and RFC 9484 CONNECT-IP over authenticated HTTP.
#[cfg(feature = "ip-tunnel")]
mod ip;
#[cfg(feature = "ip-tunnel")]
pub use ip::ConnectIpOutbound;
#[cfg(feature = "quic")]
mod http3;
use super::udp_sessions::{SessionSink, UdpSession, UdpSessions};
use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::tls::{ClientConfig, TlsConnector};
use bytes::{Buf, BytesMut};
use courierust::courierust_hpack::{HeaderField, HeaderList};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use courierust::courierust_quic::varint;
use parking_lot::Mutex;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SETUP: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(30);
const IDLE: Duration = Duration::from_secs(120);
const MAX_UDP: usize = 65507;
const MAX_CAPSULE: u64 = 65536;

pub struct MasqueOutbound {
    tag: String,
    host: String,
    port: u16,
    identity: String,
    auth: Option<String>,
    transport: Transport,
    #[cfg(all(test, feature = "quic"))]
    pub(super) fixture_root: Option<&'static [u8]>,
    sessions: UdpSessions<Session>,
}

enum Transport {
    Tls {
        connector: TlsConnector,
        required: Option<String>,
    },
    #[cfg(feature = "quic")]
    Http3,
}

fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name
            .strip_suffix('.')
            .unwrap_or(name)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
}

fn target_path(target: &TargetAddr) -> Result<String> {
    let host = target.host();
    let part = match host.parse::<IpAddr>() {
        Ok(ip) if !ip.is_unspecified() && !ip.is_multicast() => ip.to_string().replace(':', "%3A"),
        Err(_) if valid_name(&host) => host,
        _ => return Err(Error::config("Invalid MASQUE UDP target")),
    };
    if target.port() == 0 {
        return Err(Error::config("Invalid MASQUE UDP port"));
    }
    Ok(format!("/.well-known/masque/udp/{part}/{}/", target.port()))
}

fn upgraded(head: &str, protocol: &str) -> Result<()> {
    let bad = || Error::protocol("Invalid MASQUE upgrade response");
    let mut lines = head.strip_suffix("\r\n\r\n").ok_or_else(bad)?.split("\r\n");
    let status = lines.next().ok_or_else(bad)?;
    if !status.starts_with("HTTP/1.1 101 ") {
        return Err(Error::protocol("MASQUE upgrade refused"));
    }
    let (mut connection, mut upgrade, mut capsules) = (false, false, false);
    for line in lines {
        let (key, value) = line.split_once(':').ok_or_else(bad)?;
        if key.is_empty() || key.contains(char::is_whitespace) || value.contains(['\r', '\n', '\0'])
        {
            return Err(bad());
        }
        let value = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "connection" => {
                connection |= value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
            }
            "upgrade" if !upgrade && value.eq_ignore_ascii_case(protocol) => upgrade = true,
            "capsule-protocol" if !capsules && value == "?1" => capsules = true,
            "capsule-protocol" | "upgrade" | "content-length" | "transfer-encoding" => {
                return Err(bad());
            }
            _ => {}
        }
    }
    if !connection || !upgrade || !capsules {
        return Err(bad());
    }
    Ok(())
}

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("MASQUE operation timed out"))
}

impl MasqueOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        if config.outbound_type != crate::engine::config::OutboundType::Masque {
            return Err(Error::config("Expected a MASQUE outbound"));
        }
        Self::endpoint(config)
    }

    fn endpoint(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let host = config
            .server
            .filter(|h| valid_name(h) || h.parse::<IpAddr>().is_ok())
            .ok_or_else(|| Error::config("Invalid MASQUE server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid MASQUE server port"))?;
        let option = |k: &str| config.options.get(k).and_then(nextjson::Value::as_str);
        let identity = option("sni").unwrap_or(&host).to_owned();
        if !valid_name(&identity) || identity.parse::<IpAddr>().is_ok() {
            return Err(Error::config(
                "MASQUE requires a DNS identity for certificate verification",
            ));
        }
        let auth = match (option("username"), option("password")) {
            (None, None) => None,
            (Some(u), Some(p))
                if !u.is_empty()
                    && !p.is_empty()
                    && !u.contains(':')
                    && !u.contains(char::is_control)
                    && !p.contains(char::is_control)
                    && u.len() + p.len() <= 4096 =>
            {
                Some(courierust::courierust_crypto::base64::encode(
                    format!("{u}:{p}").as_bytes(),
                ))
            }
            _ => return Err(Error::config("MASQUE requires paired Basic credentials")),
        };
        let required = config
            .options
            .get("alpn")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|p| p.as_str());
        let transport = match required {
            #[cfg(feature = "quic")]
            Some("h3") => Transport::Http3,
            _ => {
                let connector = TlsConnector::new(ClientConfig {
                    server_name: Some(identity.clone()),
                    alpn: match required {
                        Some(protocol) => vec![protocol.to_owned()],
                        None => vec!["h2".into(), "http/1.1".into()],
                    },
                    skip_cert_verify: false,
                    enable_sni: true,
                })
                .map_err(|e| Error::config(format!("MASQUE TLS configuration: {e}")))?;
                Transport::Tls {
                    connector,
                    required: required.map(str::to_owned),
                }
            }
        };
        Ok(Self {
            tag: config.tag,
            host,
            port,
            identity,
            auth,
            transport,
            #[cfg(all(test, feature = "quic"))]
            fixture_root: None,
            sessions: UdpSessions::new(),
        })
    }

    fn dial(&self, end: Instant) -> Result<std::net::TcpStream> {
        Ok(crate::common::socket::connect_host(
            &self.host,
            self.port,
            remaining(end)?,
        )?)
    }

    fn transport(&self, tcp: std::net::TcpStream, end: Instant) -> Result<BoxStream> {
        let (connector, required) = match &self.transport {
            Transport::Tls {
                connector,
                required,
            } => (connector, required),
            #[cfg(feature = "quic")]
            Transport::Http3 => return Err(Error::config("HTTP/3 requires QUIC")),
        };
        tcp.set_read_timeout(Some(remaining(end)?))?;
        tcp.set_write_timeout(Some(remaining(end)?))?;
        let stream = connector
            .connect(tcp, &self.identity)
            .map_err(crate::engine::tls::handshake_error)?;
        let negotiated = stream.negotiated_protocol();
        if !matches!(negotiated.as_deref(), None | Some(b"http/1.1" | b"h2"))
            || required
                .as_ref()
                .is_some_and(|p| negotiated.as_deref() != Some(p.as_bytes()))
        {
            return Err(Error::protocol("Unexpected MASQUE ALPN"));
        }
        Ok(stream)
    }

    fn open(&self, target: &TargetAddr, end: Instant) -> Result<Tunnel> {
        let path = target_path(target)?;
        #[cfg(feature = "quic")]
        if matches!(self.transport, Transport::Http3) {
            let h3 = http3::Session::connect(self, end)?.open(self, &path, end)?;
            return Ok(Tunnel::new(Carrier::Http3(Box::new(h3)), &[]));
        }
        let (stream, prefix) = self.open_stream(self.dial(end)?, "connect-udp", &path, end)?;
        Tunnel::from_stream(stream, &prefix)
    }

    fn open_stream(
        &self,
        tcp: std::net::TcpStream,
        protocol: &str,
        path: &str,
        end: Instant,
    ) -> Result<(BoxStream, Vec<u8>)> {
        let mut stream = self.transport(tcp, end)?;
        // RFC 9484 authenticates the IP proxying endpoint itself. Keep the
        // CONNECT-UDP proxy credentials scoped to the proxy challenge.
        let auth_header = if protocol == "connect-ip" {
            "Authorization"
        } else {
            "Proxy-Authorization"
        };
        if stream.negotiated_protocol().as_deref() == Some(b"h2") {
            let authority = format!("{}:{}", self.identity, self.port);
            let mut fields = HeaderList::with_capacity(7);
            for (name, value) in [
                (":method", "CONNECT"),
                (":protocol", protocol),
                (":scheme", "https"),
                (":authority", authority.as_str()),
                (":path", path),
                ("capsule-protocol", "?1"),
            ] {
                fields.push(HeaderField::new(
                    HeaderName::from_lowercase(name),
                    HeaderValue::from_bytes(value.as_bytes())
                        .map_err(|_| Error::config("Invalid MASQUE request field"))?,
                ));
            }
            if let Some(auth) = &self.auth {
                fields.push(HeaderField::new_never_indexed(
                    HeaderName::from_static(auth_header),
                    HeaderValue::from_bytes(format!("Basic {auth}").as_bytes())
                        .expect("base64 credentials"),
                ));
            }
            let h2 = super::naive::H2Tunnel::connect_capsules(stream, &authority, &fields, end)?;
            return Ok((Box::new(h2), Vec::new()));
        }
        let mut request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: Upgrade\r\nUpgrade: {protocol}\r\nCapsule-Protocol: ?1\r\n",
            self.identity, self.port
        );
        if let Some(auth) = &self.auth {
            request.push_str(&format!("{auth_header}: Basic {auth}\r\n"));
        }
        request.push_str("\r\n");
        stream.set_write_timeout(Some(remaining(end)?))?;
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        stream.set_read_timeout(Some(remaining(end)?.min(Duration::from_millis(250))))?;
        let prefix = super::http::read_head(&mut stream, end, |status, head| {
            if status != 101 {
                return Err(super::http::connect_failure(
                    status,
                    format!("MASQUE upgrade refused with status {status}"),
                ));
            }
            upgraded(head, protocol)
        })?;
        Ok((stream, prefix))
    }
}

struct Tunnel {
    carrier: Carrier,
    incoming: BytesMut,
    active: Instant,
    closed: bool,
}

enum Carrier {
    Stream(BoxStream),
    #[cfg(feature = "quic")]
    Http3(Box<http3::Request>),
}

enum Received {
    Packet(bytes::Bytes),
    Retry,
    #[cfg(feature = "quic")]
    Wait(Arc<crate::common::sync::Notify>),
}

impl Received {
    fn packet(self, _timeout: Duration) -> Option<bytes::Bytes> {
        match self {
            Self::Packet(bytes) => Some(bytes),
            Self::Retry => None,
            #[cfg(feature = "quic")]
            Self::Wait(input) => {
                input.wait(_timeout);
                None
            }
        }
    }
}

fn capsule(data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(data.len() + 6);
    packet.push(0);
    packet.extend(varint::encode(1 + data.len() as u64));
    packet.push(0);
    packet.extend_from_slice(data);
    packet
}

fn next_capsule(input: &mut BytesMut) -> Result<Option<(u64, BytesMut)>> {
    let Ok((kind, a)) = varint::decode(input) else {
        return Ok(None);
    };
    let Ok((size, b)) = varint::decode(&input[a..]) else {
        return Ok(None);
    };
    if size > MAX_CAPSULE {
        return Err(Error::protocol("MASQUE capsule exceeds 64 KiB"));
    }
    if input.len() < a + b + size as usize {
        return Ok(None);
    }
    input.advance(a + b);
    Ok(Some((kind, input.split_to(size as usize))))
}

fn datagram(input: &mut BytesMut) -> Result<Option<bytes::Bytes>> {
    while let Some((kind, mut payload)) = next_capsule(input)? {
        if kind != 0 {
            continue;
        }
        let (context, n) = varint::decode(&payload)
            .map_err(|_| Error::protocol("Invalid MASQUE datagram context"))?;
        if context != 0 {
            continue;
        }
        payload.advance(n);
        if payload.len() > MAX_UDP {
            return Err(Error::protocol("Oversized MASQUE UDP datagram"));
        }
        return Ok(Some(payload.freeze()));
    }
    Ok(None)
}

impl Tunnel {
    fn from_stream(stream: BoxStream, prefix: &[u8]) -> Result<Self> {
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(SETUP))?;
        Ok(Self::new(Carrier::Stream(stream), prefix))
    }

    fn new(carrier: Carrier, prefix: &[u8]) -> Self {
        Self {
            carrier,
            incoming: BytesMut::from(prefix),
            active: Instant::now(),
            closed: false,
        }
    }

    fn send(&mut self, data: &[u8], deadline: Instant) -> Result<()> {
        if self.closed {
            return Err(Error::network("MASQUE session closed"));
        }
        if data.len() > MAX_UDP {
            return Err(Error::protocol("Oversized MASQUE UDP datagram"));
        }
        let send = match &mut self.carrier {
            Carrier::Stream(stream) => {
                stream.set_write_timeout(Some(remaining(deadline)?))?;
                stream
                    .write_all(&capsule(data))
                    .and_then(|_| stream.flush())
                    .map_err(Error::from)
            }
            #[cfg(feature = "quic")]
            Carrier::Http3(request) => {
                // A datagram can exceed the current path limit or fill the
                // queue without invalidating the association.
                request.send(data, deadline)?;
                Ok(())
            }
        };
        if let Err(error) = send {
            self.closed = true;
            return Err(error);
        }
        self.active = Instant::now();
        Ok(())
    }

    // One bounded read per lock acquisition. Fragmented capsules survive polls.
    fn receive(&mut self, timeout: Duration) -> Result<Received> {
        if self.closed || self.active.elapsed() >= IDLE {
            return Err(Error::network("MASQUE session expired"));
        }
        if let Some(packet) = datagram(&mut self.incoming)? {
            return Ok(Received::Packet(packet));
        }
        #[cfg(not(feature = "quic"))]
        let Carrier::Stream(stream) = &mut self.carrier;
        #[cfg(feature = "quic")]
        let stream = match &mut self.carrier {
            Carrier::Stream(stream) => stream,
            Carrier::Http3(request) => return request.receive(&mut self.incoming),
        };
        if timeout != POLL {
            stream.set_read_timeout(Some(timeout))?;
        }
        let mut buf = [0; 8192];
        match stream.read(&mut buf) {
            Ok(0) => return Err(Error::network("MASQUE peer closed the tunnel")),
            Ok(n) => self.incoming.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                return Ok(Received::Retry);
            }
            Err(e) => return Err(e.into()),
        }
        Ok(datagram(&mut self.incoming)?.map_or(Received::Retry, Received::Packet))
    }
}

struct Session {
    tunnel: Mutex<Tunnel>,
    target: TargetAddr,
    sink: SessionSink,
}

impl UdpSession for Session {
    fn send(&self, data: &[u8]) -> Result<()> {
        let mut tunnel = self.tunnel.lock();
        if !self.sink.active() {
            return Err(Error::network("MASQUE association closed"));
        }
        tunnel.send(data, Instant::now() + SETUP)
    }

    fn read_replies(session: Arc<Self>) {
        read_replies(session);
    }
}

fn read_replies(session: Arc<Session>) {
    while session.sink.active() {
        let mut tunnel = session.tunnel.lock();
        let received = tunnel.receive(POLL);
        if matches!(received, Ok(Received::Packet(_))) {
            tunnel.active = Instant::now();
        }
        if received.is_err() {
            tunnel.closed = true;
        }
        parking_lot::MutexGuard::unlock_fair(tunnel);
        // A QUIC reader can park outside the tunnel lock. The writer can
        // submit a new datagram even while the remote endpoint is idle.
        let Ok(received) = received else { break };
        if let Some(bytes) = received.packet(POLL) {
            let Some(sink) = session.sink.upgrade() else {
                break;
            };
            sink.deliver(&session.target, &bytes);
        }
    }
    match &session.tunnel.lock().carrier {
        Carrier::Stream(stream) => {
            let _ = stream.shutdown(Shutdown::Both);
        }
        #[cfg(feature = "quic")]
        Carrier::Http3(request) => request.close(),
    }
}

impl OutboundProxy for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.host.clone(), self.port))
    }
    fn connect(&self) -> Result<()> {
        #[cfg(feature = "quic")]
        if matches!(self.transport, Transport::Http3) {
            return http3::Session::connect(self, Instant::now() + SETUP).map(drop);
        }
        let end = Instant::now() + SETUP;
        self.transport(self.dial(end)?, end).map(drop)
    }
    fn disconnect(&self) -> Result<()> {
        self.sessions.disconnect();
        Ok(())
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_tcp(&self, _: BoxStream, _: TargetAddr) -> Result<()> {
        Err(Error::protocol("MASQUE CONNECT-UDP only accepts UDP"))
    }
    fn supports_http_probe(&self) -> bool {
        false
    }
    fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
        Err(Error::protocol("HTTP probes require a TCP outbound"))
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_UDP {
            return Err(Error::protocol("Oversized MASQUE UDP datagram"));
        }
        let deadline = Instant::now() + SETUP;
        let mut tunnel = self.open(target, deadline)?;
        tunnel.send(data, deadline)?;
        loop {
            let received = tunnel.receive(remaining(deadline)?)?;
            if let Some(reply) = received.packet(remaining(deadline)?) {
                return Ok(reply.to_vec());
            }
        }
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        sink.check_unaddressed(target)?;
        if data.len() > MAX_UDP {
            return Err(Error::protocol("Oversized MASQUE UDP datagram"));
        }
        self.sessions
            .submit(sink, target, data, "corduit-masque", |sink| {
                Ok(Session {
                    tunnel: Mutex::new(self.open(target, Instant::now() + SETUP)?),
                    target: target.clone(),
                    sink,
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::Config;
    use courierust::courierust_io::{BufReader, Write as CourierWrite};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::mpsc;
    use std::thread;

    const RESPONSE: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n";

    fn outbound(listener: &TcpListener) -> MasqueOutbound {
        let port = listener.local_addr().unwrap().port();
        let profile = Config::import_json(&format!(r#"{{"proxies":[{{"name":"capsules","type":"masque","server":"127.0.0.1","port":{port},"sni":"localhost","username":"u","password":"p"}}],"rules":["NETWORK,udp,capsules","MATCH,REJECT"]}}"#)).unwrap();
        MasqueOutbound::new(profile.config.outbounds[0].clone()).unwrap()
    }

    fn trust_fixture(proxy: &mut MasqueOutbound) {
        match &mut proxy.transport {
            Transport::Tls { connector, .. } => {
                connector.trust_fixture(super::super::test_tls::CERT)
            }
            #[cfg(feature = "quic")]
            Transport::Http3 => unreachable!(),
        }
    }

    #[test]
    fn masque_options_require_one_supported_transport_and_verified_tls() {
        let build = |options: &str| {
            MasqueOutbound::new(OutboundConfig {
                tag: "proxy".into(),
                outbound_type: crate::engine::config::OutboundType::Masque,
                server: Some("proxy.example".into()),
                port: Some(443),
                options: nextjson::from_str::<nextjson::Value>(options)
                    .unwrap()
                    .into_object()
                    .unwrap()
                    .into_iter()
                    .collect(),
            })
        };
        for name in ["h2", "http/1.1"] {
            let proxy = build(&format!(r#"{{"alpn":["{name}"],"udp":true}}"#)).unwrap();
            assert!(
                matches!(proxy.transport, Transport::Tls { required: Some(ref p), .. } if p == name)
            );
        }
        assert_eq!(build(r#"{"alpn":["h3"]}"#).is_ok(), cfg!(feature = "quic"));
        for input in [
            r#"{"alpn":"h3"}"#,
            r#"{"alpn":[]}"#,
            r#"{"alpn":["h3-29"]}"#,
            r#"{"alpn":["h3","h2"]}"#,
            r#"{"udp":false}"#,
            r#"{"skip-cert-verify":true}"#,
            r#"{"sni":"127.0.0.1"}"#,
            r#"{"username":"user"}"#,
            r#"{"username":"","password":"p"}"#,
            r#"{"username":"u","password":"p\r"}"#,
        ] {
            assert!(build(input).is_err(), "{input}");
        }
    }

    #[test]
    fn upgrade_and_capsules_are_bounded_and_unambiguous() {
        upgraded(RESPONSE, "connect-udp").unwrap();
        assert!(upgraded(RESPONSE, "connect-ip").is_err());
        for (from, to) in [
            ("101", "200"),
            ("?1", "?0"),
            ("connect-udp", "websocket"),
            ("?1", "?1\r\nCapsule-Protocol: ?1"),
            ("?1", "?1\r\nContent-Length: 0"),
            ("keep-alive, Upgrade", "keep-alive"),
        ] {
            assert!(upgraded(&RESPONSE.replace(from, to), "connect-udp").is_err());
        }
        assert_eq!(
            target_path(&TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap())).unwrap(),
            "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/"
        );
        for target in ["../other", "domain\r\nX: 1", "a..b", "::", "224.0.0.1"] {
            assert!(target_path(&TargetAddr::Domain(target.into(), 53)).is_err());
        }
        let mut bytes = BytesMut::new();
        // Unknown capsule, unregistered context, then a fragmented datagram.
        for b in [9, 1, 7, 0, 2, 1, 9, 0, 0x40, 3, 0, 0xca] {
            bytes.extend_from_slice(&[b]);
            assert!(datagram(&mut bytes).unwrap().is_none());
        }
        bytes.extend_from_slice(&[0xfe, 0, 1, 0]);
        assert_eq!(&datagram(&mut bytes).unwrap().unwrap()[..], &[0xca, 0xfe]);
        assert!(datagram(&mut bytes).unwrap().unwrap().is_empty());
        bytes.extend_from_slice(&[0]);
        bytes.extend_from_slice(&varint::encode(MAX_CAPSULE + 1));
        assert!(datagram(&mut bytes).is_err());
        assert!(datagram(&mut BytesMut::from(&[0, 1, 0x40][..])).is_err());
    }

    #[test]
    fn an_untrusted_proxy_cannot_receive_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = outbound(&listener);
        let server = thread::spawn(move || {
            let socket = listener.accept().unwrap().0;
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let acceptor = super::super::test_tls::acceptor(b"http/1.1");
            if let Ok(mut tls) = acceptor.accept(&socket, &socket) {
                assert!(BufReader::new(&mut tls, 256).read_u8().is_err());
            }
        });
        let error = proxy
            .relay_udp_packet(&TargetAddr::Domain("only.remote".into(), 443), b"private")
            .unwrap_err();
        assert!(error.to_string().contains("TLS handshake"), "{error}");
        server.join().unwrap();
    }

    #[test]
    fn h2_requires_extended_connect_before_credentials_and_confirms_capsules() {
        use courierust::courierust_bytes::{Bytes, BytesMut as FrameBuffer};
        use courierust::courierust_h2::{
            frame::{self, Frame},
            settings::Setting,
        };
        use courierust::courierust_hpack::{Decoder, Encoder};

        fn next<R: courierust::courierust_io::Read>(reader: &mut BufReader<R>) -> Frame {
            let mut head = [0; 9];
            reader.read_exact_into(&mut head).unwrap();
            let header = frame::decode_header(&head);
            let bytes = reader.read_exact(header.len as usize).unwrap();
            Frame::parse(header, &bytes, 16384).unwrap()
        }

        for (enable, capsule, status) in [
            (false, true, "200"),
            (true, false, "200"),
            (true, true, "407"),
            (true, true, "200"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut proxy = outbound(&listener);
            trust_fixture(&mut proxy);
            let authority = format!("localhost:{}", proxy.port);
            let server = thread::spawn(move || {
                let socket = listener.accept().unwrap().0;
                socket
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let acceptor = super::super::test_tls::acceptor(b"h2");
                let mut tls = acceptor.accept(&socket, &socket).unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                assert_eq!(
                    reader.read_exact(frame::CLIENT_PREFACE.len()).unwrap(),
                    frame::CLIENT_PREFACE
                );
                assert!(matches!(
                    next(&mut reader),
                    Frame::Settings { ack: false, .. }
                ));
                assert_eq!(reader.buffered(), 0, "sent headers before server SETTINGS");
                let mut response = FrameBuffer::new();
                Frame::Settings {
                    ack: false,
                    entries: vec![
                        Setting {
                            id: 8,
                            value: u32::from(enable),
                        },
                        Setting { id: 1, value: 0 },
                    ],
                }
                .encode(&mut response);
                tls.write_all(response.as_slice()).unwrap();
                tls.flush().unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                assert!(matches!(
                    next(&mut reader),
                    Frame::Settings { ack: true, .. }
                ));
                if !enable {
                    assert!(reader.read_u8().is_err());
                    return;
                }
                let Frame::Headers {
                    stream_id: 1,
                    block,
                    end_stream: false,
                    end_headers: true,
                    ..
                } = next(&mut reader)
                else {
                    panic!("expected extended CONNECT")
                };
                let fields = Decoder::new(0, 65536).decode(&block).unwrap();
                assert_eq!(
                    fields
                        .iter()
                        .map(|f| (f.name.as_str(), f.value.to_str().unwrap()))
                        .collect::<Vec<_>>(),
                    vec![
                        (":method", "CONNECT"),
                        (":protocol", "connect-udp"),
                        (":scheme", "https"),
                        (":authority", authority.as_str()),
                        (":path", "/.well-known/masque/udp/2001%3Adb8%3A%3A1/8123/"),
                        ("capsule-protocol", "?1"),
                        ("proxy-authorization", "Basic dTpw")
                    ]
                );
                assert!(fields.last().unwrap().never_indexed);
                let mut fields = vec![HeaderField::new(
                    HeaderName::from_lowercase(":status"),
                    HeaderValue::from_static(status),
                )];
                if capsule {
                    fields.push(HeaderField::new(
                        HeaderName::from_static("capsule-protocol"),
                        HeaderValue::from_static("?1"),
                    ));
                }
                let mut block = FrameBuffer::new();
                Encoder::new().encode(&fields, &mut block);
                let mut response = FrameBuffer::new();
                Frame::Headers {
                    stream_id: 1,
                    block: Bytes::from(block.as_slice()),
                    end_headers: true,
                    end_stream: false,
                    priority: None,
                }
                .encode(&mut response);
                tls.write_all(response.as_slice()).unwrap();
                tls.flush().unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                if !capsule || status != "200" {
                    assert!(reader.read_u8().is_err());
                    return;
                }
                let Frame::Data {
                    stream_id: 1,
                    data,
                    end_stream: false,
                    ..
                } = next(&mut reader)
                else {
                    panic!("expected capsule")
                };
                assert_eq!(data.as_slice(), b"\x00\x05\x00ping");
                let mut response = FrameBuffer::new();
                for part in [b"\x00\x05\x00p".as_slice(), b"ong"] {
                    Frame::Data {
                        stream_id: 1,
                        data: Bytes::from(part),
                        padding: 0,
                        end_stream: false,
                    }
                    .encode(&mut response);
                }
                tls.write_all(response.as_slice()).unwrap();
                tls.flush().unwrap();
            });
            let result = proxy.relay_udp_packet(
                &TargetAddr::Ip("[2001:db8::1]:8123".parse().unwrap()),
                b"ping",
            );
            server.join().unwrap();
            if enable && capsule && status == "200" {
                assert_eq!(result.unwrap(), b"pong");
            } else {
                let error = result.unwrap_err().to_string();
                let expected = if !enable {
                    "extended CONNECT"
                } else if !capsule {
                    "capsule-protocol"
                } else {
                    "407"
                };
                assert!(error.contains(expected), "{error}");
            }
        }
    }

    #[test]
    fn verified_upgrade_relays_non_dns_udp_and_reuses_the_association() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut proxy = outbound(&listener);
        trust_fixture(&mut proxy);
        let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let timeout = Some(Duration::from_secs(5));
        echo.set_read_timeout(timeout).unwrap();
        let address = echo.local_addr().unwrap();
        let target = TargetAddr::Domain("only.remote".into(), address.port());
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(timeout).unwrap();
            socket.set_write_timeout(timeout).unwrap();
            let acceptor = super::super::test_tls::acceptor(b"http/1.1");
            let mut tls = acceptor.accept(&socket, &socket).unwrap();
            let mut reader = BufReader::new(&mut tls, 4096);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 4096);
                request.push(reader.read_u8().unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with(&format!(
                "GET /.well-known/masque/udp/only.remote/{}/ HTTP/1.1\r\nHost: localhost:",
                address.port()
            )));
            assert!(request.contains("Proxy-Authorization: Basic dTpw\r\n"));
            assert!(request.contains("Upgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n"));
            tls.write_all(RESPONSE.as_bytes()).unwrap();
            tls.flush().unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
            relay.set_read_timeout(timeout).unwrap();
            relay.connect(address).unwrap();
            for seq in 1..=2 {
                let mut reader = BufReader::new(&mut tls, 4096);
                let mut packet = [0; 4];
                reader.read_exact_into(&mut packet).unwrap();
                assert_eq!(packet, [0, 2, 0, seq]);
                relay.send(&packet[3..]).unwrap();
                let mut data = [0; 8];
                let (n, peer) = echo.recv_from(&mut data).unwrap();
                assert_eq!(&data[..n], &[seq]);
                echo.send_to(&[seq, 42], peer).unwrap();
                let n = relay.recv(&mut data).unwrap();
                assert_eq!(n, 2);
                tls.write_all(&[0, 3, 0, data[0]]).unwrap();
                tls.flush().unwrap();
                tls.write_all(&[data[1], 0, 2, 0, seq]).unwrap();
                tls.flush().unwrap();
            }
        });
        let (tx, rx) = mpsc::channel();
        let sink =
            UdpReplySink::new(move |addr, bytes| tx.send((addr.clone(), bytes.to_vec())).unwrap());
        for seq in 1..=2 {
            proxy.udp_submit(&target, &[seq], &sink).unwrap();
            for response in [vec![seq, 42], vec![seq]] {
                assert_eq!(
                    rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                    (target.clone(), response)
                );
            }
        }
        drop(sink);
        server.join().unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while proxy.sessions.live() != 0 && Instant::now() < end {
            thread::yield_now();
        }
        assert_eq!(proxy.sessions.live(), 0);
    }
}
