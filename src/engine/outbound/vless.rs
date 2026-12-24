#[cfg(test)]
mod interop;
mod response;
mod udp;
mod vision;

use self::response::VlessStream;
use super::packet_encoding::Encoding;
use super::transport::{self, Transport};
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::left;
use crate::crypto::uuid::Uuid;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};
#[cfg(test)]
use std::io::Read;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

const VLESS_VERSION: u8 = 0x00;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessCommand {
    Tcp = 0x01,
    Udp = 0x02,
    Mux = 0x03,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessFlow {
    None,
    XtlsRprxVision,
    XtlsRprxVisionUdp443,
}

impl VlessFlow {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "xtls-rprx-vision" | "vision" => VlessFlow::XtlsRprxVision,
            "xtls-rprx-vision-udp443" => VlessFlow::XtlsRprxVisionUdp443,
            _ => VlessFlow::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            VlessFlow::None => "",
            VlessFlow::XtlsRprxVision => "xtls-rprx-vision",
            VlessFlow::XtlsRprxVisionUdp443 => "xtls-rprx-vision-udp443",
        }
    }

    pub fn is_vision(&self) -> bool {
        matches!(
            self,
            VlessFlow::XtlsRprxVision | VlessFlow::XtlsRprxVisionUdp443
        )
    }
}

#[cfg(test)]
use crate::protocol::vless::VlessAddressType;

pub struct VlessOutbound {
    tag: String,
    transport: Transport,
    server: String,
    port: u16,
    uuid_bytes: [u8; 16],
    sni: String,
    skip_cert_verify: bool,
    alpn: Vec<String>,
    /// `fingerprint` / `security: reality`: handshake options courierust's
    /// connector cannot express. Parsed at construction, so an invalid or
    /// feature-disabled option fails when the outbound is built.
    advanced: crate::engine::tls::AdvancedTlsOptions,
    flow: VlessFlow,
    udp_enabled: bool,
    udp_encoding: Encoding,
    sessions: super::udp_sessions::UdpSessions<udp::Association>,
}

impl VlessOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let server = transport::server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing VLESS server"))?,
        )?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid VLESS port"))?;

        let uuid_str = config
            .options
            .get("uuid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::config("Missing UUID for VLess"))?;

        let uuid =
            Uuid::parse_str(uuid_str).map_err(|e| Error::config(format!("Invalid UUID: {}", e)))?;

        let uuid_bytes = *uuid.as_bytes();

        let text = |key: &str| {
            config
                .options
                .get(key)
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| Error::config(format!("VLESS {key} must be a string")))
                })
                .transpose()
        };
        let flag = |key: &str, default| match config.options.get(key) {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| Error::config(format!("VLESS {key} must be boolean"))),
            None => Ok(default),
        };
        let security = text("security")?.unwrap_or("tls").to_ascii_lowercase();
        if !flag("tls", true)? || !matches!(security.as_str(), "tls" | "reality") {
            return Err(Error::config("VLESS requires TLS or REALITY"));
        }
        if !matches!(text("encryption")?, None | Some("" | "none")) {
            return Err(Error::config("Unsupported VLESS encryption"));
        }
        for name in [
            "h2-opts",
            "http-opts",
            "reality-opts",
            "xhttpSettings",
            "streamSettings",
            "spider-x",
            "spider_x",
            "client-fingerprint",
        ] {
            if config.options.contains_key(name) {
                return Err(Error::config(format!("Unsupported VLESS option {name}")));
            }
        }
        let mut explicit_sni = None;
        for key in ["sni", "servername", "server-name", "server_name"] {
            if let Some(value) = text(key)?
                && explicit_sni.replace(value).is_some_and(|s| s != value)
            {
                return Err(Error::config("Conflicting VLESS server names"));
            }
        }
        let sni = transport::server_name(explicit_sni.unwrap_or(&server))?;
        let skip_cert_verify = flag("skip-cert-verify", false)?;
        let udp_enabled = flag("udp", true)?;
        let transport = Transport::parse(&config, &sni, security == "reality")?;
        let alpn = transport.alpn(&config)?;
        let flow = match text("flow")?.unwrap_or("") {
            "" => VlessFlow::None,
            "xtls-rprx-vision" => VlessFlow::XtlsRprxVision,
            "xtls-rprx-vision-udp443" => VlessFlow::XtlsRprxVisionUdp443,
            _ => return Err(Error::config("Unsupported VLESS flow")),
        };
        if flow.is_vision() && !matches!(transport, Transport::Tcp) {
            return Err(Error::config(
                "VLESS Vision requires raw TCP over TLS 1.3 or REALITY",
            ));
        }
        let udp_encoding = Encoding::parse(&config, flow.is_vision())?;
        if text("fingerprint")?.is_some_and(|s| s.trim().is_empty()) {
            return Err(Error::config("Invalid VLESS fingerprint"));
        }
        for key in [
            "public-key",
            "public_key",
            "short-id",
            "short_id",
            "mldsa65-verify",
            "mldsa65_verify",
        ] {
            if text(key)?.is_some() && security != "reality" {
                return Err(Error::config(
                    "VLESS REALITY settings require security=reality",
                ));
            }
        }
        let advanced = crate::engine::tls::AdvancedTlsOptions::from_options(&config.options, &sni)?;
        Ok(Self {
            tag: config.tag,
            transport,
            server,
            port,
            uuid_bytes,
            sni,
            skip_cert_verify,
            alpn,
            advanced,
            flow,
            udp_enabled,
            udp_encoding,
            sessions: super::udp_sessions::UdpSessions::new(),
        })
    }

    fn connect_transport(&self, timeout: Duration) -> Result<VlessStream> {
        if self.flow.is_vision() {
            return vision::connect(self, timeout);
        }
        let tls = Some(transport::TlsOptions {
            sni: &self.sni,
            alpn: &self.alpn,
            skip_cert_verify: self.skip_cert_verify,
            advanced: &self.advanced,
        });
        self.transport
            .connect(&self.server, self.port, tls, timeout)
            .map(VlessStream::new)
    }

    fn handshake(
        &self,
        mut stream: VlessStream,
        target: &TargetAddr,
        cmd: VlessCommand,
    ) -> Result<VlessStream> {
        if target.port() == 0
            && !(cmd == VlessCommand::Udp && self.udp_encoding.is_placeholder(target))
        {
            return Err(Error::protocol("Invalid VLESS destination port"));
        }
        let mut buf = Vec::with_capacity(128);
        buf.push(VLESS_VERSION);
        buf.extend_from_slice(&self.uuid_bytes);

        if self.flow.is_vision() {
            if cmd == VlessCommand::Udp || stream.vision.is_none() {
                return Err(Error::protocol(
                    "Missing Vision transport or invalid command",
                ));
            }
            // Addons.flow is protobuf field 1. The UDP/443 exception is local policy.
            buf.extend_from_slice(crate::protocol::vless::VISION_ADDONS);
        } else {
            buf.push(0);
        }
        buf.push(cmd as u8);
        if cmd != VlessCommand::Mux {
            buf.extend_from_slice(&target.port().to_be_bytes());
            write_address_to_buf(&mut buf, target)?;
        }
        if let Some(vision) = &mut stream.vision {
            vision.allow_direct = cmd == VlessCommand::Tcp;
        }
        stream.inner.write_all(&buf)?;
        stream.inner.flush()?;
        Ok(stream)
    }

    pub fn is_udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    pub fn flow(&self) -> VlessFlow {
        self.flow
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.exchange_datagram(target, data)
    }
}

impl OutboundProxy for VlessOutbound {
    fn connect(&self) -> Result<()> {
        self.connect_transport(Duration::from_secs(30))?;
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        self.sessions.disconnect();
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    fn accepts_udp_domain(&self, require_ip_reply: bool) -> bool {
        self.udp_enabled && self.udp_encoding.accepts_domain(require_ip_reply)
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<super::UdpReplySink>,
    ) -> Result<()> {
        self.submit_datagram(target, data, sink)
    }

    fn test_http_latency(
        &self,
        test_url: &str,
        timeout: std::time::Duration,
    ) -> Result<std::time::Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let target = match probe.url.host.parse() {
            Ok(ip) => TargetAddr::Ip(std::net::SocketAddr::new(ip, probe.url.port)),
            Err(_) => TargetAddr::Domain(probe.url.host.clone(), probe.url.port),
        };
        let mut transport = self.connect_transport(probe.remaining()?)?;
        transport.inner = probe.bound_stream(transport.inner);
        let stream = self.handshake(transport, &target, VlessCommand::Tcp)?;
        probe.finish_stream(probe.bound_stream(Box::new(stream)))
    }

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::RelayEntry for VlessOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        let transport = self.connect_transport(left(end)?)?;
        super::tcp::check_cancelled(cancel)?;
        transport.inner.set_write_timeout(Some(left(end)?))?;
        let stream = self.handshake(transport, target, VlessCommand::Tcp)?;
        stream.inner.set_read_timeout(None)?;
        stream.inner.set_write_timeout(None)?;
        Ok(Box::new(stream))
    }
}

fn write_address_to_buf(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    crate::protocol::vless::write_address(buf, target.into())
        .map_err(|e| Error::protocol(e.to_string()))
}

#[cfg(test)]
fn read_exact_deadline(
    stream: &mut dyn Read,
    buf: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut pos = 0usize;
    while pos < buf.len() {
        match stream.read(&mut buf[pos..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                ));
            }
            Ok(n) => pos += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "read timed out",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn node(extra: &str) -> Result<VlessOutbound> {
        let cfg = nextjson::from_str(&format!(r#"{{"type":"vless","tag":"test","server":"[::1]","port":443,"uuid":"550e8400-e29b-41d4-a716-446655440000",{extra}}}"#)).unwrap();
        VlessOutbound::new(cfg)
    }

    #[test]
    fn transport_config_is_unambiguous_and_validates_before_dial() {
        for invalid in [
            r#""network":"ws","ws-opts":{"headers":{"Host":"bad/path"}}"#,
            r#""network":"xhttp","alpn":["h2","http/1.1"]"#,
            r#""network":"xhttp","xhttp-opts":{"path":"/path\r\nX:test"}"#,
            r#""network":"xhttp","xhttp-opts":{"headers":{"Transfer-Encoding":"chunked"}}"#,
            r#""network":"xhttp","xhttp-opts":{"headers":{"A":"1","a":"2"}}"#,
            r#""network":"xhttp","xhttp-opts":{"mode":"invalid"}"#,
            r#""network":"xhttp","xhttp-opts":{"mode":"stream-one","downloadSettings":{}}"#,
            r#""network":"xhttp","flow":"xtls-rprx-vision""#,
            r#""transport":{"type":"xhttp","scMaxEachPostBytes":0}"#,
            r#""network":"tcp","transport":"xhttp""#,
            r#""network":"grpc","grpc-opts":{"grpc-service-name":"bad path"}"#,
            r#""network":"grpc","grpc-opts":{"unknown":true}"#,
            r#""network":"grpc","alpn":["http/1.1"]"#,
            r#""network":"ws","grpc-opts":{}"#,
            r#""transport":{"type":"ws","path":"/bad path"}"#,
            r#""xhttp-opts":{"path":"/"}"#,
            r#""tls":false"#,
            r#""flow":"unknown""#,
        ] {
            assert!(node(invalid).is_err(), "accepted {invalid}");
        }
        let ws = node(r#""transport":{"type":"ws","path":"/ws","headers":{"Host":"example.org"}}"#)
            .unwrap();
        assert_eq!(ws.alpn, ["http/1.1"]);
        let outbound =
            node(r#""transport":{"type":"xhttp","path":"test?q=1","mode":"stream-up"}"#).unwrap();
        assert_eq!(outbound.alpn, ["h2"]);
        let Transport::Http2(config) = outbound.transport else {
            panic!()
        };
        let transport::h2::H2Config::Xhttp(config) = config.as_ref() else {
            panic!()
        };
        assert_eq!(config.http.host, "[::1]");
        assert_eq!(config.http.path, "/test/?q=1");
    }

    #[test]
    fn response_prefix_survives_timeouts_and_does_not_block_client_first_payload() {
        use crate::common::stream::SyncStream;
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let outbound = node(r#""network":"tcp""#).unwrap();
        let mut vless = outbound
            .handshake(
                VlessStream::new(Box::new(socket)),
                &TargetAddr::Ip("[::1]:443".parse().unwrap()),
                VlessCommand::Tcp,
            )
            .unwrap();
        vless.write_all(b"hello").unwrap();
        let mut request = [0; 43];
        server.read_exact(&mut request).unwrap();
        assert_eq!(&request[17..22], &[0, 1, 1, 187, 3]);
        assert_eq!(&request[38..], b"hello");
        let mut data = [0; 2];
        for fragment in [&[0][..], &[2, 7]] {
            server.write_all(fragment).unwrap();
            assert!(matches!(
                vless.read(&mut data).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
        }
        server.write_all(b"\x08ok").unwrap();
        vless.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ok");
        vless.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(server.read(&mut data).unwrap(), 0);
    }

    #[test]
    fn response_rejects_wrong_version_and_truncated_addons() {
        use std::io::ErrorKind::{InvalidData, UnexpectedEof};
        use std::net::{Shutdown, TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        for (bytes, expected) in [
            (&[1, 0, 42][..], InvalidData),
            (&[0], UnexpectedEof),
            (&[0, 2, 7], UnexpectedEof),
        ] {
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            peer.write_all(bytes).unwrap();
            peer.shutdown(Shutdown::Write).unwrap();
            let mut stream = VlessStream::new(Box::new(client));
            assert_eq!(stream.read(&mut [0; 4]).unwrap_err().kind(), expected);
        }
    }

    #[test]
    fn short_probe_deadline_survives_tls_setup() {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut outbound = node(r#""network":"tcp""#).unwrap();
        outbound.server = "127.0.0.1".into();
        outbound.port = peer.local_addr().unwrap().port();
        let before = Instant::now();
        let result =
            outbound.test_http_latency("http://localhost/ready", Duration::from_millis(100));
        assert!(result.is_err());
        assert!(before.elapsed() < Duration::from_secs(3));
        peer.set_nonblocking(true).unwrap();
        assert!(peer.accept().is_ok());
    }

    #[test]
    fn test_vless_flow_from_str() {
        assert_eq!(
            VlessFlow::from_str("xtls-rprx-vision"),
            VlessFlow::XtlsRprxVision
        );
        assert_eq!(VlessFlow::from_str("vision"), VlessFlow::XtlsRprxVision);
        assert_eq!(
            VlessFlow::from_str("XTLS-RPRX-VISION"),
            VlessFlow::XtlsRprxVision
        );
        assert_eq!(
            VlessFlow::from_str("xtls-rprx-vision-udp443"),
            VlessFlow::XtlsRprxVisionUdp443
        );
        assert_eq!(VlessFlow::from_str(""), VlessFlow::None);
        assert_eq!(VlessFlow::from_str("unknown"), VlessFlow::None);
    }

    #[test]
    fn test_vless_flow_is_vision() {
        assert!(!VlessFlow::None.is_vision());
        assert!(VlessFlow::XtlsRprxVision.is_vision());
        assert!(VlessFlow::XtlsRprxVisionUdp443.is_vision());
    }

    #[test]
    fn test_write_address_domain() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let mut buf = Vec::new();
        write_address_to_buf(&mut buf, &target).unwrap();

        assert_eq!(buf[0], VlessAddressType::Domain as u8);
        assert_eq!(buf[1], 11);
        assert_eq!(&buf[2..13], b"example.com");
    }

    #[test]
    fn test_write_address_ipv4() {
        let addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 168, 1, 1),
            8080,
        ));
        let target = TargetAddr::Ip(addr);
        let mut buf = Vec::new();
        write_address_to_buf(&mut buf, &target).unwrap();

        assert_eq!(buf[0], VlessAddressType::Ipv4 as u8);
        assert_eq!(&buf[1..5], &[192, 168, 1, 1]);
    }

    #[test]
    fn test_write_address_ipv6() {
        let addr = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::LOCALHOST,
            443,
            0,
            0,
        ));
        let target = TargetAddr::Ip(addr);
        let mut buf = Vec::new();
        write_address_to_buf(&mut buf, &target).unwrap();

        assert_eq!(buf[0], VlessAddressType::Ipv6 as u8);
        assert_eq!(buf.len(), 1 + 16);
    }

    #[test]
    fn vision_and_xudp_validate_transport_and_policy_before_dial() {
        for invalid in [
            r#""flow":"xtls-rprx-vision","network":"ws""#,
            r#""flow":"xtls-rprx-vision","network":"grpc""#,
            r#""flow":"xtls-rprx-vision","tls":false"#,
            r#""flow":"xtls-rprx-vision","packet-encoding":"none""#,
            r#""flow":"xtls-rprx-vision","security":"reality""#,
            r#""flow":"xtls-rprx-vision","packet-encoding":"packetaddr""#,
            r#""packet-encoding":"unknown""#,
            r#""packet-encoding":true"#,
            r#""packet_encoding":"xudp""#,
            r#""xudp":true"#,
            r#""public-key":"missing-security""#,
        ] {
            assert!(node(invalid).is_err(), "accepted {invalid}");
        }
        let vision = node(r#""flow":"xtls-rprx-vision""#).unwrap();
        assert_eq!(vision.flow(), VlessFlow::XtlsRprxVision);
        assert_eq!(vision.udp_encoding, Encoding::Xudp);
        let target = TargetAddr::Domain("example.com".into(), 443);
        assert!(matches!(
            vision.relay_udp(&target, b"quic"),
            Err(Error::Protocol { .. })
        ));
        assert_eq!(
            node(r#""packet-encoding":"xudp","network":"ws""#)
                .unwrap()
                .udp_encoding,
            Encoding::Xudp
        );
        assert_eq!(
            node(r#""network":"tcp""#).unwrap().udp_encoding,
            Encoding::Plain
        );
    }

    #[test]
    fn test_vless_outbound_new() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "uuid".to_string(),
            nextjson::Value::String("550e8400-e29b-41d4-a716-446655440000".to_string()),
        );
        options.insert(
            "sni".to_string(),
            nextjson::Value::String("custom.sni.com".to_string()),
        );
        options.insert("skip-cert-verify".to_string(), nextjson::Value::Bool(true));
        options.insert("udp".to_string(), nextjson::Value::Bool(true));

        let config = OutboundConfig {
            tag: "vless-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Vless,
            server: Some("vless.example.com".to_string()),
            port: Some(443),
            options,
        };

        let outbound = VlessOutbound::new(config).unwrap();

        assert_eq!(outbound.tag(), "vless-test");
        assert_eq!(outbound.server, "vless.example.com");
        assert_eq!(outbound.port, 443);
        assert_eq!(outbound.sni, "custom.sni.com");
        assert!(outbound.skip_cert_verify);
        assert!(outbound.is_udp_enabled());
        assert_eq!(outbound.flow(), VlessFlow::None);
    }

    #[test]
    fn test_vless_outbound_missing_uuid() {
        let config = OutboundConfig {
            tag: "vless-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Vless,
            server: Some("vless.example.com".to_string()),
            port: Some(443),
            options: std::collections::HashMap::new(),
        };

        let result = VlessOutbound::new(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_vless_outbound_missing_server() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "uuid".to_string(),
            nextjson::Value::String("550e8400-e29b-41d4-a716-446655440000".to_string()),
        );

        let config = OutboundConfig {
            tag: "vless-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Vless,
            server: None,
            port: Some(443),
            options,
        };

        let result = VlessOutbound::new(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_vless_outbound_default_sni() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "uuid".to_string(),
            nextjson::Value::String("550e8400-e29b-41d4-a716-446655440000".to_string()),
        );

        let config = OutboundConfig {
            tag: "vless-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Vless,
            server: Some("server.example.com".to_string()),
            port: Some(443),
            options,
        };

        let outbound = VlessOutbound::new(config).unwrap();
        assert_eq!(outbound.sni, "server.example.com");
    }

    #[test]
    fn test_vless_outbound_server_addr() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "uuid".to_string(),
            nextjson::Value::String("550e8400-e29b-41d4-a716-446655440000".to_string()),
        );

        let config = OutboundConfig {
            tag: "vless-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Vless,
            server: Some("server.example.com".to_string()),
            port: Some(443),
            options,
        };

        let outbound = VlessOutbound::new(config).unwrap();
        let (server, port) = outbound.server_addr().unwrap();
        assert_eq!(server, "server.example.com");
        assert_eq!(port, 443);
    }
}
