use super::transport::{self, Transport};
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::{Handshake, left};
use crate::crypto::codec::hex_encode;
use crate::crypto::digest::Digest;
use crate::crypto::hash::Sha224;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CRLF: &[u8] = b"\r\n";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrojanCommand {
    Connect = 0x01,
    UdpAssociate = 0x03,
}

pub struct TrojanOutbound {
    config: OutboundConfig,
    server: String,
    port: u16,
    transport: Transport,
    password_hash: [u8; 56],
    sni: String,
    skip_cert_verify: bool,
    alpn: Vec<String>,
    advanced: crate::engine::tls::AdvancedTlsOptions,
    udp: Option<super::uot::Client>,
}

impl TrojanOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let server = transport::server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing server address for Trojan"))?,
        )?;

        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Missing port for Trojan"))?;

        let password = config
            .options
            .get("password")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_default();

        if password.is_empty() {
            return Err(Error::config("Missing password for Trojan"));
        }

        if !transport::flag(&config, "tls", true)? {
            return Err(Error::config("Trojan requires TLS"));
        }
        let (sni, skip_cert_verify, reality) = transport::tls_settings(&config, true)?;
        let sni = sni.unwrap_or_else(|| server.clone());
        let transport = Transport::parse(&config, &sni, reality)?;
        let alpn = transport.alpn(&config)?;

        if config.options.contains_key("udp-over-tcp")
            || config.options.contains_key("udp-over-tcp-version")
        {
            return Err(Error::config("Trojan uses native UDP ASSOCIATE framing"));
        }
        let udp = transport::flag(&config, "udp", true)?.then(super::uot::Client::trojan);

        let password_hash = compute_password_hash(&password);

        let advanced = crate::engine::tls::AdvancedTlsOptions::from_options(&config.options, &sni)?;

        Ok(Self {
            config,
            server,
            port,
            transport,
            password_hash,
            sni,
            skip_cert_verify,
            alpn,
            advanced,
            udp,
        })
    }

    fn connect_transport(&self, timeout: Duration) -> Result<BoxStream> {
        let tls = Some(transport::TlsOptions {
            sni: &self.sni,
            alpn: &self.alpn,
            skip_cert_verify: self.skip_cert_verify,
            advanced: &self.advanced,
        });
        self.transport
            .connect(&self.server, self.port, tls, timeout)
    }

    fn handshake<S: Read + Write + ?Sized>(
        &self,
        stream: &mut S,
        target: &TargetAddr,
        cmd: TrojanCommand,
    ) -> Result<()> {
        let mut buf = Vec::with_capacity(128);

        buf.extend_from_slice(&self.password_hash);
        buf.extend_from_slice(CRLF);
        buf.push(cmd as u8);

        write_address_to_buf(&mut buf, target)?;

        buf.extend_from_slice(CRLF);

        stream
            .write_all(&buf)
            .map_err(|e| Error::network(format!("Failed to send Trojan handshake: {}", e)))?;

        stream
            .flush()
            .map_err(|e| Error::network(format!("Failed to flush Trojan handshake: {}", e)))?;

        tracing::debug!("Trojan handshake sent for target: {}", target);

        Ok(())
    }

    pub fn is_udp_enabled(&self) -> bool {
        self.udp.is_some()
    }

    fn udp_client(&self) -> Result<&super::uot::Client> {
        self.udp
            .as_ref()
            .ok_or_else(|| Error::config("UDP relay is not enabled for this Trojan proxy"))
    }

    fn open_udp(&self, target: &TargetAddr, end: Instant) -> Result<BoxStream> {
        let mut stream = self.connect_transport(left(end)?)?;
        let mut handshake = Handshake {
            io: &mut *stream,
            end,
        };
        self.handshake(&mut handshake, target, TrojanCommand::UdpAssociate)?;
        Ok(stream)
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.udp_client()?
            .exchange(target, data, |dst, end| self.open_udp(dst, end))
    }
}

impl OutboundProxy for TrojanOutbound {
    fn connect(&self) -> Result<()> {
        let _tls_stream = self.connect_transport(Duration::from_secs(30))?;
        tracing::info!(
            "Trojan outbound '{}' can reach {}:{}",
            self.config.tag,
            self.server,
            self.port
        );
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(client) = &self.udp {
            client.disconnect();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.is_udp_enabled()
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.udp_client()?
            .submit(target, data, sink, |dst, end| self.open_udp(dst, end))
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let target = match probe.url.host.parse() {
            Ok(ip) => TargetAddr::Ip(std::net::SocketAddr::new(ip, probe.url.port)),
            Err(_) => TargetAddr::Domain(probe.url.host.clone(), probe.url.port),
        };
        let stream = probe.bound_stream(self.connect_transport(probe.remaining()?)?);
        let mut stream = stream;
        self.handshake(&mut stream, &target, TrojanCommand::Connect)?;
        probe.finish_stream(stream)
    }

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::RelayEntry for TrojanOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        let mut stream = self.connect_transport(left(end)?)?;
        super::tcp::check_cancelled(cancel)?;
        let mut handshake = Handshake {
            io: &mut *stream,
            end,
        };
        self.handshake(&mut handshake, target, TrojanCommand::Connect)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }
}

fn compute_password_hash(password: &str) -> [u8; 56] {
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let result = hasher.finalize();
    let hex_str = hex_encode(&result);
    let mut hash = [0u8; 56];
    hash.copy_from_slice(hex_str.as_bytes());
    hash
}

fn write_address_to_buf(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    crate::protocol::address::AddressRef::from(target)
        .write_to_vec(buf)
        .map_err(|e| Error::protocol(e.to_string()))
}

#[cfg(test)]
use super::uot::trojan_packet as build_udp_packet;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_hash() {
        let password = "test_password";
        let hash = compute_password_hash(password);

        assert_eq!(hash.len(), 56);

        let hash_str = std::str::from_utf8(&hash).unwrap();
        assert!(hash_str.chars().all(|c| c.is_ascii_hexdigit()));

        let hash2 = compute_password_hash(password);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_password_hash_known_value() {
        let password = "password123";
        let hash = compute_password_hash(password);
        let hash_str = std::str::from_utf8(&hash).unwrap();

        let mut hasher = Sha224::new();
        hasher.update(password.as_bytes());
        let expected = hex_encode(&hasher.finalize());

        assert_eq!(hash_str, expected);
    }

    #[test]
    fn test_write_address_domain() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let mut buf = Vec::new();
        write_address_to_buf(&mut buf, &target).unwrap();

        assert_eq!(buf[0], 0x03);
        assert_eq!(buf[1], 11);
        assert_eq!(&buf[2..13], b"example.com");
        assert_eq!(&buf[13..15], &[0x01, 0xBB]);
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

        assert_eq!(buf[0], 0x01);
        assert_eq!(&buf[1..5], &[192, 168, 1, 1]);
        assert_eq!(&buf[5..7], &[0x1F, 0x90]);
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

        assert_eq!(buf[0], 0x04);
        assert_eq!(buf.len(), 1 + 16 + 2);
    }

    #[test]
    fn test_build_udp_packet() {
        let target = TargetAddr::Domain("test.com".to_string(), 53);
        let data = b"hello";
        let packet = build_udp_packet(&target, data).unwrap();

        assert_eq!(packet[0], 0x03);
        assert_eq!(packet[1], 8);
        assert_eq!(&packet[2..10], b"test.com");
        assert_eq!(&packet[10..12], &53u16.to_be_bytes());

        let length = u16::from_be_bytes([packet[12], packet[13]]);
        assert_eq!(length, 5);

        assert_eq!(&packet[14..16], CRLF);

        assert_eq!(&packet[16..], b"hello");
    }

    #[test]
    fn udp_associate_reuses_tls_and_delivers_late_split_replies() {
        use courierust::courierust_io::{BufReader, Write as CourierWrite};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = TrojanOutbound::new(OutboundConfig {
            tag: "trojan-loopback".into(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: Some("127.0.0.1".into()),
            port: Some(listener.local_addr().unwrap().port()),
            options: [
                ("password".into(), "test".into()),
                ("sni".into(), "localhost".into()),
                ("skip-cert-verify".into(), true.into()),
            ]
            .into(),
        })
        .unwrap();
        let peer = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let acceptor = super::super::test_tls::acceptor(b"");
            let mut tls = acceptor.accept(&socket, &socket).unwrap();
            let mut expected = compute_password_hash("test").to_vec();
            expected.extend_from_slice(b"\r\n\x03\x01\xc0\0\x02\x01\x01\xbb\r\n");
            expected.extend_from_slice(b"\x01\xc0\0\x02\x01\x01\xbb\0\x01\r\na");
            expected.extend_from_slice(b"\x01\xc0\0\x02\x01\x01\xbb\0\x01\r\nb");
            let mut request = vec![0; expected.len()];
            BufReader::new(&mut tls, 4096)
                .read_exact_into(&mut request)
                .unwrap();
            assert_eq!(request, expected);
            // An unrelated datagram from the same port cannot be attributed
            // to this destination. Split the next frame inside its length.
            tls.write_all(b"\x01\xc0\0\x02\x02\x01\xbb\0\x01\r\n!\x01\xc0\0\x02\x01\x01\xbb\0")
                .unwrap();
            tls.flush().unwrap();
            std::thread::sleep(crate::common::stream::RELAY_READ_POLL * 3);
            tls.write_all(b"\x03\r\none\x01\xc0\0\x02\x01\x01\xbb\0\x03\r\ntwo\x01\xc0\0\x02\x01\x01\xbb\0\0\r\n").unwrap();
            tls.flush().unwrap();
        });
        let target = TargetAddr::Ip("192.0.2.1:443".parse().unwrap());
        let tracker = Arc::new(crate::engine::connection_tracker::ConnectionTracker::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = UdpReplySink::with_tracker(tracker.clone(), move |from, bytes| {
            tx.send((from.clone(), bytes.to_vec())).unwrap();
        });
        proxy.udp_submit(&target, b"a", &sink).unwrap();
        proxy.udp_submit(&target, b"b", &sink).unwrap();
        for reply in [b"one".as_slice(), b"two", b""] {
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                (target.clone(), reply.to_vec())
            );
        }
        peer.join().unwrap();
        assert_eq!(tracker.total_download(), 6);
    }

    #[test]
    fn trojan_rejects_invalid_udp_and_uot_options() {
        let mut cfg = OutboundConfig {
            tag: "trojan".into(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: Some("localhost".into()),
            port: Some(443),
            options: [
                ("password".into(), "test".into()),
                ("udp".into(), false.into()),
            ]
            .into(),
        };
        let disabled = TrojanOutbound::new(cfg.clone()).unwrap();
        let dst = TargetAddr::Ip("[::1]:53".parse().unwrap());
        assert!(!disabled.supports_udp());
        assert!(
            disabled
                .udp_submit(&dst, b"x", &UdpReplySink::new(|_, _| {}))
                .is_err()
        );
        assert!(disabled.relay_udp(&dst, b"x").is_err());
        cfg.options.insert("udp".into(), true.into());
        cfg.options.insert("udp-over-tcp".into(), true.into());
        assert!(TrojanOutbound::new(cfg).is_err());
        assert!(build_udp_packet(&dst, &vec![0; 65536]).is_err());
    }

    #[test]
    fn test_trojan_outbound_new() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "password".to_string(),
            nextjson::Value::String("test_pass".to_string()),
        );
        options.insert(
            "sni".to_string(),
            nextjson::Value::String("custom.sni.com".to_string()),
        );
        options.insert("skip-cert-verify".to_string(), nextjson::Value::Bool(true));
        options.insert("udp".to_string(), nextjson::Value::Bool(true));

        let config = OutboundConfig {
            tag: "trojan-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: Some("trojan.example.com".to_string()),
            port: Some(443),
            options,
        };

        let outbound = TrojanOutbound::new(config).unwrap();

        assert_eq!(outbound.tag(), "trojan-test");
        assert_eq!(outbound.server, "trojan.example.com");
        assert_eq!(outbound.port, 443);
        assert_eq!(outbound.sni, "custom.sni.com");
        assert!(outbound.skip_cert_verify);
        assert!(outbound.is_udp_enabled());
    }

    #[test]
    fn test_trojan_outbound_missing_password() {
        let config = OutboundConfig {
            tag: "trojan-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: Some("trojan.example.com".to_string()),
            port: Some(443),
            options: std::collections::HashMap::new(),
        };

        let result = TrojanOutbound::new(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_trojan_outbound_missing_server() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "password".to_string(),
            nextjson::Value::String("test".to_string()),
        );

        let config = OutboundConfig {
            tag: "trojan-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: None,
            port: Some(443),
            options,
        };

        let result = TrojanOutbound::new(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_trojan_outbound_default_sni() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "password".to_string(),
            nextjson::Value::String("test".to_string()),
        );

        let config = OutboundConfig {
            tag: "trojan-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: Some("server.example.com".to_string()),
            port: Some(443),
            options,
        };

        let outbound = TrojanOutbound::new(config).unwrap();
        assert_eq!(outbound.sni, "server.example.com");
    }

    #[test]
    fn test_trojan_outbound_server_addr() {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "password".to_string(),
            nextjson::Value::String("test".to_string()),
        );

        let config = OutboundConfig {
            tag: "trojan-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Trojan,
            server: Some("server.example.com".to_string()),
            port: Some(443),
            options,
        };

        let outbound = TrojanOutbound::new(config).unwrap();
        let (server, port) = outbound.server_addr().unwrap();
        assert_eq!(server, "server.example.com");
        assert_eq!(port, 443);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_domain() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9]{0,62}(\\.[a-z][a-z0-9]{0,62}){0,3}"
            .prop_filter("domain must be <= 255 bytes", |s| s.len() <= 255)
    }

    fn arb_port() -> impl Strategy<Value = u16> {
        1u16..=65535u16
    }

    fn arb_ipv4() -> impl Strategy<Value = std::net::Ipv4Addr> {
        (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>())
            .prop_map(|(a, b, c, d)| std::net::Ipv4Addr::new(a, b, c, d))
    }

    fn arb_ipv6() -> impl Strategy<Value = std::net::Ipv6Addr> {
        (
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
        )
            .prop_map(|(a, b, c, d, e, f, g, h)| std::net::Ipv6Addr::new(a, b, c, d, e, f, g, h))
    }

    fn arb_target_addr() -> impl Strategy<Value = TargetAddr> {
        prop_oneof![
            (arb_domain(), arb_port()).prop_map(|(d, p)| TargetAddr::Domain(d, p)),
            (arb_ipv4(), arb_port()).prop_map(|(ip, p)| TargetAddr::Ip(std::net::SocketAddr::V4(
                std::net::SocketAddrV4::new(ip, p)
            ))),
            (arb_ipv6(), arb_port()).prop_map(|(ip, p)| TargetAddr::Ip(std::net::SocketAddr::V6(
                std::net::SocketAddrV6::new(ip, p, 0, 0)
            ))),
        ]
    }

    fn arb_password() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9!@#$%^&*]{1,64}"
    }

    fn arb_udp_data() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 1..1024)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        #[test]
        fn prop_password_hash_deterministic(password in arb_password()) {
            let hash1 = compute_password_hash(&password);
            let hash2 = compute_password_hash(&password);
            prop_assert_eq!(hash1, hash2);
        }

        #[test]
        fn prop_password_hash_length(password in arb_password()) {
            let hash = compute_password_hash(&password);
            prop_assert_eq!(hash.len(), 56);
        }

        #[test]
        fn prop_password_hash_hex_chars(password in arb_password()) {
            let hash = compute_password_hash(&password);
            let hash_str = std::str::from_utf8(&hash).unwrap();
            prop_assert!(hash_str.chars().all(|c| c.is_ascii_hexdigit()));
        }

        #[test]
        fn prop_address_encoding_domain(domain in arb_domain(), port in arb_port()) {
            let target = TargetAddr::Domain(domain.clone(), port);
            let mut buf = Vec::new();
            write_address_to_buf(&mut buf, &target).unwrap();

            prop_assert_eq!(buf[0], 0x03);
            prop_assert_eq!(buf[1] as usize, domain.len());
            prop_assert_eq!(&buf[2..2 + domain.len()], domain.as_bytes());

            let port_bytes = &buf[2 + domain.len()..];
            let decoded_port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
            prop_assert_eq!(decoded_port, port);
        }

        #[test]
        fn prop_address_encoding_ipv4(ip in arb_ipv4(), port in arb_port()) {
            let addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, port));
            let target = TargetAddr::Ip(addr);
            let mut buf = Vec::new();
            write_address_to_buf(&mut buf, &target).unwrap();

            prop_assert_eq!(buf[0], 0x01);
            prop_assert_eq!(&buf[1..5], &ip.octets());

            let decoded_port = u16::from_be_bytes([buf[5], buf[6]]);
            prop_assert_eq!(decoded_port, port);
        }

        #[test]
        fn prop_address_encoding_ipv6(ip in arb_ipv6(), port in arb_port()) {
            let addr = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(ip, port, 0, 0));
            let target = TargetAddr::Ip(addr);
            let mut buf = Vec::new();
            write_address_to_buf(&mut buf, &target).unwrap();

            prop_assert_eq!(buf[0], 0x04);
            prop_assert_eq!(&buf[1..17], &ip.octets());

            let decoded_port = u16::from_be_bytes([buf[17], buf[18]]);
            prop_assert_eq!(decoded_port, port);
        }

        #[test]
        fn prop_udp_packet_structure(target in arb_target_addr(), data in arb_udp_data()) {
            let packet = build_udp_packet(&target, &data).unwrap();

            let addr_len = match &target {
                TargetAddr::Domain(d, _) => 1 + 1 + d.len() + 2,
                TargetAddr::Ip(std::net::SocketAddr::V4(_)) => 1 + 4 + 2,
                TargetAddr::Ip(std::net::SocketAddr::V6(_)) => 1 + 16 + 2,
            };

            let expected_len = addr_len + 2 + 2 + data.len();
            prop_assert_eq!(packet.len(), expected_len);

            let length_offset = addr_len;
            let length = u16::from_be_bytes([packet[length_offset], packet[length_offset + 1]]);
            prop_assert_eq!(length as usize, data.len());

            let crlf_offset = length_offset + 2;
            prop_assert_eq!(&packet[crlf_offset..crlf_offset + 2], CRLF);

            let data_offset = crlf_offset + 2;
            prop_assert_eq!(&packet[data_offset..], &data[..]);
        }

        #[test]
        fn prop_different_passwords_different_hashes(
            password1 in arb_password(),
            password2 in arb_password()
        ) {
            prop_assume!(password1 != password2);
            let hash1 = compute_password_hash(&password1);
            let hash2 = compute_password_hash(&password2);
            prop_assert_ne!(hash1, hash2);
        }
    }
}
