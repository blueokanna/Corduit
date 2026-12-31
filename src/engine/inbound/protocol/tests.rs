mod sip022;
mod snell;

use super::*;
use crate::common::socket::reserve_tcp_udp;
use crate::engine::config::{Config, InboundType, listener_options::TlsOptions as Settings};
use crate::engine::network::InstanceNetwork;
use crate::engine::outbound::TargetAddr;
use crate::engine::proxy::ProxyManager;
use crate::protocol::cert::{pem_encode, pkcs8_pem};
use crate::protocol::tls::{BoxStream, ClientConfig, TlsConnector};
use nextjson::Value;
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::time::Instant;

const CERT: &[u8] = include_bytes!("../../../protocol/tls13/testdata/ec_cert.der");
const KEY: &[u8] = include_bytes!("../../../protocol/tls13/testdata/ec_key.der");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const PASSWORD: &str = "abc";
const WAIT: Duration = Duration::from_secs(5);
const BOTH: [InboundType; 2] = [InboundType::Trojan, InboundType::Vless];

fn config(kind: InboundType) -> InboundConfig {
    let (key, value) = if matches!(kind, InboundType::Trojan | InboundType::GostRelay) {
        ("password", PASSWORD)
    } else {
        ("uuid", UUID)
    };
    InboundConfig {
        inbound_type: kind,
        tag: "edge".into(),
        listen: "127.0.0.1".into(),
        port: 0,
        options: [
            ("cert-file".into(), "absent.crt".into()),
            ("key-file".into(), "absent.key".into()),
            (key.into(), value.into()),
        ]
        .into(),
    }
}

fn users(kind: InboundType) -> InboundConfig {
    let mut cfg = config(kind);
    let key = if matches!(kind, InboundType::Trojan | InboundType::GostRelay) {
        "password"
    } else {
        "uuid"
    };
    let value = cfg.options.remove(key).unwrap();
    let user = Value::Object(
        [
            (String::from("name"), "alice".into()),
            (String::from(key), value),
        ]
        .into_iter()
        .collect(),
    );
    cfg.options.insert("users".into(), Value::Array(vec![user]));
    cfg
}

fn validate_protocol_inbound(config: &InboundConfig) -> Result<()> {
    ListenerOptions::parse(config).map(drop)
}

#[test]
fn offline_validation_requires_unambiguous_credentials_and_tls_paths() {
    for kind in BOTH {
        validate_protocol_inbound(&config(kind)).unwrap();
        validate_protocol_inbound(&users(kind)).unwrap();
        for key in ["cert-file", "key-file", "users"] {
            let mut cfg = users(kind);
            cfg.options.remove(key);
            assert!(validate_protocol_inbound(&cfg).is_err());
        }
        for (key, value) in [
            ("udp", Value::String("false".into())),
            ("users", Value::Array(vec![])),
            ("tls", false.into()),
            ("key-file", " ".into()),
            ("flow", "unknown-flow".into()),
            ("flow", "".into()),
            ("flow", false.into()),
            ("password", " ".into()),
            ("uuid", "invalid-private-uuid".into()),
        ] {
            let mut cfg = config(kind);
            cfg.options.insert(key.into(), value);
            let err = validate_protocol_inbound(&cfg).unwrap_err().to_string();
            assert!(!err.contains("invalid-private-uuid"));
        }
        let (key, valid, other) = if kind == InboundType::Trojan {
            ("password", PASSWORD, "another")
        } else {
            ("uuid", UUID, "00112233-4455-6677-8899-aabbccddee00")
        };
        for (name, value, ok) in [
            ("bob", valid, false),
            ("ALICE", other, false),
            ("bob", other, true),
        ] {
            let mut cfg = users(kind);
            let Some(Value::Array(entries)) = cfg.options.get_mut("users") else {
                unreachable!()
            };
            entries.push(Value::Object(
                [
                    (String::from("name"), Value::from(name)),
                    (String::from(key), Value::from(value)),
                ]
                .into_iter()
                .collect(),
            ));
            assert_eq!(validate_protocol_inbound(&cfg).is_ok(), ok);
        }
    }
    let mut cfg = config(InboundType::Vless);
    cfg.options
        .insert("uuid".into(), "00000000000000000000000000000000".into());
    assert!(validate_protocol_inbound(&cfg).is_err());
}

fn address(port: u16) -> Vec<u8> {
    let mut bytes = vec![1, 127, 0, 0, 1];
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes
}

fn request(kind: InboundType, udp: bool, port: u16) -> Vec<u8> {
    if kind == InboundType::GostRelay {
        let mut bytes = if udp {
            b"\x01\x81\0\x1c\x04\0\x02\0\x01".to_vec()
        } else {
            b"\x01\x01\0\x17".to_vec()
        };
        bytes.extend_from_slice(b"\x01\0\x0a\x05alice\x03abc\x02\0\x07");
        bytes.extend(address(port));
        return bytes;
    }
    if kind == InboundType::Trojan {
        let mut bytes = b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7\r\n".to_vec();
        bytes.push(if udp { 3 } else { 1 });
        bytes.extend(address(port));
        bytes.extend(b"\r\n");
        bytes
    } else {
        let mut bytes = vec![
            0, 0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255, 0,
        ];
        bytes.push(if udp { 2 } else { 1 });
        bytes.extend(port.to_be_bytes());
        bytes.extend([1, 127, 0, 0, 1]);
        bytes
    }
}

fn frame(kind: InboundType, port: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![];
    if kind == InboundType::Trojan {
        bytes.extend(address(port));
    }
    bytes.extend((data.len() as u16).to_be_bytes());
    if kind == InboundType::Trojan {
        bytes.extend(b"\r\n");
    }
    bytes.extend(data);
    bytes
}

#[test]
fn only_the_vless_udp_packetaddr_marker_accepts_port_zero() {
    let kind = InboundType::Vless;
    let auth = Settings::parse(&config(kind)).unwrap().auth;
    for (udp, host, accepted) in [
        (true, crate::protocol::packetaddr::HOST, true),
        (false, crate::protocol::packetaddr::HOST, false),
        (true, "example.org", false),
    ] {
        let mut header = request(kind, udp, 0);
        header.truncate(21);
        header.extend([2, host.len() as u8]);
        header.extend_from_slice(host.as_bytes());
        let parsed = auth.request(&mut header.as_slice());
        if accepted {
            assert!(matches!(
                parsed.unwrap().udp,
                Some(wire::Framing::PacketAddr)
            ));
        } else {
            assert!(parsed.is_err());
        }
    }
    assert!(
        auth.request(&mut request(kind, true, 0).as_slice())
            .is_err()
    );
}

#[test]
fn rejects_truncation_unsupported_commands_and_invalid_addresses() {
    for kind in BOTH {
        let mut cfg = config(kind);
        cfg.options.insert("udp".into(), false.into());
        let auth = Settings::parse(&cfg).unwrap().auth;
        let header = request(kind, false, 443);
        for i in 0..header.len() {
            assert!(auth.request(&mut &header[..i]).is_err());
        }
        assert!(
            auth.request(&mut request(kind, true, 443).as_slice())
                .is_err()
        );
        assert!(
            auth.request(&mut request(kind, false, 0).as_slice())
                .is_err()
        );
        let bad: &[(usize, u8)] = if kind == InboundType::Trojan {
            &[(56, 0), (58, 2), (59, 2), (66, 0)]
        } else {
            &[(0, 1), (17, 1), (18, 3), (21, 4)]
        };
        for &(pos, value) in bad {
            let mut packet = header.clone();
            packet[pos] = value;
            assert!(auth.request(&mut packet.as_slice()).is_err());
        }
        let mut domain = header[..if kind == InboundType::Trojan { 59 } else { 21 }].to_vec();
        domain.push(if kind == InboundType::Trojan { 3 } else { 2 });
        domain.extend(b"\x0bExample.COM");
        if kind == InboundType::Trojan {
            domain.extend(b"\x01\xbb\r\n");
        }
        assert_eq!(
            auth.request(&mut domain.as_slice()).unwrap().target,
            TargetAddr::Domain("example.com".into(), 443)
        );
        let pos = domain.iter().position(|b| *b == b'E').unwrap();
        domain[pos] = b'\n';
        assert!(auth.request(&mut domain.as_slice()).is_err());
    }
    assert!(wire::datagram(&mut &b"\x01\x7f\0\0\x01\0\x35\0\0\rX"[..], None).is_err());
}

fn loopback_pair() -> (TcpListener, SocketAddr, UdpSocket) {
    let (port, (tcp, udp)) = reserve_tcp_udp();
    (tcp, SocketAddr::from(([127, 0, 0, 1], port)), udp)
}

#[test]
fn ephemeral_pair_releases_udp_and_reselects_on_tcp_conflict() {
    let listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let (_busy, conflict, first_udp) = loopback_pair();
    let (next_tcp, available, next_udp) = loopback_pair();
    let mut first_udp = Some(first_udp);
    let mut next_tcp = Some(next_tcp);
    let mut next_udp = Some(next_udp);
    let (tcp, addr, udp) = bind_pair_with(
        listen,
        |addr| {
            if let Some(socket) = first_udp.take() {
                assert_eq!(addr, listen);
                return Ok(socket);
            }
            assert_eq!(addr, available);
            Ok(next_udp.take().expect("expected one retry"))
        },
        |port| {
            if port != 0 {
                assert_eq!(port, conflict.port());
                return bind_tcp_listener("127.0.0.1", port, "test");
            }
            let _released = UdpSocket::bind(conflict)?;
            Ok((next_tcp.take().expect("TCP should choose once"), available))
        },
    )
    .unwrap();
    assert_eq!(addr, available);
    assert_eq!(tcp.local_addr().unwrap(), addr);
    assert_eq!(udp.local_addr().unwrap(), addr);
}

#[test]
fn ephemeral_pair_returns_unrelated_errors_immediately() {
    let listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut attempts = 0;
    let error = bind_pair_with(listen, UdpSocket::bind, |port| {
        assert_ne!(port, 0);
        attempts += 1;
        Err(Error::network_io(
            "test TCP bind",
            io::ErrorKind::AddrNotAvailable.into(),
        ))
    })
    .unwrap_err();
    assert_eq!(
        error.io_cause().unwrap().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    assert_eq!(attempts, 1);
}

#[cfg(windows)]
#[test]
fn windows_port_conflicts_preserve_fixed_ports_and_bound_ephemeral_retries() {
    use crate::common::socket::reserve_test_port;
    use socket2::{Domain, Socket, Type};
    let (conflict, _busy) = reserve_test_port(|port| {
        let wildcard = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        wildcard.set_exclusive_address(true)?;
        wildcard.bind(&SocketAddr::from(([0; 4], port)).into())?;
        let _tcp = TcpListener::bind(("127.0.0.1", port))?;
        Ok((port, wildcard))
    });
    let error = bind_pair("127.0.0.1", conflict, "test").unwrap_err();
    assert!(matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::PermissionDenied));
    drop(TcpListener::bind(("127.0.0.1", conflict)).unwrap());

    // Make each transport choose a port owned exclusively by the other one.
    let (reserved, _tcp) = reserve_test_port(|port| {
        let wildcard = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        wildcard.set_exclusive_address(true)?;
        wildcard.bind(&SocketAddr::from(([0; 4], port)).into())?;
        let _udp = UdpSocket::bind(("127.0.0.1", port))?;
        Ok((port, wildcard))
    });
    let error = bind_pair("127.0.0.1", reserved, "test").unwrap_err();
    assert_eq!(error.io_cause().unwrap().raw_os_error(), Some(10013));

    let mut udp_first = 0;
    let mut tcp_first = 0;
    let error = bind_pair_with(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        |mut addr| {
            if addr.port() == 0 {
                udp_first += 1;
                addr.set_port(reserved);
            } else {
                assert_eq!(addr.port(), conflict);
            }
            UdpSocket::bind(addr)
        },
        |port| {
            let port = if port == 0 {
                tcp_first += 1;
                conflict
            } else {
                assert_eq!(port, reserved);
                port
            };
            bind_tcp_listener("127.0.0.1", port, "test")
        },
    )
    .unwrap_err();
    assert_eq!(error.io_cause().unwrap().raw_os_error(), Some(10013));
    assert_eq!((udp_first, tcp_first), (8, 8));
    let _released_tcp = TcpListener::bind(("127.0.0.1", conflict)).unwrap();
    let _released_udp = UdpSocket::bind(("127.0.0.1", reserved)).unwrap();
}

struct Fixture {
    listener: ProtocolInbound,
    addr: SocketAddr,
}

impl Fixture {
    fn new(kind: InboundType) -> Self {
        Self::with_udp(kind, true)
    }

    fn with_udp(kind: InboundType, udp: bool) -> Self {
        Self::start(kind, udp, false)
    }

    fn start(kind: InboundType, udp: bool, vision: bool) -> Self {
        Self::configured(kind, udp, vision, "aes-128-gcm", PASSWORD, None)
    }

    fn configured(
        kind: InboundType,
        udp: bool,
        vision: bool,
        method: &str,
        password: &str,
        snell_mode: Option<&str>,
    ) -> Self {
        let cfg: Config = nextjson::from_str(r#"{
            "outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"reject","tag":"DENY"}],
            "rules":[{"type":"in-user","payload":"alice","outbound":"DIRECT"},{"type":"match","outbound":"DENY"}]
        }"#).unwrap();
        let network = InstanceNetwork::isolated(&cfg);
        let proxy = ProxyManager::new_isolated(cfg, vec![], vec![], network).unwrap();
        let dir = tempfile::Builder::new()
            .prefix(".corduit-inbound-")
            .tempdir_in(".")
            .unwrap();
        let mut inbound = users(kind);
        inbound.options.insert("udp".into(), udp.into());
        if vision {
            inbound
                .options
                .insert("flow".into(), "xtls-rprx-vision".into());
        }
        for (key, value) in [
            ("cert-file", pem_encode("CERTIFICATE", CERT)),
            ("key-file", pkcs8_pem(KEY)),
        ] {
            let path = dir.path().join(key);
            fs::write(&path, value).unwrap();
            inbound
                .options
                .insert(key.into(), path.to_str().unwrap().into());
        }
        if kind == InboundType::Snell {
            inbound.options = [
                (
                    "version".into(),
                    if snell_mode.is_some() { 6u64 } else { 4u64 }.into(),
                ),
                ("psk".into(), PASSWORD.into()),
                ("user".into(), "alice".into()),
                ("udp".into(), udp.into()),
            ]
            .into();
            if let Some(mode) = snell_mode {
                inbound.options.insert("mode".into(), mode.into());
            }
        } else if kind == InboundType::Shadowsocks {
            inbound.options = [
                ("cipher".into(), method.into()),
                ("password".into(), password.into()),
                ("user".into(), "alice".into()),
                ("udp".into(), udp.into()),
            ]
            .into();
        }
        // The TCP-only test needs to prove that UDP stays free on this port.
        // A TCP port selected by the OS may already be reserved for UDP.
        let reservation = (kind == InboundType::Shadowsocks && !udp).then(|| {
            let (port, sockets) = reserve_tcp_udp();
            inbound.port = port;
            sockets
        });
        let listener = ProtocolInbound::new(
            inbound,
            proxy.router(),
            proxy.outbound_manager_arc(),
            Arc::new(RwLock::new(true)),
            &SaltHistories::default(),
        );
        let _udp_guard = reservation.map(|(_, udp)| udp);
        listener.start().unwrap();
        let addr = listener.running.lock().as_ref().unwrap().listener.addr();
        dir.close().unwrap(); // Handshakes must use only the identity loaded at start.
        Self { listener, addr }
    }

    fn connect(&self) -> BoxStream {
        let socket = TcpStream::connect_timeout(&self.addr, WAIT).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        let mut connector = TlsConnector::new(ClientConfig::default()).unwrap();
        connector.trust_fixture(CERT);
        let stream = connector.connect(socket, "localhost").unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream
    }
}

fn until(mut test: impl FnMut() -> bool) {
    let start = Instant::now();
    while !test() {
        assert!(
            start.elapsed() < WAIT,
            "timed out awaiting loopback operation"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn closed(input: &mut impl Read) {
    match input.read(&mut [0]) {
        Ok(0) => (),
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) => {}
        other => panic!("expected prompt disconnect, got {other:?}"),
    }
}

fn expect(input: &mut impl Read, bytes: &[u8]) {
    let mut data = vec![0; bytes.len()];
    input.read_exact(&mut data).unwrap();
    assert_eq!(data, bytes);
}

#[test]
fn tls_authentication_precedes_routing_and_stop_interrupts_handshakes() {
    for kind in BOTH {
        let fixture = Fixture::new(kind);
        let mut client = fixture.connect();
        let mut packet = request(kind, false, 1234);
        packet[5] ^= 1;
        client.write_all(&packet).unwrap();
        client.flush().unwrap();
        closed(&mut client);
        assert_eq!(
            fixture
                .listener
                .outbounds
                .connection_tracker()
                .total_count(),
            0
        );
        let mut pending = TcpStream::connect(fixture.addr).unwrap();
        pending.set_read_timeout(Some(WAIT)).unwrap();
        pending.write_all(&[22, 3, 1]).unwrap();
        until(|| {
            fixture
                .listener
                .running
                .lock()
                .as_ref()
                .unwrap()
                .clients
                .lock()
                .active
                .iter()
                .any(|t| t.strong_count() != 0)
        });
        fixture.listener.stop().unwrap();
        closed(&mut pending);
        assert!(fixture.listener.start().is_err());
    }
}

fn vision_request(cmd: u8, port: u16) -> Vec<u8> {
    let mut header = request(InboundType::Vless, false, port);
    let suffix = header.split_off(17);
    header.extend(b"\x12\x0a\x10xtls-rprx-vision");
    header.push(cmd);
    if cmd != 3 {
        header.extend(&suffix[2..]);
    }
    header
}

#[test]
fn vision_requires_tls13_and_honors_tcp_only_listeners() {
    use courierust::courierust_tls::{ClientConfig, RootStore, TlsConnector};
    let client = TlsConnector::new(ClientConfig {
        roots: RootStore::new(),
        verify: false,
        alpn: vec![],
        now: 0,
        min_version: TlsVersion::Tls12,
        max_version: TlsVersion::Tls12,
        identity: None,
        profile: None,
    });
    for vision in [false, true] {
        let fixture = Fixture::start(InboundType::Vless, false, vision);
        let socket = TcpStream::connect_timeout(&fixture.addr, WAIT).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        let connected = client.connect("localhost", &socket, &socket);
        assert_eq!(connected.is_ok(), !vision);
        if vision {
            let mut stream = fixture.connect();
            stream.write_all(&vision_request(3, 53)).unwrap();
            stream.flush().unwrap();
            closed(&mut stream);
        }
    }
}

#[test]
fn vision_listener_rejects_flow_mismatch_plain_udp_and_raw_mux_before_routing() {
    let kind = InboundType::Vless;
    let mut cfg = config(InboundType::Trojan);
    cfg.options.insert("flow".into(), "xtls-rprx-vision".into());
    assert!(validate_protocol_inbound(&cfg).is_err());
    let listener = Fixture::start(kind, true, true);
    let mut changed = vision_request(1, 443);
    changed[35] ^= 1;
    let mut raw = vision_request(3, 53);
    raw.extend(xudp_packet(9, 1, Some(53), Some(b"unframed request")));
    for bytes in [
        request(kind, false, 443),
        changed,
        vision_request(2, 53),
        raw,
    ] {
        let mut client = listener.connect();
        client.write_all(&bytes).unwrap();
        client.flush().unwrap();
        closed(&mut client);
    }
    assert_eq!(
        listener
            .listener
            .outbounds
            .connection_tracker()
            .total_count(),
        0
    );
    let plain = Fixture::new(kind);
    let mut client = plain.connect();
    client.write_all(&vision_request(1, 443)).unwrap();
    client.flush().unwrap();
    closed(&mut client);
}

#[test]
fn vision_decodes_xudp_inside_padding_and_keeps_the_response_header_outside() {
    let fixture = Fixture::start(InboundType::Vless, true, true);
    let mut client = fixture.connect();
    let origin = udp_socket();
    let port = origin.local_addr().unwrap().port();
    let mut bytes = vision_request(3, port);
    let id = bytes[1..17].to_vec();
    bytes.extend(&id);
    let frame = xudp_packet(4, 1, Some(port), Some(b"first"));
    bytes.extend([1, 0, frame.len() as u8, 0, 3]);
    bytes.extend(frame);
    bytes.extend([0; 3]);
    bytes.extend(xudp_packet(4, 2, None, Some(b"second")));
    for part in bytes.chunks(2) {
        client.write_all(part).unwrap();
        client.flush().unwrap();
    }
    let peer = receive(&origin, b"first");
    assert_eq!(receive(&origin, b"second"), peer);
    origin.send_to(b"reply", peer).unwrap();
    expect(&mut client, &[0, 0]);
    expect(&mut client, &id);
    let reply = xudp_packet(4, 2, Some(port), Some(b"reply"));
    expect(&mut client, &[0, 0, reply.len() as u8]);
    let mut padding = [0; 2];
    client.read_exact(&mut padding).unwrap();
    expect(&mut client, &reply);
    expect(&mut client, &vec![0; u16::from_be_bytes(padding) as usize]);
}

#[test]
fn tls_tcp_relays_pipelined_payload_and_tracks_only_application_bytes() {
    for kind in BOTH.into_iter().chain([InboundType::GostRelay]) {
        let fixture = Fixture::new(kind);
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let mut client = fixture.connect();
        let mut packet = request(kind, false, origin.local_addr().unwrap().port());
        packet.extend(b"hello");
        client.write_all(&packet[..4]).unwrap();
        client.write_all(&packet[4..]).unwrap();
        client.flush().unwrap();
        let mut server = accept(&origin);
        expect(&mut server, b"hello");
        if kind == InboundType::GostRelay {
            expect(&mut client, &[1, 0, 0, 0]);
        }
        server.write_all(b"response").unwrap();
        if kind == InboundType::Vless {
            expect(&mut client, &[0, 0]);
        }
        expect(&mut client, b"response");
        let tracker = fixture.listener.outbounds.connection_tracker();
        let row = tracker.get_all().pop().unwrap();
        assert_eq!(row.inbound_tag, "edge");
        assert_eq!(row.outbound_tag, "DIRECT");
        assert_eq!(row.network, "tcp");
        assert_eq!(row.rule, "InUser");
        until(|| row.get_upload() == 5 && row.get_download() == 8);
        assert_eq!((tracker.total_upload(), tracker.total_download()), (5, 8));
        assert!(tracker.close_connection(&row.id));
        closed(&mut client);
        closed(&mut server);
    }
}

fn accept(listener: &TcpListener) -> TcpStream {
    let mut accepted = None;
    until(|| {
        accepted = listener.accept().ok();
        accepted.is_some()
    });
    let socket = accepted.unwrap().0;
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    socket
}

fn udp_socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn receive(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut data = [0; 128];
    let (size, peer) = socket.recv_from(&mut data).unwrap();
    assert_eq!(&data[..size], expected);
    peer
}

#[test]
fn gost_requires_credentials_and_consistent_connect_features() {
    let kind = InboundType::GostRelay;
    let mut cfg = config(kind);
    assert!(Settings::parse(&cfg).is_err());
    cfg.options.insert("username".into(), "alice".into());
    let auth = Settings::parse(&cfg).unwrap().auth;
    let mut packet = request(kind, true, 53);
    for size in 0..packet.len() {
        assert!(auth.request(&mut &packet[..size]).is_err());
    }
    for (index, bad) in [
        (0, 2),
        (1, 2),
        (2, 0x21),
        (8, 0),
        (8, 2),
        (21, 0),
        (22, 1),
        (24, 8),
        (31, 0),
    ] {
        let mut invalid = packet.clone();
        invalid[index] = bad;
        assert!(
            auth.request(&mut invalid.as_slice()).is_err(),
            "index {index}"
        );
    }
    let mut duplicate = packet.clone();
    duplicate.extend_from_slice(&packet[4..9]);
    duplicate[3] += 5;
    assert!(auth.request(&mut duplicate.as_slice()).is_err());
    packet[1] = 1;
    let req = auth.request(&mut packet.as_slice()).unwrap();
    assert_eq!(req.user.as_deref(), Some("alice"));
    assert!(req.udp.is_some());
    cfg.options.insert("udp".into(), false.into());
    let auth = Settings::parse(&cfg).unwrap().auth;
    assert!(auth.request(&mut packet.as_slice()).is_err());
    assert!(
        auth.request(&mut request(kind, false, 443).as_slice())
            .is_ok()
    );
    let mut cfg = users(kind);
    cfg.options.insert("username".into(), "alice".into());
    assert!(Settings::parse(&cfg).is_err());
}

#[test]
fn gost_does_not_confirm_a_refused_or_unauthenticated_tcp_request() {
    let kind = InboundType::GostRelay;
    let fixture = Fixture::new(kind);
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let mut client = fixture.connect();
    let mut packet = request(kind, false, origin.local_addr().unwrap().port());
    packet[16] ^= 1;
    client.write_all(&packet).unwrap();
    client.flush().unwrap();
    closed(&mut client);
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        fixture
            .listener
            .outbounds
            .connection_tracker()
            .total_count(),
        0
    );
    drop(origin);
    let mut client = fixture.connect();
    packet[16] ^= 1;
    client.write_all(&packet).unwrap();
    client.flush().unwrap();
    closed(&mut client);
}

#[test]
fn xudp_keeps_the_original_target_and_rejects_unopened_sessions() {
    let mut cfg = config(InboundType::Vless);
    let mut header = request(InboundType::Vless, true, 53);
    header.truncate(18);
    header.push(3);
    header.extend_from_slice(b"\0\x0c\x12\x34\x01\x01\x02\0\x35\x02\x03dns");
    let req = Settings::parse(&cfg)
        .unwrap()
        .auth
        .request(&mut header.as_slice())
        .unwrap();
    let framing = req.udp.unwrap();
    let mut decoder = framing.decoder(req.target.clone());
    let original = TargetAddr::Domain("dns".into(), 53);
    assert_eq!(req.target, original);
    let other = TargetAddr::Ip("127.0.0.1:80".parse().unwrap());
    let mut input = &b"\0\x01a\0\x0c\x12\x34\x02\x01\x02\0\x50\x01\x7f\0\0\x01\0\x01b\0\x04\x12\x34\x02\x01\0\x01c"[..];
    for (addr, byte) in [(&original, b'a'), (&other, b'b'), (&original, b'c')] {
        assert_eq!(
            decoder.receive(&mut input).unwrap(),
            wire::Incoming::Datagram(0x1234, (addr.clone(), vec![byte]))
        );
    }
    assert_eq!(
        framing.reply(0x1234, &other, b"b").unwrap(),
        b"\0\x0c\x12\x34\x02\x01\x02\0\x50\x01\x7f\0\0\x01\0\x01b"
    );
    for invalid in [
        &b"\0\x04\x12\x35\x02\x01\0\0"[..],
        b"\0\x04\x12\x34\x01\x01\0\0",
        b"\0\x05\x12\x34\x02\x01\x01",
        b"\x02\x01",
    ] {
        assert!(decoder.receive(&mut &*invalid).is_err());
    }
    let mut control = &b"\0\x04\x12\x34\x04\0\0\x04\x12\x34\x02\0\0\x04\x12\x34\x03\0"[..];
    for expected in [
        wire::Incoming::Control,
        wire::Incoming::Control,
        wire::Incoming::End(0x1234),
    ] {
        assert_eq!(decoder.receive(&mut control).unwrap(), expected);
    }
    cfg.options.insert("udp".into(), false.into());
    assert!(
        Settings::parse(&cfg)
            .unwrap()
            .auth
            .request(&mut header.as_slice())
            .is_err()
    );
}

fn xudp_packet(id: u16, status: u8, port: Option<u16>, data: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = vec![0, if port.is_some() { 12 } else { 4 }];
    bytes.extend(id.to_be_bytes());
    bytes.extend([status, u8::from(data.is_some())]);
    if let Some(port) = port {
        bytes.push(2);
        bytes.extend(port.to_be_bytes());
        bytes.extend([1, 127, 0, 0, 1]);
    }
    if let Some(data) = data {
        bytes.extend(frame(InboundType::Vless, 0, data));
    }
    bytes
}

#[test]
fn xudp_bounds_open_ids_and_releases_capacity_only_on_end() {
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    let mut decoder = wire::Framing::Xudp {
        id: 0,
        initial_data: false,
    }
    .decoder(target);
    let mut decode =
        |id, status, port| decoder.receive(&mut xudp_packet(id, status, port, None).as_slice());
    assert!(decode(0, 1, Some(53)).is_err());
    for id in 1..64 {
        assert_eq!(decode(id, 1, Some(53)).unwrap(), wire::Incoming::Control);
    }
    assert!(decode(64, 1, Some(53)).is_err());
    assert_eq!(decode(0, 3, None).unwrap(), wire::Incoming::End(0));
    assert!(decode(0, 2, None).is_err());
    assert!(decode(0, 3, None).is_err());
    assert_eq!(decode(64, 1, Some(53)).unwrap(), wire::Incoming::Control);
}

#[test]
fn xudp_interleaves_same_destination_and_reuses_a_closed_id_without_late_replies() {
    let fixture = Fixture::new(InboundType::Vless);
    let mut client = fixture.connect();
    let origin = udp_socket();
    let port = origin.local_addr().unwrap().port();
    let mut header = request(InboundType::Vless, true, port);
    header.truncate(18);
    header.push(3);
    header.extend(xudp_packet(7, 1, Some(port), Some(b"a")));
    header.extend(xudp_packet(8, 1, Some(port), Some(b"b")));
    client.write_all(&header).unwrap();
    client.flush().unwrap();
    expect(&mut client, &[0, 0]);
    let a = receive(&origin, b"a");
    let b = receive(&origin, b"b");
    assert_ne!(a, b);
    for (id, peer, data) in [(8, b, b"b1"), (7, a, b"a1"), (8, b, b"b2")] {
        origin.send_to(data, peer).unwrap();
        expect(&mut client, &xudp_packet(id, 2, Some(port), Some(data)));
    }
    client.write_all(&xudp_packet(7, 3, None, None)).unwrap();
    client
        .write_all(&xudp_packet(8, 2, None, Some(b"keep")))
        .unwrap();
    client.flush().unwrap();
    assert_eq!(receive(&origin, b"keep"), b);
    origin.send_to(b"stale", a).unwrap();
    let other = udp_socket();
    let other_port = other.local_addr().unwrap().port();
    client
        .write_all(&xudp_packet(7, 1, Some(other_port), None))
        .unwrap();
    client
        .write_all(&xudp_packet(7, 2, None, Some(b"new")))
        .unwrap();
    client.flush().unwrap();
    let new = receive(&other, b"new");
    other.send_to(b"fresh", new).unwrap();
    expect(
        &mut client,
        &xudp_packet(7, 2, Some(other_port), Some(b"fresh")),
    );
    origin.send_to(b"still-open", b).unwrap();
    expect(
        &mut client,
        &xudp_packet(8, 2, Some(port), Some(b"still-open")),
    );
}

#[test]
fn udp_delayed_replies_during_partial_frame_preserve_association_and_counters() {
    for kind in BOTH.into_iter().chain([InboundType::GostRelay]) {
        let fixture = Fixture::new(kind);
        let mut client = fixture.connect();
        let origin = udp_socket();
        let port = origin.local_addr().unwrap().port();
        let mut packet = request(
            kind,
            true,
            if kind == InboundType::Trojan { 0 } else { port },
        );
        packet.extend(frame(kind, port, b"one"));
        client.write_all(&packet).unwrap();
        client.flush().unwrap();
        let peer = receive(&origin, b"one");
        if kind == InboundType::GostRelay {
            expect(&mut client, &[1, 0, 0, 0]);
        }
        if kind == InboundType::Vless {
            expect(&mut client, &[0, 0]);
        }
        origin.send_to(b"first", peer).unwrap();
        expect(&mut client, &frame(kind, port, b"first"));
        let next = frame(kind, port, b"two");
        client.write_all(&next[..1]).unwrap();
        client.flush().unwrap();
        std::thread::sleep(Duration::from_millis(40));
        origin.send_to(b"late", peer).unwrap();
        expect(&mut client, &frame(kind, port, b"late"));
        client.write_all(&next[1..]).unwrap();
        client.flush().unwrap();
        assert_eq!(receive(&origin, b"two"), peer);
        let tracker = fixture.listener.outbounds.connection_tracker();
        let row = tracker.get_all().pop().unwrap();
        assert_eq!(row.network, "udp");
        until(|| row.get_upload() == 6 && row.get_download() == 9);
        assert_eq!((tracker.total_upload(), tracker.total_download()), (6, 9));
        if kind == InboundType::Trojan {
            let other = udp_socket();
            let port = other.local_addr().unwrap().port();
            client.write_all(&frame(kind, port, b"other")).unwrap();
            client.flush().unwrap();
            let peer = receive(&other, b"other");
            other.send_to(b"answer", peer).unwrap();
            expect(&mut client, &frame(kind, port, b"answer"));
            fixture.listener.stop().unwrap();
        } else {
            assert!(tracker.close_connection(&row.id));
        }
        closed(&mut client);
        until(|| tracker.active_count() == 0);
    }
}

#[test]
fn sniffer_quic_forwards_the_whole_flight_over_native_udp_and_uot() {
    use crate::engine::outbound::{OutboundProxy, UdpReplySink};
    use crate::engine::routing::{proxy_mode, tests::ModeGuard};
    use crate::flow::sniff::{initial::tests::fragment, tests::client_hello};
    use crate::protocol::{
        Address,
        shadowsocks::{CipherSpec, open_datagram, seal_datagram},
        uot,
    };
    struct Echo;
    impl OutboundProxy for Echo {
        fn connect(&self) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            Ok(())
        }
        fn tag(&self) -> &str {
            "DIRECT"
        }
        fn supports_udp(&self) -> bool {
            true
        }
        fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
            unreachable!()
        }
        fn udp_submit(
            &self,
            target: &TargetAddr,
            data: &[u8],
            sink: &Arc<UdpReplySink>,
        ) -> Result<()> {
            assert_eq!(target, &TargetAddr::Domain("edge.example".into(), 443));
            sink.deliver(target, data);
            Ok(())
        }
    }
    let _mode = ModeGuard::pin(proxy_mode::RULE);
    let cfg = Config::import_yaml("sniffer: {enable: true, sniff: {QUIC: {ports: [443], override-destination: true}}}\nrules: ['DOMAIN,edge.example,DIRECT','IP-CIDR,203.0.113.8/32,REJECT,no-resolve','MATCH,DIRECT']").unwrap().config;
    let proxy =
        ProxyManager::new_isolated(cfg.clone(), vec![], vec![], InstanceNetwork::isolated(&cfg))
            .unwrap();
    let manager = proxy.outbound_manager_arc();
    manager
        .registry()
        .write()
        .insert("DIRECT".into(), Arc::new(Echo));
    let mut inbound = config(InboundType::Shadowsocks);
    inbound.options = [
        ("cipher".into(), "aes-128-gcm".into()),
        ("password".into(), PASSWORD.into()),
        ("udp".into(), true.into()),
    ]
    .into();
    let listener = ProtocolInbound::new(
        inbound,
        proxy.router(),
        manager.clone(),
        Arc::new(RwLock::new(true)),
        &SaltHistories::default(),
    );
    listener.start().unwrap();
    let addr = listener.running.lock().as_ref().unwrap().listener.addr();
    let client = udp_socket();
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let target = Address::from("203.0.113.7:443".parse::<SocketAddr>().unwrap());
    let denied = Address::from("203.0.113.8:443".parse::<SocketAddr>().unwrap());
    let hello = client_hello(b"edge.example");
    let head = fragment(false, 1, 2, 0, 0, &hello[..26]);
    let tail = fragment(false, 1, 2, 1, 26, &hello[26..]);
    let send = |target, data: &[u8]| {
        client
            .send_to(&seal_datagram(PASSWORD, spec, target, data).unwrap(), addr)
            .unwrap()
    };
    send(&denied, &fragment(false, 3, 4, 0, 0, &hello));
    send(&target, &head);
    send(&target, &tail);
    for frame in [&head, &tail] {
        let mut buf = [0; 1600];
        let (n, src) = client.recv_from(&mut buf).unwrap();
        assert_eq!(src, addr);
        let (source, data) = open_datagram(PASSWORD, spec, &buf[..n]).unwrap();
        assert_eq!(source, target);
        assert_eq!(&data, frame);
    }
    listener.stop().unwrap();
    for (host, connected) in [
        (uot::V1_HOST, false),
        (uot::V2_HOST, false),
        (uot::V2_HOST, true),
    ] {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(socket.local_addr().unwrap()).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let accepted = Accepted::for_test(socket.accept().unwrap().0);
        let router = proxy.router();
        let outbounds = manager.clone();
        let worker = std::thread::spawn(move || {
            let _ = crate::engine::inbound::socks5::serve_connection(
                accepted,
                router,
                outbounds,
                Arc::default(),
                "socks",
                1080,
            );
        });
        let mut request = vec![5, 1, 0, 5, 1, 0, 3, host.len() as u8];
        request.extend(host.as_bytes());
        request.extend([0, 0]);
        if host == uot::V2_HOST {
            request.push(u8::from(connected));
            target.write_to_vec(&mut request).unwrap();
        }
        let mut framed = Vec::new();
        for frame in [&tail, &head] {
            if !connected {
                framed.extend([0, 203, 0, 113, 7, 1, 187]);
            }
            framed.extend((frame.len() as u16).to_be_bytes());
            framed.extend(frame);
        }
        request.extend_from_slice(&framed);
        stream.write_all(&request).unwrap();
        let mut reply = [0; 12];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[5, 0, 5, 0]);
        let mut actual = vec![0; framed.len()];
        stream.read_exact(&mut actual).unwrap();
        assert_eq!(actual, framed);
        drop(stream);
        worker.join().unwrap();
    }
}

#[test]
fn shadowsocks_authenticates_before_routing_and_drops_replays_across_restarts() {
    use crate::protocol::Address;
    use crate::protocol::shadowsocks::{
        AeadCipher, CipherSpec, append_chunk, derive_subkey_for_cipher, open_datagram,
        seal_datagram,
    };
    crate::common::socket::transport::install();
    let fixture = Fixture::new(InboundType::Shadowsocks);
    let tracker = fixture.listener.outbounds.connection_tracker();
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let origin = udp_socket();
    let target = Address::from(origin.local_addr().unwrap());
    let client = udp_socket();
    let packet = |data| seal_datagram(PASSWORD, spec, &target, data).unwrap();
    let first = packet(b"one");
    let mut damaged = first.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for data in [&damaged, &first, &first, &packet(b"next")] {
        client.send_to(data, fixture.addr).unwrap();
    }
    let mapped = receive(&origin, b"one");
    assert_eq!(receive(&origin, b"next"), mapped);
    let mut buf = [0; 256];
    for data in [b"first", b"later"] {
        origin.send_to(data, mapped).unwrap();
        let (n, peer) = client.recv_from(&mut buf).unwrap();
        assert_eq!(peer, fixture.addr);
        let (source, body) = open_datagram(PASSWORD, spec, &buf[..n]).unwrap();
        assert_eq!(source, target);
        assert_eq!(body, data);
        client.send_to(&buf[..n], fixture.addr).unwrap();
    }
    client.send_to(&packet(b"end"), fixture.addr).unwrap();
    assert_eq!(receive(&origin, b"end"), mapped);
    until(|| tracker.total_upload() == 10 && tracker.total_download() == 10);
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let mut header = Vec::new();
    Address::from(tcp.local_addr().unwrap())
        .write_to_vec(&mut header)
        .unwrap();
    header.extend_from_slice(b"pipelined");
    let connect = |addr, bytes: &[u8]| {
        let mut socket = TcpStream::connect_timeout(&addr, WAIT).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.write_all(bytes).unwrap();
        socket
    };
    let hello = |salt: &[u8]| {
        let mut data = salt.to_vec();
        let key = derive_subkey_for_cipher(PASSWORD, salt, &spec).unwrap();
        append_chunk(&mut data, &mut AeadCipher::new(spec, key), &header).unwrap();
        data
    };
    closed(&mut connect(fixture.addr, &hello(&first[..spec.salt_len])));
    let request = hello(&[77; 16]);
    let mut tcp_client = connect(fixture.addr, &request);
    let mut remote = accept(&tcp);
    expect(&mut remote, b"pipelined");
    closed(&mut connect(fixture.addr, &request));
    fixture.listener.stop().unwrap();
    closed(&mut tcp_client);
    until(|| tracker.active_count() == 0);
    let rebound = UdpSocket::bind(fixture.addr).unwrap();
    drop(rebound);
    fixture.listener.start().unwrap();
    let addr = fixture
        .listener
        .running
        .lock()
        .as_ref()
        .unwrap()
        .listener
        .addr();
    closed(&mut connect(addr, &request));
    assert_eq!(tcp.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn shadowsocks_udp_opt_out_leaves_the_port_free_and_rejects_both_uot_versions() {
    use crate::protocol::Address;
    use crate::protocol::shadowsocks::{
        AeadCipher, CipherSpec, append_chunk, derive_subkey_for_cipher,
    };
    let fixture = Fixture::with_udp(InboundType::Shadowsocks, false);
    let _available = UdpSocket::bind(fixture.addr).unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let target = Address::from(origin.local_addr().unwrap());
    let request = |addr: Address, salt: u8, payload: &[u8]| {
        let spec = CipherSpec::new("aes-128-gcm").unwrap();
        let mut wire = vec![salt; spec.salt_len];
        let key = derive_subkey_for_cipher(PASSWORD, &wire, &spec).unwrap();
        let mut header = Vec::new();
        addr.write_to_vec(&mut header).unwrap();
        header.extend_from_slice(payload);
        append_chunk(&mut wire, &mut AeadCipher::new(spec, key), &header).unwrap();
        let mut socket = TcpStream::connect_timeout(&fixture.addr, WAIT).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.write_all(&wire).unwrap();
        socket
    };
    closed(&mut request(
        Address::Domain("sp.udp-over-tcp.arpa".into(), 0),
        1,
        &[],
    ));
    let mut mode = vec![1];
    target.write_to_vec(&mut mode).unwrap();
    closed(&mut request(
        Address::Domain("sp.v2.udp-over-tcp.arpa".into(), 0),
        2,
        &mode,
    ));
    assert_eq!(
        fixture
            .listener
            .outbounds
            .connection_tracker()
            .total_count(),
        0
    );
    let _tcp = request(target, 3, b"tcp");
    expect(&mut accept(&origin), b"tcp");
}

#[test]
fn shadowsocks_empty_datagrams_share_replay_history_only_within_an_instance() {
    use crate::engine::Corduit;
    use crate::protocol::Address;
    use crate::protocol::shadowsocks::{CipherSpec, open_datagram, seal_datagram};

    let engine = |count| {
        let reservations: Vec<_> = (0..count).map(|_| loopback_pair()).collect();
        let addresses: Vec<_> = reservations.iter().map(|(_, addr, _)| *addr).collect();
        let listeners = addresses.iter().enumerate().map(|(i, addr)| format!(
            r#"{{"type":"ss","tag":"edge{i}","listen":"127.0.0.1","port":{},"password":"{PASSWORD}","cipher":"aes-128-gcm"}}"#, addr.port()
        )).collect::<Vec<_>>().join(",");
        let profile = Config::import_json(&format!(
            r#"{{
            "dns":{{"hosts":{{"x":"127.0.0.1"}}}},
            "inbounds":[{listeners}],
            "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
            "rules":[{{"type":"match","outbound":"DIRECT"}}]
        }}"#
        ))
        .unwrap();
        let instance = Corduit::from_profile(profile).unwrap();
        drop(reservations);
        instance.start().unwrap();
        (instance, addresses)
    };
    let (first, ports) = engine(2);
    let (second, independent) = engine(1);
    let origin = udp_socket();
    let client = udp_socket();
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let target = Address::Domain("x".into(), origin.local_addr().unwrap().port());
    let empty = seal_datagram(PASSWORD, spec, &target, &[]).unwrap();
    client.send_to(&empty, ports[0]).unwrap();
    let peer = receive(&origin, b"");
    origin.send_to(&[], peer).unwrap();
    let mut buf = [0; 128];
    let (n, from) = client.recv_from(&mut buf).unwrap();
    assert_eq!(from, ports[0]);
    assert_eq!(
        open_datagram(PASSWORD, spec, &buf[..n]).unwrap(),
        (target.clone(), vec![])
    );
    client.send_to(&empty, ports[1]).unwrap();
    let fresh = seal_datagram(PASSWORD, spec, &target, b"fresh").unwrap();
    client.send_to(&fresh, ports[1]).unwrap();
    assert_ne!(receive(&origin, b"fresh"), peer);
    client.send_to(&empty, independent[0]).unwrap();
    assert_ne!(receive(&origin, b""), peer);
    first.stop().unwrap();
    second.stop().unwrap();
}

#[test]
fn shadowsocks_reload_preserves_salts_and_rolls_back_a_udp_bind_conflict() {
    use crate::engine::Corduit;
    use crate::protocol::Address;
    use crate::protocol::shadowsocks::{CipherSpec, seal_datagram};
    let profile = |port: u16| {
        Config::import_json(&format!(
            r#"{{
        "inbounds":[{{"type":"ss","tag":"edge","listen":"127.0.0.1","port":{port},
          "password":"{PASSWORD}","cipher":"aes-128-gcm"}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
        "rules":[{{"type":"match","outbound":"DIRECT"}}]
    }}"#
        ))
        .unwrap()
    };
    let (tcp, available, udp) = loopback_pair();
    let engine = Corduit::from_profile(profile(available.port())).unwrap();
    drop((tcp, udp));
    engine.start().unwrap();
    let origin = udp_socket();
    let client = udp_socket();
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let target = Address::from(origin.local_addr().unwrap());
    let send = |packet: &[u8]| {
        client.send_to(packet, available).unwrap();
    };
    let old = seal_datagram(PASSWORD, spec, &target, b"initial").unwrap();
    send(&old);
    receive(&origin, b"initial");
    let manager = engine.proxy_manager();
    let inbound = manager.inbound_manager();
    let next = inbound.prepare_reload(&profile(available.port()).config);
    inbound.install_listeners(next, || Ok(())).unwrap();
    send(&old);
    send(&seal_datagram(PASSWORD, spec, &target, b"published").unwrap());
    receive(&origin, b"published");
    let (tcp, conflict, _occupied_udp) = loopback_pair();
    let next = inbound.prepare_reload(&profile(conflict.port()).config);
    drop(tcp);
    let error = inbound
        .install_listeners(next, || panic!("published unbound listener"))
        .unwrap_err();
    assert!(matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::AddrInUse));
    let _released = TcpListener::bind(conflict).unwrap();
    send(&old);
    send(&seal_datagram(PASSWORD, spec, &target, b"restored").unwrap());
    receive(&origin, b"restored");
    engine.stop().unwrap();
    let _released_udp = UdpSocket::bind(available).unwrap();
}

#[test]
fn shadowsocks_strict_import_rejects_ambiguous_or_unsupported_listener_options() {
    let import = |extra: &str| {
        Config::import_json(&format!(
            r#"{{
        "inbounds":[{{"type":"ss","tag":"edge","listen":"127.0.0.1","port":8388,
            "password":"test","cipher":"aes-128-gcm"{extra}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
        "rules":[{{"type":"match","outbound":"DIRECT"}}]
    }}"#
        ))
    };
    let profile = import(r#", "udp":false"#).unwrap();
    assert_eq!(
        profile.config.inbounds[0].inbound_type,
        InboundType::Shadowsocks
    );
    for field in [
        r#", "udp":"false""#,
        r#", "plugin":"obfs""#,
        r#", "user":"""#,
        r#", "users":[]"#,
    ] {
        assert!(import(field).is_err(), "accepted {field}");
    }
}

fn tls13_acceptor() -> TlsAcceptor {
    TlsAcceptor::new(ServerConfig {
        identity: Identity::from_der(vec![CERT.to_vec()], KEY.to_vec()).unwrap(),
        alpn: Vec::new(),
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        session_ticket_key: None,
        client_auth: None,
    })
}

#[test]
fn fragmented_tls_retry_accepts_optional_dummy_ccs_and_rejects_malformed_records() {
    fn hello(retry: bool) -> Vec<u8> {
        // Offer X25519 with an empty client_shares vector to request a retry.
        let mut extensions = vec![
            0, 43, 0, 3, 2, 3, 4, // TLS 1.3
            0, 10, 0, 4, 0, 2, 0, 29, // X25519
            0, 13, 0, 4, 0, 2, 4, 3, // ECDSA P-256
        ];
        if retry {
            extensions.extend([0, 51, 0, 38, 0, 36, 0, 29, 0, 32]);
            extensions.extend(crate::crypto::dh::public_key(&[42; 32]));
        } else {
            extensions.extend([0, 51, 0, 2, 0, 0]);
        }
        let mut message = vec![1, 0, 0, 0, 3, 3];
        message.extend([7; 32]);
        message.extend([0, 0, 2, 0x13, 1, 1, 0, 0, extensions.len() as u8]);
        message.extend(extensions);
        message[3] = (message.len() - 4) as u8;
        let mut records = Vec::new();
        for part in [&message[..2], &message[2..]] {
            records.extend([22, 3, 3, 0, part.len() as u8]);
            records.extend(part);
        }
        records
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let acceptor = tls13_acceptor();
    let retry_random = crate::crypto::hash::Sha256::digest(b"HelloRetryRequest");
    for vision in [false, true] {
        for ccs in [&[][..], &[20, 3, 3, 0, 1, 1], &[20, 3, 3, 0, 1, 2]] {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(WAIT)).unwrap();
            let raw = Arc::new(accept(&listener));
            // Queue both hellos so the ordinary reader can buffer the CCS.
            // Stop before Finished. Only a valid retry should elicit ServerHello.
            peer.write_all(&[&hello(false)[..], ccs, &hello(true)].concat())
                .unwrap();
            peer.shutdown(Shutdown::Write).unwrap();
            assert!(tls::Stream::accept(&acceptor, raw.clone(), vision).is_err());
            raw.shutdown(Shutdown::Write).unwrap();
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).unwrap();
            assert_eq!(&wire[..3], &[22, 3, 3]);
            assert_eq!(&wire[11..43], &retry_random);
            let end = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            let rest = &wire[end..];
            if ccs.last() == Some(&2) {
                assert!(!rest.starts_with(&[22]));
            } else {
                assert_eq!(&rest[..3], &[22, 3, 3]);
                assert_eq!(rest[5], 2);
                assert_ne!(&rest[11..43], &retry_random);
            }
        }
    }
}

fn nested_tls_via_sing_box(listen: SocketAddr, origin: &TcpListener) {
    use courierust::courierust_io::Write as CWrite;
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let socket = accept(origin);
            let acceptor = tls13_acceptor();
            let mut tls = acceptor.accept(&socket, &socket).unwrap();
            for _ in 0..3 {
                let record = tls.read_record().unwrap();
                CWrite::write_all(&mut tls, &record).unwrap();
                CWrite::flush(&mut tls).unwrap();
            }
        });
        let socket = TcpStream::connect_timeout(&listen, WAIT).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        let mut connector = TlsConnector::new(ClientConfig::default()).unwrap();
        connector.trust_fixture(CERT);
        let mut tls = connector.connect(socket, "localhost").unwrap();
        for byte in 1..=3 {
            let data = vec![byte; 12_000];
            tls.write_all(&data).unwrap();
            tls.flush().unwrap();
            expect(&mut tls, &data);
        }
        server.join().unwrap();
    });
}

#[test]
#[ignore = "set CORDUIT_SING_BOX to a local sing-box executable"]
fn sing_box_tcp_and_multi_reply_udp() {
    for (kind, encoding) in [
        (InboundType::Trojan, ""),
        (InboundType::Vless, ""),
        (InboundType::Vless, "xudp"),
        (InboundType::Vless, "packetaddr"),
        (InboundType::Vless, "vision"),
        (InboundType::Shadowsocks, ""),
        (InboundType::Shadowsocks, "1"),
        (InboundType::Shadowsocks, "2"),
        (InboundType::Snell, "4"),
    ] {
        check_client(kind, encoding, "aes-128-gcm", PASSWORD);
    }
}

#[test]
#[ignore = "requires a sing-box release with Snell v6 such as 1.14.11"]
fn sing_box_snell_v6_ingress_tcp_and_udp() {
    for mode in ["default", "unshaped", "unsafe-raw"] {
        check_client(InboundType::Snell, mode, "aes-128-gcm", PASSWORD);
    }
}

fn check_client(kind: InboundType, encoding: &str, method: &str, password: &str) {
    eprintln!("sing-box client {kind:?} encoding={encoding} method={method}");
    let snell_mode = (kind == InboundType::Snell && encoding != "4").then_some(encoding);
    let fixture = Fixture::configured(
        kind,
        true,
        encoding == "vision",
        method,
        password,
        snell_mode,
    );
    let (origin, dest, udp) = loopback_pair();
    origin.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let (tcp_reservation, listen, udp_reservation) = loopback_pair();
    let dir = tempfile::Builder::new()
        .prefix(".corduit-peer-")
        .tempdir_in(".")
        .unwrap();
    let settings = match kind {
        InboundType::Snell => {
            if let Some(mode) = snell_mode {
                format!(
                    r#""type":"snell","version":6,"psk":"{PASSWORD}","mode":"{mode}","reuse":false"#
                )
            } else {
                format!(r#""type":"snell","version":4,"psk":"{PASSWORD}""#)
            }
        }
        InboundType::Trojan => format!(r#""type":"trojan","password":"{PASSWORD}""#),
        InboundType::Vless if encoding == "vision" => {
            format!(
                r#""type":"vless","uuid":"{UUID}","flow":"xtls-rprx-vision","packet_encoding":"xudp""#
            )
        }
        InboundType::Vless => {
            format!(r#""type":"vless","uuid":"{UUID}","packet_encoding":"{encoding}""#)
        }
        InboundType::Shadowsocks => {
            let mut opts =
                format!(r#""type":"shadowsocks","method":"{method}","password":"{password}""#);
            if !encoding.is_empty() {
                opts.push_str(&format!(
                    r#", "udp_over_tcp":{{"enabled":true,"version":{encoding}}}"#
                ));
            }
            opts
        }
        _ => unreachable!(),
    };
    let tls = if matches!(kind, InboundType::Shadowsocks | InboundType::Snell) {
        ""
    } else {
        r#", "tls":{"enabled":true,"server_name":"localhost","certificate_path":"test.pem"}"#
    };
    let config = format!(
        r#"{{
            "log":{{"level":"info","output":"peer.log"}},
            "inbounds":[{{"type":"direct","listen":"127.0.0.1","listen_port":{},
                "override_address":"127.0.0.1","override_port":{}}}],
            "outbounds":[{{{settings},"server":"127.0.0.1","server_port":{}{tls}}}]
        }}"#,
        listen.port(),
        dest.port(),
        fixture.addr.port()
    );
    fs::write(dir.path().join("test.pem"), pem_encode("CERTIFICATE", CERT)).unwrap();
    drop((tcp_reservation, udp_reservation));
    let peer = crate::engine::outbound::test_peer::launch(dir.path(), config);
    let mut tcp = TcpStream::connect_timeout(&listen, WAIT).unwrap();
    tcp.set_read_timeout(Some(WAIT)).unwrap();
    tcp.write_all(b"loopback").unwrap();
    let mut remote = accept(&origin);
    expect(&mut remote, b"loopback");
    remote.write_all(b"confirmed").unwrap();
    expect(&mut tcp, b"confirmed");
    if encoding == "vision" {
        nested_tls_via_sing_box(listen, &origin);
    }
    let client = udp_socket();
    client.send_to(b"probe", listen).unwrap();
    let source = receive(&udp, b"probe");
    for response in [b"first", b"later"] {
        udp.send_to(response, source).unwrap();
        assert_eq!(receive(&client, response), listen);
    }
    client.send_to(b"again", listen).unwrap();
    assert_eq!(receive(&udp, b"again"), source);
    drop(peer);
    dir.close().unwrap();
}
