use super::data::{Cipher, DataChannel};
use super::protection::Protection;
use super::*;
use crate::engine::outbound::chain::tests::{CONNECT, CONNECTED, check_http_exit};
use crate::engine::outbound::test_tls::CERT;
use crate::protocol::cert::{CertificateAuthority, pem_encode, pkcs8_pem};
use courierust::courierust_tls::{
    ClientAuth, Identity, RootStore, ServerConfig, TlsAcceptor, TlsVersion,
};
use courierust::{courierust_error as tls_io, courierust_io};
use smoltcp::socket::tcp;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::thread;

const WAIT: Duration = Duration::from_secs(5);
const SERVER: [u8; 8] = *b"server01";

fn profile(endpoint: SocketAddr, proto: &str, ca: &CertificateAuthority) -> OutboundConfig {
    OutboundConfig {
        tag: "ovpn-test".into(),
        outbound_type: OutboundType::OpenVpn,
        server: Some(endpoint.ip().to_string()),
        port: Some(endpoint.port()),
        options: [
            ("proto", proto.to_owned()),
            ("sni", "vpn.test".into()),
            ("ca-cert", ca.certificate_pem()),
            ("username", "alice".into()),
            ("password", "pass".into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), nextjson::Value::String(v)))
        .collect(),
    }
}

#[test]
fn rejects_insecure_or_incomplete_profiles() {
    let ca = CertificateAuthority::generate("Test CA").unwrap();
    let config = profile(([127, 0, 0, 1], 1194).into(), "tcp", &ca);
    for (key, value) in [
        ("skip-cert-verify", true.into()),
        ("mtu", 575.into()),
        ("mtu", 1501.into()),
        ("password", "a\0b".into()),
        ("ca-cert", "-----BEGIN CERTIFICATE-----".into()),
        ("client-cert", ca.certificate_pem().into()),
        ("proto", "sctp".into()),
        ("username", "x".repeat(128).into()),
    ] {
        let mut bad = config.clone();
        bad.options.insert(key.into(), value);
        assert!(OpenVpnOutbound::new(bad).is_err(), "{key}");
    }
    let mut cert = config;
    cert.options.remove("password");
    assert!(OpenVpnOutbound::new(cert.clone()).is_err());
    cert.options.remove("username");
    assert!(OpenVpnOutbound::new(cert.clone()).is_err());
    cert.options
        .insert("client-cert".into(), ca.certificate_pem().into());
    cert.options
        .insert("client-key".into(), ca.key_pem().into());
    assert!(OpenVpnOutbound::new(cert.clone()).is_ok());
    cert.options.insert(
        "client-key".into(),
        CertificateAuthority::generate("Other")
            .unwrap()
            .key_pem()
            .into(),
    );
    assert!(OpenVpnOutbound::new(cert).is_err());
}

#[test]
fn cancelled_udp_reset_releases_setup() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let ca = CertificateAuthority::generate("Test CA").unwrap();
    let proxy = OpenVpnOutbound::new(profile(udp.local_addr().unwrap(), "udp", &ca)).unwrap();
    let cancel = CancellationToken::new();
    thread::scope(|scope| {
        let setup = scope.spawn(|| proxy.connected(Instant::now() + WAIT, &cancel));
        assert_eq!(udp.recv_from(&mut [0; 64]).unwrap().0, 14);
        cancel.cancel();
        let start = Instant::now();
        assert!(setup.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(proxy.link.lock().is_none());
    });
}

// A small independent control framer for the loopback TLS server. In UDP
// mode lose the first reset and reverse and duplicate two TLS fragments.
enum Socket {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

struct Wire {
    socket: Socket,
    protection: Option<Protection>,
}

impl Wire {
    fn read(&mut self) -> std::io::Result<Vec<u8>> {
        let mut bytes = self.receive()?;
        if bytes[0] != data::DATA_V2
            && let Some(layer) = &mut self.protection
        {
            let pid = layer
                .authenticate(&mut bytes)
                .expect("protected control packet");
            assert!(layer.accept(&pid, bytes[0] == 0x38));
        }
        Ok(bytes)
    }

    fn receive(&mut self) -> std::io::Result<Vec<u8>> {
        match &mut self.socket {
            Socket::Tcp(s) => {
                let mut size = [0; 2];
                s.read_exact(&mut size)?;
                let mut buf = vec![0; u16::from_be_bytes(size) as usize];
                s.read_exact(&mut buf)?;
                Ok(buf)
            }
            Socket::Udp(s) => {
                let mut buf = vec![0; 4096];
                let n = s.recv(&mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
        }
    }

    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        let encoded;
        let packet = if packet[0] != data::DATA_V2
            && let Some(layer) = &mut self.protection
        {
            encoded = layer.seal(packet).unwrap();
            encoded.as_slice()
        } else {
            packet
        };
        match &mut self.socket {
            Socket::Tcp(s) => {
                s.write_all(&(packet.len() as u16).to_be_bytes())?;
                s.write_all(packet)?;
            }
            Socket::Udp(s) => assert_eq!(s.send(packet)?, packet.len()),
        }
        Ok(())
    }
}

struct Peer {
    wire: Wire,
    client: [u8; 8],
    next: u32,
    pending: VecDeque<u8>,
}

impl Peer {
    fn reset(mut wire: Wire) -> Self {
        let reset = wire.read().unwrap();
        assert_eq!(reset.len(), 14);
        assert_eq!(reset[0], 0x38);
        assert_eq!(&reset[9..], &[0; 5]);
        let client = reset[1..9].try_into().unwrap();
        let mut peer = Self {
            wire,
            client,
            next: 1,
            pending: VecDeque::new(),
        };
        let mut reply = peer.ack(&[0; 4]);
        reply[0] = 0x40;
        reply.extend_from_slice(&[0; 4]);
        peer.wire.send(&reply).unwrap();
        peer
    }

    fn ack(&self, id: &[u8]) -> Vec<u8> {
        [&[0x28][..], &SERVER, &[1], id, &self.client].concat()
    }

    fn fragment(&mut self, bytes: &[u8]) -> Vec<u8> {
        let id = self.next;
        self.next += 1;
        [&[0x20][..], &SERVER, &[0], &id.to_be_bytes(), bytes].concat()
    }
}

#[derive(Clone)]
struct PeerIo(Arc<Mutex<Peer>>);

impl courierust_io::Read for PeerIo {
    fn read(&mut self, buf: &mut [u8]) -> tls_io::Result<usize> {
        let mut peer = self.0.lock();
        while peer.pending.is_empty() {
            let packet = peer.wire.read()?;
            assert_eq!(&packet[1..9], &peer.client);
            if packet[0] == 0x28 {
                continue;
            }
            assert_eq!(packet[0], 0x20);
            let offset = match packet[9] {
                0 => 10,
                1 => {
                    assert_eq!(&packet[14..22], &SERVER);
                    22
                }
                _ => panic!("unexpected ACK list"),
            };
            let ack = peer.ack(&packet[offset..offset + 4]);
            peer.wire.send(&ack)?;
            peer.pending.extend(&packet[offset + 4..]);
        }
        let n = buf.len().min(peer.pending.len());
        for (dst, byte) in buf.iter_mut().zip(peer.pending.drain(..n)) {
            *dst = byte;
        }
        Ok(n)
    }
}

impl courierust_io::Write for PeerIo {
    fn write(&mut self, buf: &[u8]) -> tls_io::Result<usize> {
        let mut peer = self.0.lock();
        if peer.next == 1 && matches!(peer.wire.socket, Socket::Udp(_)) && buf.len() > 1 {
            let first = peer.fragment(&buf[..1]);
            let second = peer.fragment(&buf[1..]);
            peer.wire.send(&second)?;
            peer.wire.send(&second)?;
            peer.wire.send(&first)?;
        } else {
            for chunk in buf.chunks(512) {
                let packet = peer.fragment(chunk);
                peer.wire.send(&packet)?;
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> tls_io::Result<()> {
        Ok(())
    }
}

fn take_field<'a>(rest: &mut &'a [u8]) -> &'a str {
    let size = u16::from_be_bytes(rest[..2].try_into().unwrap()) as usize;
    let (field, tail) = rest[2..].split_at(size);
    *rest = tail;
    std::str::from_utf8(field.strip_suffix(&[0]).unwrap()).unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Echo,
    HttpExit,
    WrongName,
    Untrusted,
    Denied,
}

fn serve(wire: Wire, identity: Identity, case: Case, closed: mpsc::Receiver<()>) {
    let mutual = matches!(wire.socket, Socket::Udp(_));
    let peer = PeerIo(Arc::new(Mutex::new(Peer::reset(wire))));
    let acceptor = TlsAcceptor::new(ServerConfig {
        identity,
        alpn: vec![],
        min_version: TlsVersion::Tls12,
        max_version: if mutual {
            TlsVersion::Tls13
        } else {
            TlsVersion::Tls12
        },
        session_ticket_key: None,
        client_auth: mutual.then(|| {
            let mut roots = RootStore::new();
            roots.add_der(CERT.to_vec());
            ClientAuth::required(roots)
        }),
    });
    let result = acceptor.accept(peer.clone(), peer.clone());
    if matches!(case, Case::WrongName | Case::Untrusted) {
        assert!(result.is_err());
        return;
    }
    let mut tls = result.unwrap();
    let key = tls.read_record().unwrap();
    assert_eq!(&key[..5], &[0, 0, 0, 0, 2]);
    let mut rest = &key[117..];
    assert!(take_field(&mut rest).contains("dev-type tun"));
    if mutual {
        assert_eq!(&rest[..4], &[0; 4]);
        rest = &rest[4..];
    } else {
        assert_eq!(take_field(&mut rest), "alice");
        assert_eq!(take_field(&mut rest), "pass");
    }
    let info = take_field(&mut rest);
    assert!(info.contains("IV_PROTO=2\n"));
    assert!(info.contains("IV_CIPHERS=AES-256-GCM:AES-128-GCM\n"));
    assert!(rest.is_empty());
    let random = [42; 64];
    let options = b"V4,dev-type tun,tun-mtu 1500,proto UDPv4,key-method 2,tls-server\0";
    let km2 = [
        &[0, 0, 0, 0, 2][..],
        &random,
        &(options.len() as u16).to_be_bytes(),
        options,
        &[0; 6],
    ]
    .concat();
    tls.write_all(&km2[..50]).unwrap();
    if case == Case::Denied {
        tls.write_all(&[&km2[50..], b"AUTH_FAILED,private reason\0"].concat())
            .unwrap();
        let _ = tls.read_record();
        return;
    }
    tls.write_all(&km2[50..km2.len() - 1]).unwrap();
    tls.write_all(&[0]).unwrap();
    assert_eq!(tls.read_record().unwrap(), b"PUSH_REQUEST\0");
    tls.write_all(b"INFO,ready\0PUSH_REPLY,route 10.0.0.0 255.0.0.0,dhcp-option DNS 10.0.0.1,push-continuation 2\0").unwrap();
    tls.write_all(b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 77,cipher AES-256-")
        .unwrap();
    tls.write_all(b"GCM,tun-mtu 1350,push-continuation 1\0")
        .unwrap();
    // The active driver must survive a partial TLS record between frames.
    tls.write_all(format!("INFO,{}\0", "x".repeat(600)).as_bytes())
        .unwrap();
    let mut peer = peer.0.lock();
    let sessions = [peer.client, SERVER].concat();
    let mut channel = DataChannel::new(
        key[5..117].try_into().unwrap(),
        &random,
        sessions.as_slice().try_into().unwrap(),
        Cipher::Aes256,
        77,
    );
    channel.reverse();
    let server = IpLink::new("10.8.0.1".parse().unwrap(), 1350, generation());
    server.enable_udp_echo(53).unwrap();
    let mut stack = server.stack.lock();
    let buffer = || tcp::SocketBuffer::new(vec![0; 4096]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    socket.listen(443).unwrap();
    let handle = stack.test_sockets().add(socket);
    let (request, reply) = if case == Case::HttpExit {
        (CONNECT, CONNECTED)
    } else {
        (b"tcp test".as_slice(), b"tcp reply".as_slice())
    };
    let mut received = Vec::new();
    loop {
        let packet = peer.wire.read().unwrap();
        if packet[0] == 0x28 {
            continue;
        }
        let ip = channel.open(packet).unwrap();
        let mut output = stack.poll(Some(ip)).0;
        let socket = stack.test_sockets().get_mut::<tcp::Socket>(handle);
        while socket.can_recv() {
            let mut buf = [0; 32];
            let n = socket.recv_slice(&mut buf).unwrap();
            received.extend_from_slice(&buf[..n]);
            assert!(request.starts_with(&received));
        }
        let done = received == request;
        if done {
            assert_eq!(socket.send_slice(reply).unwrap(), reply.len());
            output.extend(stack.poll(None).0);
        }
        for reply in output {
            peer.wire.send(&channel.seal(&reply).unwrap()).unwrap();
        }
        if done {
            break;
        }
    }
    // UDP has no EOF, so synchronize shutdown after the client read.
    closed.recv_timeout(WAIT).unwrap();
}

fn run_peer(udp: bool, case: Case) {
    run_protected(udp, case, None);
}

fn static_key() -> String {
    let body = crate::crypto::codec::hex_encode(&std::array::from_fn::<_, 256, _>(|i| i as u8));
    format!(
        "# OpenVPN test key\r\n-----BEGIN OpenVPN Static key V1-----\r\n{body}\r\n-----END OpenVPN Static key V1-----\r\n"
    )
}

fn run_protected(udp: bool, case: Case, mode: Option<&str>) {
    let ca = CertificateAuthority::generate("OpenVPN Loopback").unwrap();
    let mut conf = profile(
        ([127, 0, 0, 1], 1194).into(),
        if udp { "udp" } else { "tcp" },
        &ca,
    );
    let protection = mode.map(|mode| {
        conf.options.insert(mode.into(), static_key().into());
        if mode == "tls-auth" {
            conf.options.insert("auth".into(), "SHA256".into());
            conf.options.insert("key-direction".into(), 1.into());
        }
        Protection::peer(&conf)
    });
    let cert = ca
        .issue_server("vpn.test", &["vpn.test".into()], &[])
        .unwrap();
    let (finished, closed) = mpsc::channel();
    let (endpoint, server) = if udp {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        (
            socket.local_addr().unwrap(),
            thread::spawn(move || {
                let mut dropped = [0; 128];
                let (n, first) = socket.recv_from(&mut dropped).unwrap();
                socket.connect(first).unwrap();
                if protection.is_some() {
                    let mut retry = [0; 128];
                    assert_eq!(socket.peek(&mut retry).unwrap(), n);
                    assert_ne!(retry[..n], dropped[..n]);
                }
                serve(
                    Wire {
                        socket: Socket::Udp(socket),
                        protection,
                    },
                    cert.identity,
                    case,
                    closed,
                );
            }),
        )
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        (
            listener.local_addr().unwrap(),
            thread::spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(WAIT)).unwrap();
                socket.set_nodelay(true).unwrap();
                serve(
                    Wire {
                        socket: Socket::Tcp(socket),
                        protection,
                    },
                    cert.identity,
                    case,
                    closed,
                );
            }),
        )
    };
    conf.port = Some(endpoint.port());
    if mode == Some("tls-auth") {
        // Exercise the actual client-file path before dialing the peer, with
        // generated inline material and an independently bound loopback port.
        let source = format!(
            "client\ndev tun\nremote 127.0.0.1 {} tcp-client\nremote-cert-tls server\n\
             <auth-user-pass>\nalice\npass\n</auth-user-pass>\n\
             <ca>\n{}\n</ca>\nkey-direction 1\nauth SHA256\n<tls-auth>\n{}\n</tls-auth>\n",
            endpoint.port(),
            ca.certificate_pem(),
            static_key()
        );
        let profile = crate::engine::config::Config::import_portable_text(&source).unwrap();
        conf = profile.config.outbounds.into_iter().next().unwrap();
        conf.options.insert("sni".into(), "vpn.test".into());
    }
    if udp {
        let key = include_bytes!("../../../protocol/tls13/testdata/ec_key.der");
        conf.options.remove("username");
        conf.options.remove("password");
        conf.options
            .insert("client-cert".into(), pem_encode("CERTIFICATE", CERT).into());
        conf.options
            .insert("client-key".into(), pkcs8_pem(key).into());
    }
    if case == Case::HttpExit {
        check_http_exit(conf, "10.8.0.1");
        finished.send(()).unwrap();
        server.join().unwrap();
        return;
    }
    if case == Case::WrongName {
        conf.options.insert("sni".into(), "wrong.test".into());
    } else if case == Case::Untrusted {
        let other = CertificateAuthority::generate("Unrelated CA").unwrap();
        conf.options
            .insert("ca-cert".into(), other.certificate_pem().into());
    }
    let outbound = OpenVpnOutbound::new(conf).unwrap();
    let cancel = CancellationToken::new();
    let result = outbound.connected(Instant::now() + WAIT, &cancel);
    if case != Case::Echo {
        let err = result.err().unwrap();
        assert!(!err.to_string().contains("private reason"));
        if case == Case::Denied {
            assert!(matches!(err, Error::Auth { .. }), "{err}");
            assert!(err.to_string().contains("authentication failed"), "{err}");
        } else {
            assert!(matches!(err, Error::Tls { .. }), "{err}");
            assert!(err.to_string().contains("TLS certificate error"), "{err}");
        }
        assert!(outbound.link.lock().is_none());
    } else {
        let link = result.unwrap();
        let target = TargetAddr::Ip("10.8.0.1:53".parse().unwrap());
        assert!(outbound.relay_udp_packet(&target, &[0; 1323]).is_err());
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
        outbound.udp_submit(&target, b"async", &sink).unwrap();
        assert_eq!(rx.recv_timeout(WAIT).unwrap(), b"async");
        assert_eq!(
            outbound.relay_udp_packet(&target, b"sync").unwrap(),
            b"sync"
        );
        let target = TargetAddr::Ip("10.8.0.1:443".parse().unwrap());
        let mut tcp = outbound.dial_tcp(&cancel, &target).unwrap();
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        tcp.write_all(b"tcp test").unwrap();
        let mut reply = [0; 9];
        tcp.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"tcp reply");
        outbound.disconnect().unwrap();
        assert!(!link.active());
        finished.send(()).unwrap();
    }
    server.join().unwrap();
}

#[test]
fn incompatible_chain_exits_fail_before_opening_a_vpn() {
    use crate::engine::outbound::{ProxyRegistry, build_outbound_proxy, chain};
    let ca = CertificateAuthority::generate("OpenVPN Loopback").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let entry = profile(listener.local_addr().unwrap(), "tcp", &ca);
    let exit = nextjson::from_str(r#"{"type":"http","tag":"exit","server":"10.8.0.1","port":443}"#)
        .unwrap();
    let group =
        nextjson::from_str(r#"{"type":"relay","tag":"path","outbounds":["ovpn-test","exit"]}"#)
            .unwrap();
    let mut nodes = [entry, exit, group];
    chain::validate_chains(&nodes).unwrap();
    nodes[1].server = Some("[2001:db8::1]".into());
    chain::validate_chains(&nodes).unwrap();
    let registry = ProxyRegistry::default();
    registry.write().insert(
        nodes[0].tag.clone(),
        build_outbound_proxy(&nodes[0]).unwrap().unwrap(),
    );
    for host in [
        "exit.invalid",
        "[::]",
        "[::1]",
        "[fe80::1]",
        "[ff02::1]",
        "[::ffff:10.8.0.1]",
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        nodes[1].server = Some(host.into());
        assert!(chain::validate_chains(&nodes).is_err(), "{host}");
        registry.write().insert(
            nodes[1].tag.clone(),
            build_outbound_proxy(&nodes[1]).unwrap().unwrap(),
        );
        assert!(
            matches!(
                chain::open(
                    &registry,
                    &["ovpn-test".into(), "exit".into()],
                    &TargetAddr::Domain("origin.invalid".into(), 80),
                    WAIT
                ),
                Err(Error::Config { .. })
            ),
            "{host}"
        );
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn tls_auth_protects_the_tcp_control_channel() {
    run_protected(false, Case::Echo, Some("tls-auth"));
}

#[test]
fn tls_crypt_udp_retransmits_with_fresh_outer_packet_ids() {
    run_protected(true, Case::Echo, Some("tls-crypt"));
}

#[test]
fn control_key_configuration_is_strict_and_does_not_expose_material() {
    let ca = CertificateAuthority::generate("Test CA").unwrap();
    let mut conf = profile(([127, 0, 0, 1], 1194).into(), "udp", &ca);
    for (field, value) in [("auth", "SHA256"), ("key-direction", "1")] {
        let mut bad = conf.clone();
        bad.options.insert(field.into(), value.into());
        assert!(OpenVpnOutbound::new(bad.clone()).is_err());
        bad.options.insert("tls-crypt".into(), static_key().into());
        assert!(OpenVpnOutbound::new(bad).is_err());
    }
    let key = static_key();
    for body in [
        key.replace("000102", ""),
        key.replace("000102", "z00102"),
        key.repeat(2),
        key.replace("-----END", "-----XXX"),
    ] {
        conf.options.insert("tls-auth".into(), body.into());
        let err = OpenVpnOutbound::new(conf.clone())
            .err()
            .unwrap()
            .to_string();
        assert!(!err.contains("abcdef"));
    }
    conf.options.insert("tls-auth".into(), key.clone().into());
    assert!(OpenVpnOutbound::new(conf.clone()).is_ok());
    for (field, value) in [
        ("auth", "none"),
        ("key-direction", "2"),
        ("tls-crypt", key.as_str()),
    ] {
        let mut bad = conf.clone();
        bad.options.insert(field.into(), value.into());
        assert!(OpenVpnOutbound::new(bad).is_err());
    }
}

#[test]
fn http_exit_over_userspace_vpn() {
    run_peer(false, Case::HttpExit);
}

#[test]
fn tcp_transport_and_both_inner_protocols() {
    run_peer(false, Case::Echo);
}
#[test]
fn udp_transport_loss_reorder_and_both_inner_protocols() {
    run_peer(true, Case::Echo);
}
#[test]
fn certificate_name_verified_before_sending_credentials() {
    run_peer(false, Case::WrongName);
}
#[test]
fn untrusted_server_rejected_before_sending_credentials() {
    run_peer(false, Case::Untrusted);
}
#[test]
fn authentication_failure_never_publishes_a_link() {
    run_peer(false, Case::Denied);
}

#[test]
fn tcp_framer_keeps_partial_reads_and_rejects_oversize_before_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let deadline = Instant::now() + WAIT;
    let mut client =
        transport::Transport::connect(config::Proto::Tcp, listener.local_addr().unwrap(), deadline)
            .unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_nodelay(true).unwrap();
    client.read_timeout(Duration::from_millis(20)).unwrap();
    for bytes in [&[0][..], &[3], &[1]] {
        peer.write_all(bytes).unwrap();
        assert!(client.recv().unwrap().is_none());
        assert!(client.recv().unwrap().is_none());
    }
    peer.write_all(&[2, 3, 0, 1, 4, 0x10, 1]).unwrap();
    for expected in [&[1, 2, 3][..], &[4]] {
        loop {
            assert!(Instant::now() < deadline);
            if let Some(packet) = client.recv().unwrap() {
                assert_eq!(packet, expected);
                break;
            }
        }
    }
    loop {
        assert!(Instant::now() < deadline);
        if let Err(err) = client.recv() {
            assert!(err.to_string().contains("frame length"));
            break;
        }
    }
}

#[test]
#[ignore = "requires the OpenVPN 2.6 fixture or a configured server and tunneled origins"]
fn openvpn_26_external_peer() {
    let required = |name: &str| {
        std::env::var(format!("CORDUIT_OPENVPN_{name}"))
            .unwrap_or_else(|_| panic!("set CORDUIT_OPENVPN_{name}"))
    };
    let mut options = std::collections::HashMap::new();
    for key in [
        "proto",
        "sni",
        "ca-cert",
        "client-cert",
        "client-key",
        "tls-auth",
        "tls-crypt",
        "auth",
        "key-direction",
        "username",
        "password",
    ] {
        let name = key.replace('-', "_").to_ascii_uppercase();
        if let Ok(value) = std::env::var(format!("CORDUIT_OPENVPN_{name}")) {
            options.insert(key.to_owned(), value.into());
        }
    }
    let outbound = Arc::new(
        OpenVpnOutbound::new(OutboundConfig {
            tag: "openvpn-interop".into(),
            outbound_type: OutboundType::OpenVpn,
            server: Some(required("SERVER")),
            port: Some(required("PORT").parse().unwrap()),
            options,
        })
        .unwrap(),
    );
    outbound.connect().unwrap();
    if let Ok(addresses) = std::env::var("CORDUIT_OPENVPN_TEST_ORIGIN") {
        for ip in addresses.split(',') {
            check_origins(&outbound, ip.parse().unwrap());
        }
    } else {
        let target = TargetAddr::Ip(required("UDP_ECHO").parse().unwrap());
        let http = required("HTTP_URL");
        let data = b"Corduit OpenVPN echo";
        assert_eq!(outbound.relay_udp_packet(&target, data).unwrap(), data);
        outbound.test_http_latency(&http, WAIT).unwrap();
    }
    outbound.disconnect().unwrap();
}

fn check_origins(outbound: &Arc<OpenVpnOutbound>, ip: IpAddr) {
    use crate::engine::outbound::{ProxyRegistry, build_outbound_proxy, chain};

    let tcp = TcpListener::bind((ip, 0)).unwrap();
    let udp = UdpSocket::bind((ip, 0)).unwrap();
    let target = TargetAddr::Ip(udp.local_addr().unwrap());
    let origin = tcp.local_addr().unwrap();
    let data = b"Corduit OpenVPN echo";
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut packet = [0; 64];
            let (len, source) = udp.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..len], data);
            udp.send_to(data, source).unwrap();
            let (len, source) = udp.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..len], data);
            for reply in [b"first".as_slice(), b"second"] {
                udp.send_to(reply, source).unwrap();
            }
        });
        scope.spawn(move || {
            let get = format!("GET /probe HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n");
            for (request, reply) in [
                (get.as_bytes(), &b"HTTP/1.1 204 No Content\r\n\r\n"[..]),
                (CONNECT, CONNECTED),
            ] {
                let deadline = Instant::now() + WAIT;
                let mut stream = loop {
                    match tcp.accept() {
                        Ok((socket, _)) => break socket,
                        Err(err)
                            if err.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("OpenVPN HTTP origin: {err}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                stream.set_write_timeout(Some(WAIT)).unwrap();
                let mut received = vec![0; request.len()];
                stream.read_exact(&mut received).unwrap();
                assert_eq!(received, request);
                stream.write_all(reply).unwrap();
            }
        });
        assert_eq!(outbound.relay_udp_packet(&target, data).unwrap(), data);
        let (send, recv) = mpsc::channel();
        let sink = UdpReplySink::new(move |address, reply| {
            let _ = send.send((address.clone(), reply.to_vec()));
        });
        outbound.udp_submit(&target, data, &sink).unwrap();
        for reply in [b"first".as_slice(), b"second"] {
            assert_eq!(
                recv.recv_timeout(WAIT).unwrap(),
                (target.clone(), reply.to_vec())
            );
        }
        outbound
            .test_http_latency(&format!("http://{origin}/probe"), WAIT)
            .unwrap();
        let exit = OutboundConfig {
            tag: "exit".into(),
            outbound_type: OutboundType::Http,
            server: Some(ip.to_string()),
            port: Some(origin.port()),
            options: Default::default(),
        };
        let registry = ProxyRegistry::default();
        registry
            .write()
            .insert(outbound.tag().into(), outbound.clone());
        registry.write().insert(
            exit.tag.clone(),
            build_outbound_proxy(&exit).unwrap().unwrap(),
        );
        let mut stream = chain::open(
            &registry,
            &[outbound.tag().into(), exit.tag],
            &TargetAddr::Domain("origin.invalid".into(), 80),
            WAIT,
        )
        .unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"ready");
    });
}
