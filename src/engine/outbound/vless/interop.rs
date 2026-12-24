use super::*;
use crate::crypto::uuid::Uuid;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const TIMEOUT: Duration = Duration::from_secs(10);

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let until = Instant::now() + TIMEOUT;
    let conn = loop {
        match listener.accept() {
            Ok((conn, _)) => break conn,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("accept on {:?}: {e}", listener.local_addr()),
        }
    };
    conn.set_nonblocking(false).unwrap();
    conn.set_read_timeout(Some(TIMEOUT)).unwrap();
    conn.set_write_timeout(Some(TIMEOUT)).unwrap();
    conn
}

fn launch(protocol: &str, mode: &str) -> (Peer, OutboundConfig) {
    let dir = std::path::PathBuf::from(std::env::var_os("CORDUIT_XRAY_DIR").unwrap());
    let exe = dir.join(format!("xray{}", std::env::consts::EXE_SUFFIX));
    let mut uuid = [0; 16];
    getrandom::fill(&mut uuid).unwrap();
    let id = Uuid::from_bytes(uuid).hyphenated().to_string();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (network, alpn, server, client) = match mode {
        "raw" => ("raw", "h2", String::new(), String::new()),
        "grpc" | "grpc-multi" => (
            "grpc",
            "h2",
            r#", "grpcSettings":{"serviceName":"corduit.test"}"#.into(),
            format!(
                r#", "grpc-opts":{{"grpc-service-name":"corduit.test","multiMode":{}}}"#,
                mode == "grpc-multi"
            ),
        ),
        "ws" => (
            "ws",
            "http/1.1",
            r#", "wsSettings":{"path":"/test"}"#.into(),
            r#", "ws-opts":{"path":"/test"}"#.into(),
        ),
        _ => (
            "xhttp",
            "h2",
            format!(r#", "xhttpSettings":{{"mode":"{mode}","path":"/test","host":"localhost"}}"#),
            format!(
                r#", "xhttp-opts":{{"mode":"{mode}","path":"/test?item=1","host":"localhost","extra":{{"xPaddingBytes":128}}}}"#
            ),
        ),
    };
    let (auth, credential) = match protocol {
        "vless" => (format!(r#""id":"{id}""#), format!(r#""uuid":"{id}""#)),
        "vmess" => (
            format!(r#""id":"{id}""#),
            format!(r#""uuid":"{id}","tls":true"#),
        ),
        "trojan" => (
            format!(r#""password":"{id}""#),
            format!(r#""password":"{id}""#),
        ),
        _ => unreachable!(),
    };
    let decryption = if protocol == "vless" {
        r#", "decryption":"none""#
    } else {
        ""
    };
    let config = format!(
        r#"{{
        "log":{{"loglevel":"warning","access":"none"}},
        "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"{protocol}",
          "settings":{{"clients":[{{{auth}}}]{decryption}}},
          "streamSettings":{{"network":"{network}","security":"tls",
            "tlsSettings":{{"alpn":["{alpn}"],"certificates":[{{"certificateFile":"cert.pem","keyFile":"key.pem"}}]}}{server}}}}}],
        "outbounds":[{{"tag":"deny","protocol":"blackhole"}},{{"tag":"local","protocol":"freedom",
          "settings":{{"finalRules":[{{"action":"allow","ip":["127.0.0.1/32","::1/128"]}},{{"action":"block"}}]}}}}],
        "routing":{{"rules":[{{"type":"field","ip":["127.0.0.1/32","::1/128"],"outboundTag":"local"}}]}}
    }}"#
    );
    let mut peer = Peer(
        Command::new(exe)
            .current_dir(dir)
            .args(["run", "-format", "json", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    peer.0
        .stdin
        .take()
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();
    let until = Instant::now() + TIMEOUT;
    while TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(100))
        .is_err()
    {
        assert!(
            peer.0.try_wait().unwrap().is_none() && Instant::now() < until,
            "Xray startup failed"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let config = nextjson::from_str(&format!(r#"{{"type":"{protocol}","tag":"local","server":"127.0.0.1","port":{port},"sni":"localhost","skip-cert-verify":true,{credential},"network":"{network}"{client}}}"#)).unwrap();
    (peer, config)
}

fn sing_box(
    tcp: u16,
    udp: u16,
    vision: bool,
    encoding: Encoding,
) -> (
    (super::super::test_peer::Peer, tempfile::TempDir),
    VlessOutbound,
) {
    use crate::engine::outbound::test_tls::CERT;
    use courierust::courierust_crypto::base64::encode;
    let mut uuid = [0; 16];
    getrandom::fill(&mut uuid).unwrap();
    let id = Uuid::from_bytes(uuid).hyphenated().to_string();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cert = encode(CERT);
    let key = encode(include_bytes!(
        "../../../protocol/tls13/testdata/ec_key.der"
    ));
    let flow = if vision { "xtls-rprx-vision" } else { "" };
    let inbound = format!(
        r#""type":"vless","listen":"127.0.0.1","listen_port":{port},
            "users":[{{"uuid":"{id}","flow":"{flow}"}}],
            "tls":{{"enabled":true,"min_version":"1.3",
                "certificate":["-----BEGIN CERTIFICATE-----","{cert}","-----END CERTIFICATE-----"],
                "key":["-----BEGIN PRIVATE KEY-----","{key}","-----END PRIVATE KEY-----"]}}"#
    );
    let config = super::super::test_peer::loopback_settings(
        &inbound,
        tcp,
        udp,
        encoding == Encoding::PacketAddr,
    );
    let peer = super::super::test_peer::temporary(config);
    let encoding = match encoding {
        Encoding::Plain => "plain",
        Encoding::Xudp => "xudp",
        Encoding::PacketAddr => "packetaddr",
    };
    let config = nextjson::from_str(&format!(r#"{{"type":"vless","tag":"local","server":"127.0.0.1","port":{port},"sni":"localhost","skip-cert-verify":true,"uuid":"{id}","flow":"{flow}","packet-encoding":"{encoding}"}}"#)).unwrap();
    (peer, VlessOutbound::new(config).unwrap())
}

fn nested_tls(node: &VlessOutbound, listener: TcpListener) {
    use courierust::courierust_error::Result as TlsResult;
    use courierust::courierust_io::{Read as CRead, Write as CWrite};
    use courierust::courierust_tls::{ClientConfig, RootStore, TlsConnector, TlsVersion};
    use parking_lot::Mutex;
    #[derive(Clone)]
    struct Io(Arc<Mutex<VlessStream>>);
    impl CRead for Io {
        fn read(&mut self, buf: &mut [u8]) -> TlsResult<usize> {
            self.0.lock().read(buf).map_err(Into::into)
        }
    }
    impl CWrite for Io {
        fn write(&mut self, buf: &[u8]) -> TlsResult<usize> {
            self.0.lock().write(buf).map_err(Into::into)
        }
        fn flush(&mut self) -> TlsResult<()> {
            self.0.lock().flush().map_err(Into::into)
        }
    }
    let target = TargetAddr::Ip(listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let socket = accept(&listener);
        let mut tls = crate::engine::outbound::test_tls::acceptor(b"h2")
            .accept(&socket, &socket)
            .unwrap();
        for _ in 0..3 {
            let msg = tls.read_record().unwrap();
            CWrite::write_all(&mut tls, &msg).unwrap();
            CWrite::flush(&mut tls).unwrap();
        }
    });
    let socket = node.connect_transport(TIMEOUT).unwrap();
    let tunnel = node.handshake(socket, &target, VlessCommand::Tcp).unwrap();
    let io = Io(Arc::new(Mutex::new(tunnel)));
    let connector = TlsConnector::new(ClientConfig {
        roots: RootStore::new(),
        verify: false,
        alpn: vec![b"h2".to_vec()],
        now: 0,
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        identity: None,
        profile: None,
    });
    let mut client = connector
        .connect("localhost", io.clone(), io.clone())
        .unwrap();
    for id in 1..=3 {
        let data = vec![id; 12_000];
        CWrite::write_all(&mut client, &data).unwrap();
        CWrite::flush(&mut client).unwrap();
        assert!(client.read_record().unwrap() == data);
    }
    assert!(io.0.lock().vision.as_ref().unwrap().direct_write());
    server.join().unwrap();
}

#[test]
#[ignore = "requires a verified sing-box executable in CORDUIT_SING_BOX"]
fn sing_box_vision_and_xudp_loopback() {
    for (vision, encoding) in [
        (false, Encoding::Plain),
        (false, Encoding::Xudp),
        (true, Encoding::Xudp),
        (false, Encoding::PacketAddr),
    ] {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(TIMEOUT)).unwrap();
        eprintln!("VLESS UDP {encoding:?}, vision={vision}");
        let (_peer, node) = sing_box(
            tcp.local_addr().unwrap().port(),
            udp.local_addr().unwrap().port(),
            vision,
            encoding,
        );
        let target = TargetAddr::Ip(udp.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = crate::engine::outbound::UdpReplySink::new(move |addr, data| {
            let _ = tx.send((addr.clone(), data.to_vec()));
        });
        let mut sender = None;
        for sequence in 0..10 {
            let msg = &[sequence, 42][..];
            node.udp_submit(&target, msg, &sink).unwrap();
            let mut buf = [0; 64];
            let (n, addr) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], msg);
            assert_eq!(*sender.get_or_insert(addr), addr);
            for reply in [msg, b"extra"] {
                udp.send_to(reply, addr).unwrap();
                assert_eq!(
                    rx.recv_timeout(TIMEOUT).unwrap(),
                    (target.clone(), reply.to_vec())
                );
            }
        }
        drop(sink);
        let echo = thread::spawn(move || {
            let mut buf = [0; 64];
            let (n, addr) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"once");
            udp.send_to(b"reply", addr).unwrap();
        });
        assert_eq!(node.relay_udp(&target, b"once").unwrap(), b"reply");
        echo.join().unwrap();
        if vision {
            nested_tls(&node, tcp);
        }
    }
}

// Cross a worker boundary while keeping all client associations alive.
fn simultaneous_replies(outbound: &VlessOutbound) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    let target = TargetAddr::Ip(socket.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    let mut clients = Vec::new();
    let mut ports = std::collections::HashSet::new();
    for id in 0..40u8 {
        let sender = tx.clone();
        let sink = crate::engine::outbound::UdpReplySink::new(move |addr, data| {
            let _ = sender.send((id, addr.clone(), data.to_vec()));
        });
        outbound.udp_submit(&target, &[id], &sink).unwrap();
        let mut buf = [0; 8];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[id]);
        assert!(ports.insert(peer));
        clients.push((id, peer, sink));
    }
    assert!(outbound.sessions.live() >= clients.len());
    for (id, peer, _) in clients.iter().rev() {
        for seq in 0..3u8 {
            socket.send_to(&[*id, seq], peer).unwrap();
        }
    }
    let mut next = [0u8; 40];
    for _ in 0..120 {
        let (id, addr, data) = rx.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(addr, target);
        assert_eq!(data, [id, next[id as usize]]);
        next[id as usize] += 1;
    }
    assert_eq!(next, [3; 40]);
}

#[test]
#[ignore = "requires a verified Xray binary and throwaway localhost cert.pem/key.pem in CORDUIT_XRAY_DIR"]
fn xray_loopback() {
    for mode in [
        "grpc",
        "grpc-multi",
        "stream-one",
        "stream-up",
        "packet-up",
        "ws",
        "raw",
    ] {
        eprintln!("Xray VLESS over {mode}");
        let (_peer, config) = launch("vless", mode);
        let mut outbound = VlessOutbound::new(config).unwrap();
        if mode == "raw" {
            outbound.skip_cert_verify = false;
            assert!(outbound.connect_transport(TIMEOUT).is_err());
            outbound.skip_cert_verify = true;
        }
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = origin.local_addr().unwrap();
        let check = thread::spawn(move || {
            outbound
                .test_http_latency(&format!("http://{addr}/health?ready=1"), TIMEOUT)
                .map(|_| outbound)
        });
        let mut http = accept(&origin);
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            http.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
            assert!(request.len() < 8192);
        }
        assert!(request.starts_with(b"GET /health?ready=1 HTTP/1.1\r\n"));
        http.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        let outbound = check.join().unwrap().unwrap();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(bind).unwrap();
            let target = TargetAddr::Ip(listener.local_addr().unwrap());
            let payload = (0..131_079).map(|n| (n % 251) as u8).collect::<Vec<_>>();
            let socket = outbound.connect_transport(TIMEOUT).unwrap();
            let mut tunnel = outbound
                .handshake(socket, &target, VlessCommand::Tcp)
                .unwrap();
            tunnel.write_all(&payload).unwrap();
            tunnel.flush().unwrap();
            let mut conn = accept(&listener);
            let mut actual = vec![0; payload.len()];
            conn.read_exact(&mut actual).unwrap();
            assert!(actual == payload);
            conn.write_all(&actual).unwrap();
            actual.fill(0);
            read_exact_deadline(&mut tunnel, &mut actual, Instant::now() + TIMEOUT).unwrap();
            assert!(actual == payload);
            drop(tunnel);
            let socket = UdpSocket::bind(bind).unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let target = TargetAddr::Ip(socket.local_addr().unwrap());
            let echo = thread::spawn(move || {
                let mut data = [0; 1024];
                let (n, peer) = socket.recv_from(&mut data).unwrap();
                assert_eq!(&data[..n], b"datagram");
                socket.send_to(b"reply", peer).unwrap();
            });
            assert_eq!(outbound.relay_udp(&target, b"datagram").unwrap(), b"reply");
            echo.join().unwrap();
            let socket = UdpSocket::bind(bind).unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let target = TargetAddr::Ip(socket.local_addr().unwrap());
            let (tx, rx) = std::sync::mpsc::channel();
            let sink = crate::engine::outbound::UdpReplySink::new(move |addr, body| {
                let _ = tx.send((addr.clone(), body.to_vec()));
            });
            let mut origin = None;
            for msg in [b"a".as_slice(), b"second"] {
                outbound.udp_submit(&target, msg, &sink).unwrap();
                let mut data = [0; 64];
                let (n, addr) = socket.recv_from(&mut data).unwrap();
                assert_eq!(&data[..n], msg);
                assert_eq!(*origin.get_or_insert(addr), addr);
                for reply in [msg, b"extra"] {
                    socket.send_to(reply, addr).unwrap();
                    assert_eq!(
                        rx.recv_timeout(TIMEOUT).unwrap(),
                        (target.clone(), reply.to_vec())
                    );
                }
            }
            drop(sink);
            eprintln!("{mode} {bind} TCP and UDP passed");
        }
        if mode == "grpc" {
            simultaneous_replies(&outbound);
        }
        let end = Instant::now() + Duration::from_secs(3);
        while outbound.sessions.live() > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(outbound.sessions.live(), 0, "{mode} leaked a UDP session");
    }
}

#[test]
#[ignore = "requires verified Xray and a throwaway localhost certificate in CORDUIT_XRAY_DIR"]
fn xray_loopback_shared_transports() {
    for (protocol, xudp) in [("vmess", false), ("vmess", true), ("trojan", false)] {
        for mode in [
            "raw",
            "grpc",
            "grpc-multi",
            "stream-one",
            "stream-up",
            "packet-up",
            "ws",
        ] {
            eprintln!("Xray {protocol} over {mode}, XUDP={xudp}");
            let (_peer, mut config) = launch(protocol, mode);
            if xudp {
                config.options.insert(
                    "packet-encoding".into(),
                    nextjson::Value::String("xudp".into()),
                );
            }
            let outbound = crate::engine::outbound::build_outbound_proxy(&config)
                .unwrap()
                .expect("transport outbound");
            for bind in ["127.0.0.1:0", "[::1]:0"] {
                let origin = TcpListener::bind(bind).unwrap();
                let target = TargetAddr::Ip(origin.local_addr().unwrap());
                let url = format!("http://{}/probe?test=1", origin.local_addr().unwrap());
                let probe = outbound.clone();
                let check = thread::spawn(move || probe.test_http_latency(&url, TIMEOUT));
                let mut http = accept(&origin);
                let mut request = [0; 28];
                http.read_exact(&mut request).unwrap();
                assert!(request.starts_with(b"GET /probe?test=1 HTTP/1.1\r\n"));
                http.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
                check.join().unwrap().unwrap();
                drop(http);
                let local = TcpListener::bind("127.0.0.1:0").unwrap();
                let mut client = TcpStream::connect(local.local_addr().unwrap()).unwrap();
                client.set_read_timeout(Some(TIMEOUT)).unwrap();
                client.set_write_timeout(Some(TIMEOUT)).unwrap();
                let inbound = accept(&local);
                let proxy = outbound.clone();
                let relay = thread::spawn(move || proxy.relay_tcp(Box::new(inbound), target));
                let payload = (0..32779).map(|n| (n % 251) as u8).collect::<Vec<_>>();
                client.write_all(&payload).unwrap();
                let mut upstream = accept(&origin);
                let mut received = vec![0; payload.len()];
                upstream.read_exact(&mut received).unwrap();
                assert!(received == payload);
                upstream.write_all(&received).unwrap();
                received.fill(0);
                client.read_exact(&mut received).unwrap();
                assert!(received == payload);
                drop(client);
                drop(upstream);
                relay.join().unwrap().unwrap();
                let socket = UdpSocket::bind(bind).unwrap();
                socket.set_read_timeout(Some(TIMEOUT)).unwrap();
                let target = TargetAddr::Ip(socket.local_addr().unwrap());
                let echo = thread::spawn(move || {
                    let mut data = [0; 32];
                    let mut origin = None;
                    for id in [0, 1, 2] {
                        let (len, remote) = socket.recv_from(&mut data).unwrap();
                        assert_eq!(&data[..len], &[id]);
                        if id != 0 {
                            assert_eq!(*origin.get_or_insert(remote), remote);
                        }
                        socket.send_to(&[id, 42], remote).unwrap();
                        socket.send_to(&[id, 43], remote).unwrap();
                    }
                });
                assert_eq!(outbound.relay_udp_packet(&target, &[0]).unwrap(), [0, 42]);
                let (tx, rx) = std::sync::mpsc::channel();
                let sink = crate::engine::outbound::UdpReplySink::new(move |addr, body| {
                    let _ = tx.send((addr.clone(), body.to_vec()));
                });
                for id in [1, 2] {
                    outbound.udp_submit(&target, &[id], &sink).unwrap();
                    for part in [42, 43] {
                        let (addr, body) = rx.recv_timeout(TIMEOUT).unwrap();
                        assert_eq!(addr, target);
                        assert_eq!(body, [id, part]);
                    }
                }
                echo.join().unwrap();
            }
        }
    }
}
