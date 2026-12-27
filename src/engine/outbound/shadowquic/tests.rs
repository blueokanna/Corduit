use super::*;
use nextjson::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::process::{Child, Command};

fn config(port: u16) -> OutboundConfig {
    OutboundConfig {
        tag: "shadowquic-test".into(),
        outbound_type: OutboundType::ShadowQuic,
        server: Some("127.0.0.1".into()),
        port: Some(port),
        options: [
            ("username", "alice"),
            ("password", "wire test"),
            ("server-name", "localhost"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), Value::String(v.into())))
        .collect(),
    }
}

#[test]
fn requires_credentials_and_unambiguous_dns_name() {
    for option in ["username", "password", "server-name"] {
        let mut cfg = config(443);
        cfg.options.remove(option);
        assert!(ShadowQuicOutbound::new(cfg).is_err());
    }
    let mut cfg = config(443);
    cfg.options
        .insert("sni".into(), Value::String("example.org".into()));
    assert!(ShadowQuicOutbound::new(cfg.clone()).is_err());
    cfg.options.remove("server-name");
    cfg.options.insert("udp".into(), Value::Bool(false));
    let proxy = ShadowQuicOutbound::new(cfg.clone()).unwrap();
    assert!(!proxy.supports_udp());
    assert!(
        proxy
            .relay_udp_packet(&TargetAddr::Domain("example.org".into(), 443), b"test")
            .is_err()
    );
    for invalid in ["127.0.0.1", "foo..bar", "", "::1"] {
        cfg.options
            .insert("sni".into(), Value::String(invalid.into()));
        assert!(ShadowQuicOutbound::new(cfg.clone()).is_err());
    }
    let mut cfg = config(443);
    cfg.options
        .insert("skip-cert-verify".into(), Value::Bool(true));
    assert!(ShadowQuicOutbound::new(cfg).is_err());
}

#[test]
fn connect_uses_socks_wire_address_and_rejects_invalid_destinations() {
    assert_eq!(
        tcp_request(&TargetAddr::Ip("192.0.2.1:443".parse().unwrap())).unwrap(),
        b"\x01\x01\xc0\x00\x02\x01\x01\xbb"
    );
    assert_eq!(
        tcp_request(&TargetAddr::Domain("echo".into(), 80)).unwrap(),
        b"\x01\x03\x04echo\0P"
    );
    for target in [
        TargetAddr::Domain("".into(), 80),
        TargetAddr::Domain("a".repeat(256), 80),
        TargetAddr::Ip("[::1]:0".parse().unwrap()),
    ] {
        assert!(tcp_request(&target).is_err());
    }
}

struct Peer(Child, std::path::PathBuf);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}

fn start() -> (Peer, ShadowQuicOutbound, OutboundConfig) {
    let executable = std::env::var_os("CORDUIT_SHADOWQUIC").expect("set CORDUIT_SHADOWQUIC");
    let address = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let path = std::path::Path::new("target").join(format!(
        "shadowquic-{}-{}.json",
        std::process::id(),
        address.port()
    ));
    let settings = format!(
        r#"{{"inbounds":[{{"tag":"test","type":"shadowquic","bind-addr":"{address}","users":[{{"username":"alice","password":"wire test"}}],"jls-upstream":{{"addr":"localhost:443"}},"alpn":["h3"],"zero-rtt":false}}],"outbounds":[{{"type":"direct","tag":"direct"}}],"log-level":"warn"}}"#
    );
    std::fs::File::create_new(&path)
        .unwrap()
        .write_all(settings.as_bytes())
        .unwrap();
    let child = Command::new(executable)
        .arg("-c")
        .arg(&path)
        .spawn()
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&path);
        })
        .unwrap();
    let mut peer = Peer(child, path);
    let cfg = config(address.port());
    let proxy = ShadowQuicOutbound::new(cfg.clone()).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        // Binding the port as a readiness probe races the server's own bind.
        let attempt = end.min(Instant::now() + Duration::from_millis(500));
        let result = proxy.connect_until(attempt);
        assert!(
            peer.0.try_wait().unwrap().is_none(),
            "ShadowQUIC exited during startup"
        );
        match result {
            Ok(_) => return (peer, proxy, cfg),
            Err(error) if Instant::now() >= end => panic!("ShadowQUIC startup failed: {error}"),
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn tcp_roundtrip(proxy: &ShadowQuicOutbound, timeout: Duration) {
    proxy.connect().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TargetAddr::Ip(tcp.local_addr().unwrap());
    let mut stream = proxy
        .open_tcp(&target, Instant::now() + timeout, None)
        .unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.write_all(b"ping").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let end = Instant::now() + timeout;
    let mut client = loop {
        match tcp.accept() {
            Ok((client, _)) => break client,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("waiting for proxied TCP: {e}"),
        }
    };
    client.set_nonblocking(false).unwrap();
    client.set_read_timeout(Some(timeout)).unwrap();
    let mut buf = [0; 4];
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    client.write_all(b"pong").unwrap();
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
    stream.set_write_timeout(Some(timeout)).unwrap();
    super::super::quic_interop::verify_stream_bytes(stream, client);
}

#[test]
#[ignore = "set CORDUIT_SHADOWQUIC to the ShadowQUIC 0.4.16 executable"]
fn reference_server_tcp_udp_and_authentication() {
    let timeout = Duration::from_secs(5);
    // Create the first recipient before the first DNS lookup or QUIC dial.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(timeout)).unwrap();
    let (_peer, proxy, cfg) = start();
    let mut buf = [0; 4];
    let target = TargetAddr::Ip(udp.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let sinks = [0, 1].map(|id| {
        let tx = tx.clone();
        UdpReplySink::new(move |addr, data| {
            tx.send((id, addr.clone(), data.to_vec())).unwrap();
        })
    });
    let mut peers = [None; 2];
    for id in [0, 1, 1, 0] {
        proxy.udp_submit(&target, &[id as u8], &sinks[id]).unwrap();
        let (n, peer) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[id as u8]);
        assert_eq!(*peers[id].get_or_insert(peer), peer);
        for reply in [b"abc".as_slice(), b"second"] {
            udp.send_to(reply, peer).unwrap();
            assert_eq!(
                rx.recv_timeout(timeout).unwrap(),
                (id, target.clone(), reply.to_vec())
            );
        }
    }
    assert_ne!(peers[0], peers[1]);
    let echo = std::thread::spawn(move || {
        let (n, peer) = udp.recv_from(&mut buf).unwrap();
        udp.send_to(&buf[..n], peer).unwrap();
    });
    assert_eq!(proxy.relay_udp_packet(&target, b"test").unwrap(), b"test");
    echo.join().unwrap();
    tcp_roundtrip(&proxy, timeout);
    proxy.disconnect().unwrap();
    let mut bad = cfg;
    bad.options
        .insert("password".into(), Value::String("different".into()));
    let proxy = ShadowQuicOutbound::new(bad).unwrap();
    assert!(
        proxy
            .connect_until(Instant::now() + Duration::from_secs(2))
            .is_err()
    );
    assert!(proxy.session.current().is_none());
}
