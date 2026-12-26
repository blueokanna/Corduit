mod peer;
use super::*;
use crate::engine::config::OutboundType;
use courierust::courierust_crypto::base64;
use packet::{Cipher, Receiver, Sender, string};
use ring::digest::{SHA256, digest};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::net::TcpListener;
use std::thread;

fn config(port: u16, pin: &str) -> OutboundConfig {
    OutboundConfig {
        outbound_type: OutboundType::Ssh,
        tag: "ssh-test".into(),
        server: Some("127.0.0.1".into()),
        port: Some(port),
        options: [
            ("username", "tester"),
            ("password", "tunnel-test"),
            ("host-key", pin),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), nextjson::Value::String(v.into())))
        .collect(),
    }
}

fn pin(blob: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64::encode(digest(&SHA256, blob).as_ref()).trim_end_matches('=')
    )
}

fn key_blob(key: &Ed25519KeyPair) -> Vec<u8> {
    let mut blob = Vec::new();
    string(&mut blob, auth::ED25519);
    string(&mut blob, key.public_key().as_ref());
    blob
}

#[test]
fn mandatory_pin_and_exclusive_credentials() {
    let blob = key_blob(&Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap());
    let public = format!("ssh-ed25519 {} test", base64::encode(&blob));
    let cfg = config(22, &public);
    assert_eq!(
        SshOutbound::new(cfg.clone()).unwrap().pin,
        crate::engine::config::ssh_options::parse_pin(&pin(&blob)).unwrap()
    );
    for name in ["username", "password", "host-key"] {
        let mut invalid = cfg.clone();
        invalid.options.remove(name);
        assert!(SshOutbound::new(invalid).is_err());
    }
    for bad in ["", "SHA256:dGVzdA", "ssh-ed25519 dGVzdA", "accept-any"] {
        assert!(SshOutbound::new(config(22, bad)).is_err());
    }
    let mut both = cfg;
    both.options
        .insert("private-key".into(), nextjson::Value::String("path".into()));
    assert!(SshOutbound::new(both).is_err());
}

#[cfg(feature = "ip-tunnel")]
#[test]
fn ssh_udp_profile_requires_provisioned_addresses_and_valid_mtu() {
    use crate::engine::config::{Config, UdpDelivery};

    let blob = key_blob(&Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap());
    let host_key = pin(&blob);
    let import = |options| {
        Config::import_yaml(&format!(
            "proxies: [{{name: tunnel, type: ssh, server: 127.0.0.1, port: 22, \
             username: tester, password: test, host-key: '{host_key}', {options}}}]"
        ))
    };
    let profile = import("udp: true, udp-tunnel-ipv4: 10.75.0.2, udp-tunnel-unit: 75").unwrap();
    assert_eq!(
        profile.config.endpoint_capabilities().next().unwrap().udp,
        UdpDelivery::Association
    );
    assert!(
        SshOutbound::new(profile.config.outbounds.into_iter().next().unwrap())
            .unwrap()
            .supports_udp()
    );
    for options in [
        "udp: true",
        "udp: false, udp-tunnel-ipv4: 10.75.0.2",
        "udp: true, udp-tunnel-ipv4: 127.0.0.1",
        "udp: true, udp-tunnel-ipv6: 'fd75::2', udp-tunnel-mtu: 1279",
    ] {
        assert!(import(options).is_err(), "{options}");
    }
}

#[test]
fn encrypted_packet_resumes_after_timeout_and_rejects_tampering() {
    let cipher = || Cipher::new(&[0x77; 16], &[0x15; 12]).unwrap();
    let mut encoded = Vec::new();
    let mut tx = Sender(Some(cipher()));
    tx.send(&mut encoded, b"\x5ehello").unwrap();
    tx.send(&mut encoded, b"\x60").unwrap();
    for split in [1, 4, 7, 31] {
        let mut rx = Receiver::default();
        rx.cipher = Some(cipher());
        let mut source = &encoded[split..];
        let mut interrupted = (&encoded[..split]).chain(Timeout);
        assert_eq!(
            rx.receive(&mut interrupted).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(rx.receive(&mut source).unwrap(), b"\x5ehello");
        assert_eq!(rx.receive(&mut source).unwrap(), [96]);
        assert!(source.is_empty());
    }
    for i in [0, 4, 10, 35] {
        let mut rx = Receiver::default();
        rx.cipher = Some(cipher());
        let mut bad = encoded.clone();
        bad[i] ^= 1;
        assert_eq!(
            rx.receive(&mut &bad[..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

struct Timeout;
impl Read for Timeout {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::TimedOut.into())
    }
}

#[test]
fn stalled_identification_obeys_probe_deadline_and_cancellation() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = SshOutbound::new(config(
            listener.local_addr().unwrap().port(),
            &pin(b"unreached"),
        ))
        .unwrap();
        let token = CancellationToken::new();
        let wake = token.clone();
        let peer = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0; 1];
            sock.read_exact(&mut buf).unwrap();
            if cancel {
                wake.cancel();
            }
            let _ = io::copy(&mut sock, &mut io::sink());
        });
        let start = Instant::now();
        if cancel {
            assert!(
                proxy
                    .dial_tcp(&token, &TargetAddr::Domain("example.invalid".into(), 443))
                    .is_err()
            );
        } else {
            assert!(
                proxy
                    .test_http_latency("http://example.invalid/", Duration::from_millis(250))
                    .is_err()
            );
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        peer.join().unwrap();
    }
}

fn external_sshd_config() -> OutboundConfig {
    let env = |name: &str| std::env::var(format!("CORDUIT_SSH_TEST_{name}")).unwrap();
    let mut cfg = config(env("PORT").parse().unwrap(), &env("HOST_KEY"));
    cfg.options
        .insert("username".into(), nextjson::Value::String(env("USER")));
    cfg.options.remove("password");
    for (name, key) in [("PASSWORD", "password"), ("PRIVATE_KEY", "private-key")] {
        if let Ok(value) = std::env::var(format!("CORDUIT_SSH_TEST_{name}")) {
            cfg.options
                .insert(key.into(), nextjson::Value::String(value));
        }
    }
    cfg
}

/// Set CORDUIT_SSH_TEST_{PORT,USER,HOST_KEY} plus PASSWORD or PRIVATE_KEY.
#[test]
#[ignore = "requires an explicitly configured loopback SSH server"]
fn sshd_loopback() {
    let proxy = SshOutbound::new(external_sshd_config()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TargetAddr::Ip(listener.local_addr().unwrap());
    let mut tunnel = proxy.dial_tcp(&CancellationToken::new(), &target).unwrap();
    let limit = Some(Duration::from_secs(10));
    tunnel.set_write_timeout(limit).unwrap();
    tunnel.set_read_timeout(limit).unwrap();
    let (mut echo, _) = listener.accept().unwrap();
    echo.set_read_timeout(limit).unwrap();
    echo.set_write_timeout(limit).unwrap();
    let worker = thread::spawn(move || {
        let mut data = Vec::new();
        echo.read_to_end(&mut data).unwrap();
        echo.write_all(&data).unwrap();
        echo.shutdown(Shutdown::Write).unwrap();
    });
    let data: Vec<_> = (0..3 * 1024 * 1024 + 13).map(|i| (i % 251) as u8).collect();
    tunnel.write_all(&data).unwrap();
    tunnel.finish_write().unwrap();
    let mut reply = Vec::new();
    tunnel.read_to_end(&mut reply).unwrap();
    assert_eq!(reply.len(), data.len());
    assert!(reply == data);
    worker.join().unwrap();
}

#[cfg(feature = "ip-tunnel")]
fn connected_tunnel(mut cfg: OutboundConfig) -> SshOutbound {
    cfg.options.insert("udp".into(), true.into());
    cfg.options
        .insert("udp-tunnel-unit".into(), nextjson::Value::from(75u64));
    cfg.options
        .insert("udp-tunnel-ipv4".into(), "10.75.0.2".into());
    cfg.options
        .insert("udp-tunnel-ipv6".into(), "fd75::2".into());
    let proxy = SshOutbound::new(cfg).unwrap();
    assert!(proxy.supports_udp());
    proxy.connect().unwrap();
    proxy
}

#[cfg(feature = "ip-tunnel")]
fn check_tunnel_replies(proxy: &SshOutbound, target: TargetAddr, count: u16) {
    use crate::engine::outbound::UdpReplySink;
    let (tx, rx) = std::sync::mpsc::channel();
    let sink = UdpReplySink::new(move |address, bytes| {
        let _ = tx.send((address.clone(), bytes.to_vec()));
    });
    let mut datagrams = (0..count).map(|i| {
        let mut payload = vec![i as u8; 1352 - usize::from(i % 2)];
        payload[..2].copy_from_slice(&i.to_be_bytes());
        (i, payload)
    });
    while let Some(first) = datagrams.next() {
        let batch = [Some(first), datagrams.next()];
        for (i, payload) in batch.iter().flatten() {
            proxy
                .udp_submit(&target, payload, &sink)
                .unwrap_or_else(|error| panic!("{target:?} send packet {i}: {error}"));
        }
        for (i, payload) in batch.into_iter().flatten() {
            for (reply, expected) in [payload.as_slice(), b"second"].into_iter().enumerate() {
                let (source, bytes) = rx
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap_or_else(|error| panic!("{target:?} packet {i} reply {reply}: {error}"));
                assert_eq!(source, target, "packet {i} reply {reply}");
                assert_eq!(bytes, expected, "{target:?} packet {i} reply {reply}");
            }
        }
    }
}

#[cfg(feature = "ip-tunnel")]
#[test]
#[ignore = "build tests/fixtures/ssh-tun and set CORDUIT_SSH_TUN_PEER"]
fn ssh_udp_independent_dual_stack_peer() {
    use crate::engine::outbound::test_peer::Peer;
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    let mut peer = Peer(
        Command::new(std::env::var_os("CORDUIT_SSH_TUN_PEER").unwrap())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut ready = String::new();
    io::BufReader::new(peer.0.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let (port, pin) = ready.trim().split_once(' ').unwrap();
    let proxy = connected_tunnel(config(port.parse().unwrap(), pin));
    for address in ["10.75.0.1:5353", "[fd75::1]:5353"] {
        check_tunnel_replies(&proxy, TargetAddr::Ip(address.parse().unwrap()), 820);
    }
    proxy.disconnect().unwrap();
    assert!(peer.0.wait().unwrap().success());
}

#[cfg(all(target_os = "linux", feature = "ip-tunnel"))]
#[test]
#[ignore = "requires PermitTunnel and a provisioned loopback OpenSSH peer"]
fn sshd_udp_loopback() {
    use std::net::UdpSocket;

    const DATAGRAMS_PER_FAMILY: u16 = 553;
    let proxy = connected_tunnel(external_sshd_config());
    for origin in ["10.75.0.1:0", "[fd75::1]:0"] {
        let socket = UdpSocket::bind(origin).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let target = TargetAddr::Ip(socket.local_addr().unwrap());
        let worker = thread::spawn(move || {
            let mut received = [0; 1500];
            for _ in 0..DATAGRAMS_PER_FAMILY {
                let (n, source) = socket.recv_from(&mut received).unwrap();
                socket.send_to(&received[..n], source).unwrap();
                socket.send_to(b"second", source).unwrap();
            }
        });
        check_tunnel_replies(&proxy, target, DATAGRAMS_PER_FAMILY);
        worker.join().unwrap();
    }
    proxy.disconnect().unwrap();
}
