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

/// Run against an existing loopback SSH server permitting local forwarding.
/// Set CORDUIT_SSH_TEST_{PORT,USER,HOST_KEY} plus PASSWORD or PRIVATE_KEY.
#[test]
#[ignore = "requires an explicitly configured loopback SSH server"]
fn sshd_loopback() {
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
    let proxy = SshOutbound::new(cfg).unwrap();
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
