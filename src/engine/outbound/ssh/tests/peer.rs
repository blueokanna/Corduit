//! Scripted peer for failure paths and deliberately small remote windows.
use super::super::packet::{Fields, uint};
use super::*;
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::SystemRandom;

#[derive(Clone, Copy, PartialEq)]
enum Case {
    WrongPin,
    WrongSignature,
    AuthDenied,
    Refused,
    Window,
    Overflow,
    BadRecipient,
    Oversized,
}

fn handshake(
    socket: &mut TcpStream,
    case: Case,
    key: Ed25519KeyPair,
) -> Option<(Sender, Receiver)> {
    let mut rx = Receiver::default();
    let mut tx = Sender::default();
    let mut greeting = [0; b"SSH-2.0-Corduit\r\n".len()];
    socket.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"SSH-2.0-Corduit\r\n");
    socket.write_all(b"Notice\r\nSSH-2.0-Fixture\r\n").unwrap();
    let client = rx.receive(socket).unwrap();
    assert_eq!(client[0], 20);
    let mut server = vec![20];
    server.resize(17, 1);
    for name in [
        "curve25519-sha256,kex-strict-s-v00@openssh.com",
        "ssh-ed25519",
        "aes128-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        string(&mut server, name.as_bytes());
    }
    server.extend([0; 5]);
    tx.send(socket, &server).unwrap();
    let init = rx.receive(socket).unwrap();
    assert_eq!(&init[..5], &[30, 0, 0, 0, 32]);
    let peer = UnparsedPublicKey::new(&X25519, &init[5..]);
    let secret = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
    let pubkey = secret.compute_public_key().unwrap();
    let k = agreement::agree_ephemeral(secret, &peer, |x| {
        let mut v = x
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect::<Vec<_>>();
        if v[0] >= 128 {
            v.insert(0, 0);
        }
        v
    })
    .unwrap();
    let host = key_blob(&key);
    let mut transcript = Vec::new();
    for block in [
        b"SSH-2.0-Corduit".as_slice(),
        b"SSH-2.0-Fixture",
        &client,
        &server,
        &host,
        &init[5..],
        pubkey.as_ref(),
        &k,
    ] {
        string(&mut transcript, block);
    }
    let h = digest(&SHA256, &transcript);
    let mut sig = Vec::new();
    string(&mut sig, auth::ED25519);
    string(
        &mut sig,
        key.sign(if case == Case::WrongSignature {
            b"other transcript"
        } else {
            h.as_ref()
        })
        .as_ref(),
    );
    let mut reply = vec![31];
    for block in [host.as_slice(), pubkey.as_ref(), &sig] {
        string(&mut reply, block);
    }
    tx.send(socket, &reply).unwrap();
    if matches!(case, Case::WrongPin | Case::WrongSignature) {
        let mut byte = [0];
        match socket.read(&mut byte) {
            Ok(0) => (),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => (),
            other => panic!("client continued after host validation failure {other:?}"),
        }
        return None;
    }
    assert_eq!(rx.receive(socket).unwrap(), [21]);
    tx.send(socket, &[21]).unwrap();
    let derive = |letter| {
        let mut buf = Vec::new();
        string(&mut buf, &k);
        buf.extend_from_slice(h.as_ref());
        buf.push(letter);
        buf.extend_from_slice(h.as_ref());
        digest(&SHA256, &buf)
    };
    tx.0 = Some(Cipher::new(derive(b'D').as_ref(), derive(b'B').as_ref()).unwrap());
    rx.cipher = Some(Cipher::new(derive(b'C').as_ref(), derive(b'A').as_ref()).unwrap());
    let mut service = vec![5];
    string(&mut service, b"ssh-userauth");
    assert_eq!(rx.receive(socket).unwrap(), service);
    service[0] = 6;
    tx.send(socket, &service).unwrap();
    let mut auth = vec![50];
    for s in ["tester", "ssh-connection", "password"] {
        string(&mut auth, s.as_bytes());
    }
    auth.push(0);
    string(&mut auth, b"tunnel-test");
    assert_eq!(rx.receive(socket).unwrap(), auth);
    if case == Case::AuthDenied {
        tx.send(socket, &[51, 0, 0, 0, 0, 0]).unwrap();
        return None;
    }
    tx.send(socket, &[52]).unwrap();
    let mut global = vec![80];
    string(&mut global, b"keepalive@openssh.com");
    global.push(1);
    tx.send(socket, &global).unwrap();
    let request = rx.receive(socket).unwrap();
    let mut f = Fields(&request);
    assert_eq!(f.byte().unwrap(), 90);
    assert_eq!(f.string().unwrap(), b"direct-tcpip");
    assert_eq!(f.uint().unwrap(), 0);
    assert!(f.uint().unwrap() >= 32768);
    assert_eq!(f.uint().unwrap(), 32768);
    assert_eq!(f.string().unwrap(), b"private.invalid");
    assert_eq!(f.uint().unwrap(), 8443);
    assert_eq!(f.string().unwrap(), b"127.0.0.1");
    assert_eq!(f.uint().unwrap(), socket.peer_addr().unwrap().port() as u32);
    f.end().unwrap();
    assert_eq!(rx.receive(socket).unwrap(), [82]);
    if case == Case::Refused {
        let mut refused = vec![92, 0, 0, 0, 0];
        uint(&mut refused, 2);
        string(&mut refused, b"refused");
        string(&mut refused, b"");
        tx.send(socket, &refused).unwrap();
        return None;
    }
    let mut confirmation = vec![91];
    for value in [0, 42, if case == Case::Overflow { u32::MAX } else { 0 }, 3] {
        uint(&mut confirmation, value);
    }
    tx.send(socket, &confirmation).unwrap();
    Some((tx, rx))
}

fn serve(mut socket: TcpStream, case: Case, key: Ed25519KeyPair) {
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout).unwrap();
    socket.set_write_timeout(timeout).unwrap();
    socket.set_nodelay(true).unwrap();
    let Some((mut tx, mut rx)) = handshake(&mut socket, case, key) else {
        return;
    };
    let mut data = vec![94, 0, 0, 0, 0];
    match case {
        Case::Overflow => tx.send(&mut socket, &[93, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap(),
        Case::BadRecipient => tx.send(&mut socket, &[96, 0, 0, 0, 1]).unwrap(),
        Case::Oversized => {
            string(&mut data, &vec![1; 32769]);
            tx.send(&mut socket, &data).unwrap();
        }
        Case::Window => {
            string(&mut data, b"early");
            tx.send(&mut socket, &data).unwrap();
            for (credit, expected) in [(4, b"abcd".as_slice()), (2, b"ef")] {
                tx.send(&mut socket, &[93, 0, 0, 0, 0, 0, 0, 0, credit])
                    .unwrap();
                for chunk in expected.chunks(3) {
                    let mut sent = vec![94, 0, 0, 0, 42];
                    string(&mut sent, chunk);
                    assert_eq!(rx.receive(&mut socket).unwrap(), sent);
                }
            }
            assert_eq!(rx.receive(&mut socket).unwrap(), [96, 0, 0, 0, 42]);
            let mut large = vec![94, 0, 0, 0, 0];
            string(&mut large, &vec![0xa5; 32768]);
            for _ in 0..8 {
                tx.send(&mut socket, &large).unwrap();
            }
            let adjust = rx.receive(&mut socket).unwrap();
            assert_eq!(&adjust[..5], &[93, 0, 0, 0, 42]);
            assert!((262144..=262149).contains(&Fields(&adjust[5..]).uint().unwrap()));
            tx.send(&mut socket, &[96, 0, 0, 0, 0]).unwrap();
            assert_eq!(rx.receive(&mut socket).unwrap(), [97, 0, 0, 0, 42]);
        }
        _ => unreachable!(),
    }
}

fn run(case: Case) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let pin = if case == Case::WrongPin {
        pin(b"wrong host")
    } else {
        pin(&key_blob(&key))
    };
    let proxy = SshOutbound::new(config(listener.local_addr().unwrap().port(), &pin)).unwrap();
    let peer = thread::spawn(move || serve(listener.accept().unwrap().0, case, key));
    let result = proxy.open(
        &CancellationToken::new(),
        &TargetAddr::Domain("private.invalid".into(), 8443),
        Instant::now() + Duration::from_secs(5),
        true,
    );
    match case {
        Case::Window => {
            let mut stream = result.unwrap();
            stream.write_all(b"abcdef").unwrap();
            stream.finish_write().unwrap();
            assert!(stream.write_all(b"after eof").is_err());
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).unwrap();
            assert_eq!(&reply[..5], b"early");
            assert_eq!(reply.len(), 5 + 262144);
            assert!(reply[5..].iter().all(|&v| v == 0xa5));
        }
        Case::Overflow | Case::BadRecipient | Case::Oversized => {
            let mut stream = result.unwrap();
            assert_eq!(
                stream.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(stream.write(b"closed").is_err());
        }
        _ => {
            let error = result.err().expect("failure expected").to_string();
            assert!(!error.contains("tunnel-test"));
            let expected = match case {
                Case::WrongPin => "pin mismatch",
                Case::WrongSignature => "signature verification",
                Case::AuthDenied => "authentication failed",
                Case::Refused => "direct-tcpip refused",
                _ => unreachable!(),
            };
            assert!(error.contains(expected), "{error}");
        }
    }
    peer.join().unwrap();
}

#[test]
fn verifies_pin_and_signature_before_userauth() {
    run(Case::WrongPin);
    run(Case::WrongSignature);
}
#[test]
fn fails_closed_on_denied_login_or_forward() {
    run(Case::AuthDenied);
    run(Case::Refused);
}
#[test]
fn direct_tcpip_windows_and_half_close() {
    run(Case::Window);
}
#[test]
fn rejects_invalid_channel_traffic() {
    run(Case::Overflow);
    run(Case::Oversized);
    run(Case::BadRecipient);
}
