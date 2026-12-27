//! Test module for engine::inbound::socks5 in an isolated source copy.
//! Count TcpStream::read calls for fully queued messages on loopback sockets.
use super::{Greeting, InboundAuth, Socks5Addr, perform_handshake, read_request};
use crate::common::stream::SyncStream;
use crate::protocol::shadowsocks::{
    AeadCipher, CipherSpec, ShadowsocksStream, append_chunk, derive_subkey_for_cipher, sip022,
};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const ROUNDS: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(10);

struct Counted(TcpStream, Arc<AtomicUsize>);

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.read(buf)
    }
}

impl Write for Counted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl SyncStream for Counted {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.0.shutdown(how)
    }
}

fn pair() -> (Counted, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let receiver = listener.accept().unwrap().0;
    for endpoint in [&sender, &receiver] {
        endpoint.set_nodelay(true).unwrap();
        endpoint.set_read_timeout(Some(TIMEOUT)).unwrap();
        endpoint.set_write_timeout(Some(TIMEOUT)).unwrap();
    }
    (Counted(receiver, Arc::default()), sender)
}

// The peek only establishes the test precondition. No other reader consumes
// bytes until the measured operation starts. Never wait without a deadline.
fn queued(rx: &TcpStream, length: usize) {
    let until = Instant::now() + TIMEOUT;
    loop {
        match rx.peek(&mut [0; 128]) {
            Ok(n) if n == length => return,
            Ok(n) => assert!(n > 0 && n < length),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
        }
        assert!(Instant::now() < until);
        std::thread::yield_now();
    }
}

#[test]
fn socks5_reads() {
    for (label, address) in [
        ("ipv4", b"\x01\x7f\0\0\x01".as_slice()),
        ("ipv6", b"\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01"),
        ("domain", b"\x03\x0cecho.invalid"),
    ] {
        let (mut rx, mut tx) = pair();
        rx.0.set_nonblocking(true).unwrap();
        let request = [b"\x05\x01\0".as_slice(), address, b"\x01\xbb"].concat();
        for _ in 0..ROUNDS {
            tx.write_all(&[5, 1, 0]).unwrap();
            queued(&rx.0, 3);
            assert!(matches!(
                perform_handshake(&mut rx, &InboundAuth::default()).unwrap(),
                Greeting::Accepted { user: None }
            ));
            let mut response = [0; 2];
            tx.read_exact(&mut response).unwrap();
            assert_eq!(response, [5, 0]);
            tx.write_all(&request).unwrap();
            queued(&rx.0, request.len());
            let (addr, port, cmd) = read_request(&mut rx).unwrap();
            assert_eq!((port, cmd), (443, 1));
            match addr {
                Socks5Addr::Domain(s) => {
                    assert_eq!((label, s.as_str()), ("domain", "echo.invalid"))
                }
                Socks5Addr::Ipv4(ip) => assert!(label == "ipv4" && ip.is_loopback()),
                Socks5Addr::Ipv6(ip) => assert!(label == "ipv6" && ip.is_loopback()),
            }
        }
        println!(
            "path={label} samples={ROUNDS} reads={}",
            rx.1.load(Ordering::Relaxed)
        );
    }
}

#[test]
fn short_record_reads() {
    let (rx, mut tx) = pair();
    let view = rx.0.try_clone().unwrap();
    let reads = rx.1.clone();
    let spec = CipherSpec::new("aes-128-gcm").unwrap();
    let salt = vec![7; spec.salt_len];
    let key = derive_subkey_for_cipher("fixture", &salt, &spec).unwrap();
    let mut enc = AeadCipher::new(spec, key.clone());
    let mut stream = ShadowsocksStream::new(
        Box::new(rx),
        AeadCipher::new(spec, key),
        spec,
        "fixture".into(),
    );
    let mut first = salt;
    append_chunk(&mut first, &mut enc, b"!").unwrap();
    tx.write_all(&first).unwrap();
    queued(&view, first.len());
    stream.prepare_socket_relay();
    view.set_nonblocking(true).unwrap();
    let mut byte = [0];
    stream.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'!']);
    reads.store(0, Ordering::Relaxed);
    for i in 0..ROUNDS {
        let mut wire = Vec::new();
        append_chunk(&mut wire, &mut enc, &[i as u8]).unwrap();
        tx.write_all(&wire).unwrap();
        queued(&view, wire.len());
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [i as u8]);
    }
    println!(
        "path=aead2017 samples={ROUNDS} reads={}",
        reads.load(Ordering::Relaxed)
    );

    let (rx, tx) = pair();
    let view = rx.0.try_clone().unwrap();
    let reads = rx.1.clone();
    let keys = sip022::Keys::parse("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw==").unwrap();
    let mut stream = keys
        .connect(Box::new(rx), b"\x01\x7f\0\0\x01\x01\xbb", None)
        .unwrap();
    let (mut server, _) = keys
        .accept(
            Box::new(tx),
            &sip022::TcpSalts::default(),
            Instant::now() + TIMEOUT,
        )
        .unwrap();
    server.write_all(b"!").unwrap();
    queued(&view, 16 + 11 + 16 + 16 + 1 + 16);
    stream.prepare_socket_relay();
    view.set_nonblocking(true).unwrap();
    stream.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'!']);
    reads.store(0, Ordering::Relaxed);
    for i in 0..ROUNDS {
        server.write_all(&[i as u8]).unwrap();
        queued(&view, 2 + 16 + 1 + 16);
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [i as u8]);
    }
    println!(
        "path=sip022 samples={ROUNDS} reads={}",
        reads.load(Ordering::Relaxed)
    );
}
