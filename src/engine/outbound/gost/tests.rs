use super::*;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

fn endpoint(eager: bool) -> (GostRelayOutbound, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = crate::engine::Config::import_yaml(&format!(
        "proxies: [{{name: exit, type: gost-relay, server: 127.0.0.1, port: {port}, username: u, password: p, nodelay: {eager}}}]\nrules: ['MATCH,exit']"
    )).unwrap();
    let config = profile
        .config
        .outbounds
        .into_iter()
        .find(|n| n.tag == "exit")
        .unwrap();
    (GostRelayOutbound::new(config).unwrap(), listener)
}

fn peer(listener: TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + TIMEOUT;
    let socket = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(2))
            }
            Err(e) => panic!("GOST peer: {e}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket
}

#[test]
fn delayed_status_does_not_consume_the_first_tunnel_bytes() {
    let (proxy, listener) = endpoint(false);
    let mut stream = proxy
        .dial_tcp(
            &CancellationToken::new(),
            &TargetAddr::Domain("web".into(), 443),
        )
        .unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.write_all(b"GET").unwrap();
    let mut remote = peer(listener);
    let mut request = [0; 24];
    remote.read_exact(&mut request).unwrap();
    assert_eq!(
        &request,
        b"\x01\x01\0\x11\x01\0\x04\x01u\x01p\x02\0\x07\x03\x03web\x01\xbbGET"
    );
    remote.write_all(b"\x01\0\0\x05\x04\0\x02\0\0HTTP").unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"HTTP");
}

#[test]
fn partial_status_survives_poll_timeout_and_restores_the_tunnel_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // Winsock can report a different SO_RCVTIMEO on a duplicated socket handle.
    struct Observed(Arc<TcpStream>);
    impl Read for Observed {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            self.0.as_ref().read(data)
        }
    }
    impl Write for Observed {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.as_ref().write(data)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.as_ref().flush()
        }
    }
    impl SyncStream for Observed {
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.0.shutdown(how)
        }
        fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_read_timeout(timeout)
        }
    }
    let socket = Arc::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
    let mut server = peer(listener);
    let mut client = PendingResponse {
        stream: Box::new(Observed(socket.clone())),
        response: Response::default(),
        end: Instant::now() + Duration::from_secs(3),
        read_timeout: std::cell::Cell::new(None),
    };
    server.write_all(&[1, 0]).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut byte = [0];
    assert!(matches!(
        client.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    server.write_all(&[0, 0, 42]).unwrap();
    client.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [42]);
    assert_eq!(socket.read_timeout().unwrap(), Some(TIMEOUT));
}

#[test]
fn eager_status_refuses_auth_failure_and_invalid_feature_lengths() {
    for reply in [
        &b"\x01\x02\0\0"[..],
        b"\x01\0\0\x03\x04\0\x02",
        b"\x01\0\xff\xff",
        b"\x02\0\0\0",
    ] {
        let (proxy, listener) = endpoint(true);
        let worker = thread::spawn(move || {
            let mut stream = peer(listener);
            let mut request = [0; 33];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request[14], 4);
            stream.write_all(reply).unwrap();
        });
        let target = TargetAddr::Ip("[::1]:80".parse().unwrap());
        assert!(proxy.dial_tcp(&CancellationToken::new(), &target).is_err());
        worker.join().unwrap();
    }
}

#[test]
fn connected_udp_preserves_boundaries_and_delayed_replies_on_one_stream() {
    // Factory installation advances the network generation once per process.
    crate::common::socket::transport::install();
    let (proxy, listener) = endpoint(false);
    let peer = thread::spawn(move || {
        let mut stream = peer(listener);
        let mut request = [0; 29];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"\x01\x81\0\x16\x04\0\x02\0\x01\x01\0\x04\x01u\x01p\x02\0\x07\x01\xc0\0\x02\x01\0\x35\0\x01A");
        stream.write_all(b"\x01\0").unwrap();
        thread::sleep(Duration::from_millis(120));
        stream.write_all(b"\0\0\0\x02ab\0\x03").unwrap();
        stream.write_all(b"xyz").unwrap();
        let mut packet = [0; 3];
        stream.read_exact(&mut packet).unwrap();
        assert_eq!(&packet, b"\0\x01B");
        stream.write_all(b"\0\x01c").unwrap();
    });
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |addr, data| tx.send((addr.clone(), data.to_vec())).unwrap());
    proxy.udp_submit(&target, b"A", &sink).unwrap();
    for expected in [b"ab".as_slice(), b"xyz"] {
        assert_eq!(
            rx.recv_timeout(TIMEOUT).unwrap(),
            (target.clone(), expected.to_vec())
        );
    }
    proxy.udp_submit(&target, b"B", &sink).unwrap();
    assert_eq!(rx.recv_timeout(TIMEOUT).unwrap(), (target, b"c".to_vec()));
    peer.join().unwrap();
}
