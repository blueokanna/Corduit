use super::*;
use crate::common::stream::BoxStream;
use std::net::TcpListener;
use std::time::Duration;

pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    for s in [&client, &peer] {
        s.set_read_timeout(Some(TIMEOUT)).unwrap();
        s.set_write_timeout(Some(TIMEOUT)).unwrap();
    }
    (client, peer)
}

pub(crate) fn hello(client: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 33]);
    if client {
        body.extend([0, 2, 0x13, 1, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, 4]);
    } else {
        body.extend([0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    }
    let mut bytes = vec![
        22,
        3,
        3,
        0,
        (body.len() + 4) as u8,
        if client { 1 } else { 2 },
        0,
        0,
        body.len() as u8,
    ];
    bytes.extend(body);
    bytes
}

#[test]
fn inner_tls_requires_complete_hellos_and_application_record() {
    let mut records = ClientRecords::default();
    for b in hello(true) {
        assert!(!records.observe(&[b]));
    }
    assert!(records.eligible());
    assert!(!records.observe(&[20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 17]));
    assert!(!records.observe(&[0; 16]));
    assert!(records.observe(&[0]));
    let bytes = hello(false);
    let mut server = ServerHello::default();
    server.observe(&[22, 3, 1, 0, 3]);
    server.observe(&bytes[5..8]);
    server.observe(&[22, 3, 3, 0, (bytes.len() - 8) as u8]);
    for &b in &bytes[8..] {
        server.observe(&[b]);
    }
    assert!(server.eligible());
    for index in [5, 44, 45, bytes.len() - 1] {
        let mut altered = bytes.clone();
        altered[index] = 5;
        let mut server = ServerHello::default();
        server.observe(&altered);
        assert!(!server.eligible());
    }
    let mut client = ClientRecords::default();
    client.observe(&[22, 3, 3, 0, 4, 1, 0, 0, 0]);
    assert!(!client.eligible());
}

#[test]
fn server_switches_each_direction_only_after_eligible_tls_and_never_for_mux() {
    let mut application = vec![23, 3, 3, 0, 17];
    application.extend([1; 17]);
    for tcp in [true, false] {
        let (socket, mut peer) = pair();
        let mut vision = Vision::server(Arc::new(socket), [2; 16], tcp);
        let mut incoming = vec![2; 16];
        let client_hello = hello(true);
        incoming.extend([CONTINUE, 0, client_hello.len() as u8, 0, 0]);
        incoming.extend(&client_hello);
        incoming.extend([DIRECT, 0, application.len() as u8, 0, 2]);
        incoming.extend(&application);
        incoming.extend([0, 0]);
        let mut tls = incoming.as_slice();
        let mut received = [0; 128];
        let n = vision.read(&mut tls, &mut received).unwrap();
        assert_eq!(received[..n], client_hello);
        let mut output = Vec::new();
        vision.write(&mut output, &hello(false)).unwrap();
        assert!(!vision.direct_write());
        vision.write(&mut output, &application).unwrap();
        assert_eq!(vision.direct_write(), tcp);
        let result = vision.read(&mut tls, &mut received);
        if !tcp {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            continue;
        }
        assert_eq!(received[..result.unwrap()], application);
        peer.write_all(b"after").unwrap();
        let n = vision.read(&mut tls, &mut received).unwrap();
        assert_eq!(&received[..n], b"after");
        vision.write(&mut output, b"next").unwrap();
        peer.read_exact(&mut received[..4]).unwrap();
        assert_eq!(&received[..4], b"next");
    }
}

#[test]
fn vision_fragmented_client_hello_does_not_end_padding_early() {
    let (socket, mut peer) = pair();
    let mut encrypted: BoxStream = Box::new(socket.try_clone().unwrap());
    let mut vision = Vision::new(Arc::new(socket), [9; 16]);
    vision.allow_direct = true;
    let bytes = hello(true);
    for (i, part) in bytes.chunks(4).enumerate() {
        assert_eq!(vision.write(&mut encrypted, part).unwrap(), part.len());
        if i == 0 {
            let mut id = [0; 16];
            peer.read_exact(&mut id).unwrap();
            assert_eq!(id, [9; 16]);
        }
        let mut header = [0; 5];
        peer.read_exact(&mut header).unwrap();
        assert_eq!(header[0], CONTINUE);
        let padding = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut block = vec![0; part.len() + padding];
        peer.read_exact(&mut block).unwrap();
        assert_eq!(&block[..part.len()], part);
    }
    vision.server.observe(&hello(false));
    let mut record = vec![23, 3, 3, 0, 17];
    record.extend([0; 17]);
    vision.write(&mut encrypted, &record).unwrap();
    assert!(vision.direct_write());
}
