use super::super::{TargetAddr, VlessCommand, tests::node};
use super::*;
use crate::engine::outbound::test_tls;
use crate::protocol::vless::vision::tests::{TIMEOUT, hello, pair};
use crate::protocol::vless::vision::{CONTINUE, DIRECT, END};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn vision_resumes_partial_padding_and_keeps_end_inside_tls() {
    let (client, mut peer) = pair();
    client
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let mut stream = VlessStream::new(Box::new(client.try_clone().unwrap()));
    stream.vision = Some(Box::new(Vision::new(Arc::new(client), [7; 16])));
    let mut output = [0; 6];
    for part in [
        &[0, 0, 7][..],
        &[7; 15],
        &[CONTINUE, 0, 2, 0],
        b"\x02hi\x00",
    ] {
        peer.write_all(part).unwrap();
        assert!(matches!(
            stream.read(&mut output).unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
    }
    peer.write_all(b"\x00\x01\x00\x01\x00\x02!xxend").unwrap();
    for byte in &mut output {
        stream.read_exact(std::slice::from_mut(byte)).unwrap();
    }
    assert_eq!(&output, b"hi!end");
    peer.write_all(b"more").unwrap();
    stream.read_exact(&mut output[..4]).unwrap();
    assert_eq!(&output[..4], b"more");
    assert!(!stream.vision.as_ref().unwrap().direct_write());
}

#[test]
fn vision_rejects_wrong_uuid_bad_commands_lengths_and_premature_direct() {
    for (id, header, expected) in [
        (8, [0, 0, 0, 0, 0], io::ErrorKind::InvalidData),
        (7, [3, 0, 0, 0, 0], io::ErrorKind::InvalidData),
        (7, [0, 255, 255, 0, 1], io::ErrorKind::InvalidData),
        (7, [DIRECT, 0, 0, 0, 0], io::ErrorKind::InvalidData),
        (7, [END, 0, 0, 0, 1], io::ErrorKind::UnexpectedEof),
    ] {
        let (client, mut peer) = pair();
        let mut stream = VlessStream::new(Box::new(client.try_clone().unwrap()));
        stream.vision = Some(Box::new(Vision::new(Arc::new(client), [7; 16])));
        peer.write_all(&[0, 0]).unwrap();
        peer.write_all(&[id; 16]).unwrap();
        peer.write_all(&header).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0; 8]).unwrap_err().kind(), expected);
    }
}

fn direct_roundtrip(extra: &str) {
    use courierust::courierust_io::Write as CWrite;
    let mut node = node(extra).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    node.port = listener.local_addr().unwrap().port();
    node.server = "127.0.0.1".into();
    let id = node.uuid_bytes;
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        let raw = socket.try_clone().unwrap();
        let mut tls = test_tls::acceptor(b"h2").accept(&raw, &raw).unwrap();
        let request = tls.read_record().unwrap();
        assert_eq!(request[0], 0);
        assert_eq!(request[1..17], id);
        assert_eq!(
            &request[17..],
            b"\x12\x0a\x10xtls-rprx-vision\x01\x01\xbb\x01\x7f\0\0\x01"
        );
        let block = tls.read_record().unwrap();
        assert_eq!(block[..16], id);
        assert_eq!(block[16], CONTINUE);
        let padding = u16::from_be_bytes([block[19], block[20]]) as usize;
        assert_eq!(&block[21..block.len() - padding], hello(true));
        assert!((900..1400).contains(&(block.len() - 21)));
        let mut reply = vec![0, 0];
        reply.extend(id);
        let hello = hello(false);
        reply.extend([DIRECT, 0, hello.len() as u8, 0, 3]);
        reply.extend(hello);
        reply.extend([0; 3]);
        CWrite::write_all(&mut tls, &reply).unwrap();
        CWrite::flush(&mut tls).unwrap();
        Write::write_all(&mut socket, b"raw").unwrap();
        let last = tls.read_record().unwrap();
        assert_eq!(&last[..3], &[DIRECT, 0, 22]);
        assert_eq!(&last[5..10], &[23, 3, 3, 0, 17]);
        Write::write_all(&mut socket, b"ok").unwrap();
        let mut buf = [0; 4];
        socket.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"next");
    });
    let socket = node.connect_transport(TIMEOUT).unwrap();
    let mut tunnel = node
        .handshake(
            socket,
            &TargetAddr::Ip("127.0.0.1:443".parse().unwrap()),
            VlessCommand::Tcp,
        )
        .unwrap();
    Write::write_all(&mut tunnel, &hello(true)).unwrap();
    let mut expected = hello(false);
    expected.extend(b"raw");
    let mut reply = vec![0; expected.len()];
    tunnel.read_exact(&mut reply).unwrap();
    assert_eq!(reply, expected);
    assert!(!tunnel.vision.as_ref().unwrap().direct_write());
    let mut application = vec![23, 3, 3, 0, 17];
    application.extend([0; 17]);
    Write::write_all(&mut tunnel, &application).unwrap();
    assert!(tunnel.vision.as_ref().unwrap().direct_write());
    let mut ack = [0; 2];
    tunnel.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"ok");
    Write::write_all(&mut tunnel, b"next").unwrap();
    peer.join().unwrap();
}

#[cfg(feature = "reality")]
#[test]
fn vision_reality_rejects_unproven_tls_server_even_with_skip_verify() {
    let mut node = node(r#""flow":"xtls-rprx-vision","sni":"localhost","skip-cert-verify":true,"security":"reality","public-key":"0900000000000000000000000000000000000000000000000000000000000000""#).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    node.server = "127.0.0.1".into();
    node.port = listener.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        let _ = test_tls::acceptor(b"h2").accept(&socket, &socket);
    });
    let result = node.connect_transport(TIMEOUT);
    peer.join().unwrap();
    let error = result
        .err()
        .expect("ordinary certificate must fail REALITY")
        .to_string();
    assert!(error.contains("REALITY authentication failed"), "{error}");
}

#[test]
fn vision_tls_direct_preserves_coalesced_raw_bytes() {
    direct_roundtrip(
        r#""flow":"xtls-rprx-vision-udp443","sni":"localhost","skip-cert-verify":true,"alpn":["h2"]"#,
    );
}

#[cfg(feature = "tls13")]
#[test]
fn vision_fingerprint_direct_preserves_coalesced_raw_bytes() {
    direct_roundtrip(
        r#""flow":"xtls-rprx-vision","sni":"localhost","skip-cert-verify":true,"alpn":["h2"],"fingerprint":"chrome""#,
    );
}
