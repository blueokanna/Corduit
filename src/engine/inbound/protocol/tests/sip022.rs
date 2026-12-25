use super::*;
use crate::protocol::{
    Address,
    shadowsocks::sip022::{Association, Keys},
};

const METHODS: [(&str, usize); 3] = [
    ("2022-blake3-aes-128-gcm", 16),
    ("2022-blake3-aes-256-gcm", 32),
    ("2022-blake3-chacha20-poly1305", 32),
];

fn key(len: usize) -> String {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    courierust::courierust_crypto::base64::encode(&bytes[..len])
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX"]
fn sing_box_client_native_and_uot() {
    for (method, len) in METHODS {
        for encoding in ["", "1", "2"] {
            check_client(InboundType::Shadowsocks, encoding, method, &key(len));
        }
    }
}

#[test]
fn authenticated_session_migrates_without_merging_clients_or_resetting_replay() {
    crate::common::socket::transport::install();
    for (method, len) in METHODS {
        let password = key(len);
        let keys = Keys::parse(method, &password).unwrap();
        let fixture = Fixture::configured(
            InboundType::Shadowsocks,
            true,
            false,
            method,
            &password,
            None,
        );
        let a = Association::new(keys.clone()).unwrap();
        let b = Association::new(keys).unwrap();
        let original = udp_socket();
        let moved = udp_socket();
        let origin = udp_socket();
        let target = TargetAddr::Ip(origin.local_addr().unwrap());
        let packet =
            |session: &Association, data: &[u8]| session.packet((&target).into(), data).unwrap();
        let first = packet(&a, b"start");
        original.send_to(&first, fixture.addr).unwrap();
        let mapping = receive(&origin, b"start");
        original
            .send_to(&packet(&b, b"other"), fixture.addr)
            .unwrap();
        let other = receive(&origin, b"other");
        assert_ne!(mapping, other);
        let early = packet(&a, b"early");
        let later = packet(&a, b"later");
        moved.send_to(&later, fixture.addr).unwrap();
        original.send_to(&first, fixture.addr).unwrap();
        let mut broken = early.clone();
        *broken.last_mut().unwrap() ^= 1;
        original.send_to(&broken, fixture.addr).unwrap();
        assert_eq!(receive(&origin, b"later"), mapping);
        let expect_reply = |client: &UdpSocket, session: &Association, data: &[u8]| {
            let mut buf = [0; 512];
            let (n, _) = client.recv_from(&mut buf).unwrap();
            let (addr, bytes) = session.reply(&mut buf[..n], |addr, _| Ok(addr)).unwrap();
            assert_eq!(addr, Address::from(&target));
            assert_eq!(bytes, data);
        };
        origin.send_to(b"", mapping).unwrap();
        expect_reply(&moved, &a, b"");
        origin.send_to(b"isolated", other).unwrap();
        expect_reply(&original, &b, b"isolated");
        moved.send_to(&early, fixture.addr).unwrap();
        assert_eq!(receive(&origin, b"early"), mapping);
        fixture.listener.stop().unwrap();
        fixture.listener.start().unwrap();
        let addr = fixture
            .listener
            .running
            .lock()
            .as_ref()
            .unwrap()
            .listener
            .addr();
        original.send_to(&first, addr).unwrap();
        moved.send_to(&packet(&a, b""), addr).unwrap();
        let renewed = receive(&origin, b"");
        origin.send_to(b"renewed", renewed).unwrap();
        expect_reply(&moved, &a, b"renewed");
    }
}
