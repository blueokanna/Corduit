use super::*;
use crate::common::stream::SyncStream;
use crate::protocol::Address;
use std::io::{self, Cursor, Read};
use std::net::Shutdown;
use std::time::Duration;

const AES: &str = "2022-blake3-aes-128-gcm";
const LONG: &str = "2022-blake3-aes-256-gcm";
const CHACHA: &str = "2022-blake3-chacha20-poly1305";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";
const KEY32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const ADDR: &[u8] = b"\x01\x7f\0\0\x01\x01\xbb";

#[test]
fn methods_require_exact_keys_and_only_aes_accepts_identity_headers() {
    for (method, password) in [(AES, KEY), (LONG, KEY32), (CHACHA, KEY32)] {
        assert!(Keys::parse(method, password.trim_end_matches('=')).is_ok());
        for malformed in [
            "",
            "not-a-key",
            "AA==",
            &format!("{password}:"),
            &format!(":{password}"),
            &format!("{password}="),
        ] {
            assert!(Keys::parse(method, malformed).is_err());
        }
    }
    for (method, password) in [
        (AES, KEY32),
        (LONG, KEY),
        (CHACHA, KEY),
        ("2022-blake3-chacha8-poly1305", KEY32),
    ] {
        assert!(Keys::parse(method, password).is_err());
    }
    assert!(Keys::parse(CHACHA, &format!("{KEY32}:{KEY32}")).is_err());
    assert!(Keys::parse(AES, &[KEY; 10].join(":")).is_err());
    let keys = Keys::parse(AES, &[KEY; 9].join(":")).unwrap();
    assert_eq!(keys.identities.len(), 8);
}

struct Transport {
    wire: Cursor<Vec<u8>>,
    write_limit: usize,
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.wire.read(buf)
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(self.write_limit.min(buf.len()))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Transport {
    fn shutdown(&self, _: Shutdown) -> io::Result<()> {
        Ok(())
    }
}

fn transport(wire: Vec<u8>, write_limit: usize) -> BoxStream {
    Box::new(Transport {
        wire: Cursor::new(wire),
        write_limit,
    })
}

#[test]
fn authenticated_requests_preserve_early_bytes_and_reject_replay_or_short_writes() {
    for (method, key) in [(AES, KEY), (LONG, KEY32), (CHACHA, KEY32)] {
        let keys = Keys::parse(method, key).unwrap();
        let salt = &[2; 32][..keys.spec.salt_len];
        let (mut enc, mut hello) = keys.request(ADDR, salt).unwrap();
        let max = vec![0x55; u16::MAX as usize];
        super::super::append_payload(&mut hello, &mut enc, &max).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        let accept = |input, history| keys.accept(transport(input, 1), history, end);
        let history = TcpSalts::default();
        for n in 0..(salt.len() + FIXED + TAG) {
            assert!(accept(hello[..n].to_vec(), &history).is_err());
        }
        let mut damaged = hello.clone();
        damaged[salt.len() + FIXED] ^= 1;
        assert!(accept(damaged, &history).is_err());
        let (mut stream, addr) = accept(hello.clone(), &history).unwrap();
        assert_eq!(addr, Address::read_from(ADDR).unwrap().0);
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        assert_eq!(data, max);
        assert_eq!(
            stream.write(b"reply").unwrap_err().kind(),
            ErrorKind::WriteZero
        );
        assert_eq!(
            stream.write(b"retry").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert!(accept(hello, &history).is_err());
        assert!(keys.connect(transport(vec![], 1), ADDR, None).is_err());
    }
}

#[test]
fn variable_header_ends_before_the_next_record() {
    for (suffix, expected) in [
        (&b"\0\0"[..], None),
        (b"\0\x01", None),
        (b"\0\x02a", None),
        (b"\0\x01a", Some(&b""[..])),
        (b"\0\0abc", Some(b"abc")),
        (b"\0\x02abz", Some(b"z")),
    ] {
        let data = [ADDR, suffix].concat();
        assert_eq!(header::variable(&data).map(|(_, p)| p), expected);
    }
}

#[test]
fn response_binds_type_time_request_and_authenticated_length() {
    let keys = Keys::parse(AES, KEY).unwrap();
    let binding = Response {
        keys: keys.clone(),
        salt: [1; 32],
    };
    let reply = |kind: u8, time: u64, salt: u8| {
        let mut wire = vec![3; 16];
        let mut cipher = keys.session(&wire);
        let plain = [
            &[kind][..],
            &time.to_be_bytes(),
            &[salt; 16],
            &65535u16.to_be_bytes(),
        ]
        .concat();
        cipher.append_encrypted(&mut wire, &plain).unwrap();
        wire
    };
    for (delta, valid) in [(30, true), (31, false)] {
        let mut data = [0; 9];
        data[1..].copy_from_slice(&100u64.to_be_bytes());
        for time in [100 - delta, 100 + delta] {
            assert_eq!(header::valid(&data, CLIENT, time), valid);
        }
    }
    let time = now().unwrap();
    let mut valid = reply(SERVER, time, 1);
    for n in 0..valid.len() {
        assert!(binding.open(&mut valid[..n]).is_err());
    }
    assert_eq!(binding.open(&mut valid).unwrap().1, 65535);
    let mut corrupt = reply(SERVER, time, 1);
    *corrupt.last_mut().unwrap() ^= 1;
    for mut wire in [
        corrupt,
        reply(CLIENT, time, 1),
        reply(SERVER, time, 2),
        reply(SERVER, time - 31, 1),
        reply(SERVER, time + 60, 1),
    ] {
        assert!(binding.open(&mut wire).is_err());
    }
}
