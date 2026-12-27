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
    read_limit: usize,
    write_limit: usize,
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = buf.len().min(self.read_limit);
        self.wire.read(&mut buf[..limit])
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
        read_limit: usize::MAX,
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
fn relay_drains_authenticated_early_data_before_following_records() {
    let keys = Keys::parse(AES, KEY).unwrap();
    let mut hello = vec![2; keys.spec.salt_len];
    let mut enc = keys.session(&hello);
    let variable = [ADDR, b"\0\x02xyearly"].concat();
    let mut fixed = [CLIENT; FIXED];
    fixed[1..9].copy_from_slice(&now().unwrap().to_be_bytes());
    fixed[9..].copy_from_slice(&(variable.len() as u16).to_be_bytes());
    enc.append_encrypted(&mut hello, &fixed).unwrap();
    enc.append_encrypted(&mut hello, &variable).unwrap();
    for chunk in [b"second".as_slice(), b"last"] {
        super::super::append_payload(&mut hello, &mut enc, chunk).unwrap();
    }
    let prefix = 2 * keys.spec.salt_len + FIXED + TAG;
    for limit in [1, prefix - 1, prefix, usize::MAX] {
        let end = Instant::now() + Duration::from_secs(10);
        let (mut stream, addr) = keys
            .accept(transport(hello.clone(), limit), &TcpSalts::default(), end)
            .unwrap();
        assert_eq!(addr, Address::read_from(ADDR).unwrap().0);
        stream.prepare_socket_relay();
        assert!(stream.relay_buffered_read());
        let mut first = [0; 5];
        stream.read_exact(&mut first[..2]).unwrap();
        assert!(stream.relay_buffered_read());
        stream.read_exact(&mut first[2..]).unwrap();
        assert_eq!(&first, b"early");
        assert!(!stream.relay_buffered_read());
        let mut second = [0; 6];
        stream.read_exact(&mut second).unwrap();
        assert_eq!(&second, b"second");
        assert!(stream.relay_buffered_read());
        let mut last = Vec::new();
        stream.read_to_end(&mut last).unwrap();
        assert_eq!(last, b"last");
        assert!(!stream.relay_buffered_read());
        if limit < prefix {
            assert_eq!(
                stream.write(b"reply").unwrap_err().kind(),
                ErrorKind::WriteZero
            );
            assert_eq!(
                stream.write(b"reply").unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
        } else {
            assert_eq!(stream.write(b"reply").unwrap(), 5);
            assert_eq!(stream.write(b"again").unwrap(), 5);
        }
    }
}

#[test]
fn blocking_first_response_observes_the_deadline_and_keeps_the_header_together() {
    for (method, key) in [(AES, KEY), (LONG, KEY32), (CHACHA, KEY32)] {
        let keys = Keys::parse(method, key).unwrap();
        let salt = &[1; 32][..keys.spec.salt_len];
        let (_, hello) = keys.request(ADDR, salt).unwrap();
        let prefix = 2 * keys.spec.salt_len + FIXED + TAG;
        for limit in [prefix - 1, prefix, prefix + 1, usize::MAX] {
            let end = Instant::now() + Duration::from_secs(5);
            let (mut stream, _) = keys
                .accept(transport(hello.clone(), limit), &TcpSalts::default(), end)
                .unwrap();
            let result = stream.write(&[7; 512]);
            if limit < prefix {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::WriteZero);
                assert_eq!(
                    stream.write(b"x").unwrap_err().kind(),
                    ErrorKind::BrokenPipe
                );
            } else {
                assert_eq!(result.unwrap(), 512);
                stream.write_all(b"next").unwrap();
            }
        }
        let end = Instant::now() + Duration::from_secs(5);
        let (mut expired, _) = keys
            .accept(transport(hello, usize::MAX), &TcpSalts::default(), end)
            .unwrap();
        expired.handshake_end.set(Some(Instant::now()));
        assert_eq!(expired.write(b"x").unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(
            expired.write(b"y").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }
}

#[test]
fn first_response_retries_only_the_unsent_suffix_after_backpressure() {
    use std::sync::Mutex;

    struct Writer {
        output: Arc<Mutex<Vec<u8>>>,
        prefix: usize,
        attempt: usize,
    }

    impl Read for Writer {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            unreachable!()
        }
    }

    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.attempt += 1;
            let n = match self.attempt {
                1 | 3 | 5 => return Err(ErrorKind::WouldBlock.into()),
                2 => self.prefix,
                4 => 1,
                _ => bytes.len(),
            };
            self.output.lock().unwrap().extend_from_slice(&bytes[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Writer {
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    for (method, key) in [(AES, KEY), (LONG, KEY32), (CHACHA, KEY32)] {
        let keys = Keys::parse(method, key).unwrap();
        let mut client = keys
            .connect(transport(vec![], usize::MAX), ADDR, None)
            .unwrap();
        let salt = &client.response_2022.as_ref().unwrap().salt[..keys.spec.salt_len];
        let (_, hello) = keys.request(ADDR, salt).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        let (mut server, _) = keys
            .accept(transport(hello, usize::MAX), &TcpSalts::default(), end)
            .unwrap();
        let prefix = 2 * keys.spec.salt_len + FIXED + TAG;
        let output = Arc::<Mutex<Vec<u8>>>::default();
        server.inner = Box::new(Writer {
            output: output.clone(),
            prefix,
            attempt: 0,
        });
        server.prepare_socket_relay();
        let payload = vec![0x7b; u16::MAX as usize];
        for sent in [0, prefix, prefix + 1] {
            assert_eq!(
                server.write(&payload).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(output.lock().unwrap().len(), sent);
        }
        assert_eq!(server.write(&payload).unwrap(), payload.len());
        server.write_all(b"next").unwrap();
        let wire = std::mem::take(&mut *output.lock().unwrap());
        assert_eq!(wire.len(), prefix + payload.len() + TAG + 2 + 2 * TAG + 4);
        client.inner = transport(wire, usize::MAX);
        client.prepare_socket_relay();
        let mut decoded = Vec::new();
        client.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, [payload.as_slice(), b"next"].concat());
    }
}

#[test]
fn response_read_ahead_starts_only_after_the_single_fixed_header_read() {
    for (method, key) in [(AES, KEY), (LONG, KEY32), (CHACHA, KEY32)] {
        let keys = Keys::parse(method, key).unwrap();
        let mut stream = keys
            .connect(transport(Vec::new(), usize::MAX), ADDR, None)
            .unwrap();
        let len = keys.spec.salt_len;
        let salt = &stream.response_2022.as_ref().unwrap().salt[..len];
        let mut wire = vec![3; len];
        let mut cipher = keys.session(&wire);
        let header = [
            &[SERVER][..],
            &now().unwrap().to_be_bytes(),
            salt,
            &3u16.to_be_bytes(),
        ]
        .concat();
        cipher.append_encrypted(&mut wire, &header).unwrap();
        let fixed = wire.len();
        cipher.append_encrypted(&mut wire, b"one").unwrap();
        for chunk in [b"two", b"end"] {
            super::super::append_payload(&mut wire, &mut cipher, chunk).unwrap();
        }
        // The whole reply is available. A second read could complete the
        // fixed header, but the first successful read must already contain it.
        let transport = Transport {
            wire: Cursor::new(wire.clone()),
            read_limit: fixed - 1,
            write_limit: usize::MAX,
        };
        let mut short = keys.connect(Box::new(transport), ADDR, None).unwrap();
        short.response_2022.as_mut().unwrap().salt[..len].copy_from_slice(salt);
        short.prepare_socket_relay();
        assert_eq!(
            short.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            short.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        stream.inner = self::transport(wire, usize::MAX);
        stream.prepare_socket_relay();
        for (value, more) in [(b"one", false), (b"two", true), (b"end", false)] {
            let mut bytes = [0; 3];
            stream.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, value);
            assert_eq!(stream.relay_buffered_read(), more);
        }
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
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
