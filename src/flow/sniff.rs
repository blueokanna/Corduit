//! Inspect the first client bytes of a literal-address TCP tunnel.

use crate::common::domain::{is_hostname, is_local_hostname};
use courierust::courierust_h1 as h1;
use courierust::courierust_io::{BufReader, SliceReader};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(crate) const MAX_PREFIX: usize = 16 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_millis(150);

/// Leave all application bytes in the socket for the ordinary TCP relay.
pub(crate) fn peek_name(stream: &TcpStream) -> Option<String> {
    let previous = stream.read_timeout().ok()?;
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    let name = probe_stream(stream);
    let _ = stream.set_read_timeout(previous);
    name
}

fn probe_stream(stream: &TcpStream) -> Option<String> {
    let deadline = Instant::now() + TIMEOUT;
    let mut initial = [0; 2048];
    let mut extended = Vec::new();
    let mut buffer = &mut initial[..];
    let mut inspected = 0;
    let mut poll = Duration::from_millis(2);
    loop {
        let available = stream.peek(buffer).ok()?;
        if available == 0 {
            return None;
        }
        if available > inspected {
            if let Probe::Done(name) = probe(&buffer[..available]) {
                return name;
            }
            inspected = available;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        if available == buffer.len() && available < MAX_PREFIX {
            extended.resize((available * 2).min(MAX_PREFIX), 0);
            buffer = &mut extended;
            continue;
        }
        std::thread::sleep(remaining.min(poll));
        if Instant::now() >= deadline {
            return None;
        }
        poll = (poll * 2).min(Duration::from_millis(10));
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    NeedMore,
    Done(Option<String>),
}

/// Classify a contiguous TCP prefix without consuming bytes or resolving DNS.
pub(crate) fn probe(prefix: &[u8]) -> Probe {
    let prefix = &prefix[..prefix.len().min(MAX_PREFIX)];
    let result = match prefix.first() {
        Some(22) => tls_name(prefix),
        Some(byte) if byte.is_ascii_alphabetic() => http_name(prefix),
        Some(_) => Probe::Done(None),
        None => Probe::NeedMore,
    };
    match result {
        Probe::Done(name) => Probe::Done(name.filter(|name| !is_local_hostname(name))),
        Probe::NeedMore if prefix.len() == MAX_PREFIX => Probe::Done(None),
        Probe::NeedMore => Probe::NeedMore,
    }
}

fn http_name(prefix: &[u8]) -> Probe {
    let Some(line_end) = prefix.iter().position(|&byte| byte == b'\n') else {
        return if prefix.iter().any(|&byte| byte < b' ' && byte != b'\r') {
            Probe::Done(None)
        } else {
            Probe::NeedMore
        };
    };
    if !prefix[..=line_end].ends_with(b"\r\n")
        || h1::parse_request_line(&prefix[..=line_end]).is_err()
    {
        return Probe::Done(None);
    }
    let Some(end) = prefix.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Probe::NeedMore;
    };
    let header_block = &prefix[line_end + 1..end + 4];
    let mut reader = BufReader::new(SliceReader::new(header_block), header_block.len());
    let Ok(headers) = h1::read_headers(&mut reader) else {
        return Probe::Done(None);
    };
    let mut host_headers = headers.get_all("host");
    let (Some(host), None) = (host_headers.next(), host_headers.next()) else {
        return Probe::Done(None);
    };
    Probe::Done(host.to_str().ok().and_then(http_authority_name))
}

fn http_authority_name(authority: &str) -> Option<String> {
    let authority = authority.trim_matches([' ', '\t']);
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        port.parse::<u16>().ok()?;
        host
    } else {
        authority
    };
    hostname(host.as_bytes())
}

fn tls_name(mut records: &[u8]) -> Probe {
    let mut fragments = Vec::new();
    loop {
        let Some((header, rest)) = records.split_at_checked(5) else {
            return Probe::NeedMore;
        };
        let size = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != 22 || header[1] != 3 || header[2] > 3 || size == 0 || size > MAX_PREFIX - 5
        {
            return Probe::Done(None);
        }
        let Some((payload, rest)) = rest.split_at_checked(size) else {
            return Probe::NeedMore;
        };
        let handshake = if fragments.is_empty() {
            payload
        } else {
            fragments.extend_from_slice(payload);
            &fragments
        };
        if let Some(&kind) = handshake.first()
            && kind != 1
        {
            return Probe::Done(None);
        }
        if let Some((header, body)) = handshake.split_at_checked(4) {
            let size = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
            if size > MAX_PREFIX - 4 {
                return Probe::Done(None);
            }
            if let Some(body) = body.get(..size) {
                return Probe::Done(client_hello_name(body));
            }
        }
        if rest.is_empty() {
            return Probe::NeedMore;
        }
        if fragments.is_empty() {
            fragments.extend_from_slice(payload);
        }
        records = rest;
    }
}

fn client_hello_name(mut hello: &[u8]) -> Option<String> {
    let version_and_random = take(&mut hello, 34)?;
    let session = vector(&mut hello, 1)?;
    if version_and_random[0] != 3 || version_and_random[1] > 3 || session.len() > 32 {
        return None;
    }
    let ciphers = vector(&mut hello, 2)?;
    if ciphers.is_empty() || !ciphers.len().is_multiple_of(2) || vector(&mut hello, 1)?.is_empty() {
        return None;
    }
    let mut extensions = vector(&mut hello, 2)?;
    if !hello.is_empty() {
        return None;
    }
    let mut name = None;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut extension = vector(&mut extensions, 2)?;
        if kind != [0, 0] {
            continue;
        }
        if name.is_some() {
            return None;
        }
        let mut names = vector(&mut extension, 2)?;
        if !extension.is_empty() || take(&mut names, 1)? != [0] {
            return None;
        }
        name = Some(hostname(vector(&mut names, 2)?)?);
        if !names.is_empty() {
            return None;
        }
    }
    name
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(value)
}

fn vector<'a>(input: &mut &'a [u8], length_bytes: usize) -> Option<&'a [u8]> {
    let length = take(input, length_bytes)?
        .iter()
        .fold(0, |size, &byte| size * 256 + usize::from(byte));
    take(input, length)
}

fn hostname(bytes: &[u8]) -> Option<String> {
    let host = std::str::from_utf8(bytes).ok()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    let (_, suffix) = host.rsplit_once('.')?;
    (is_hostname(host)
        && suffix
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic))
    .then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn tls_record(body: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(body);
        record
    }

    fn client_hello(name: &[u8]) -> Vec<u8> {
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        hello.extend_from_slice(&((name.len() + 9) as u16).to_be_bytes());
        hello.extend_from_slice(&[0, 0]);
        hello.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
        hello.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        hello.push(0);
        hello.extend_from_slice(&(name.len() as u16).to_be_bytes());
        hello.extend_from_slice(name);
        let mut message = vec![1, 0];
        message.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        message.extend_from_slice(&hello);
        message
    }

    #[test]
    fn tls_sni_survives_fragmented_record_and_handshake_headers() {
        let hello = client_hello(b"WWW.Corduit.Example");
        let mut records = tls_record(&hello[..2]);
        records.extend(tls_record(&hello[2..25]));
        records.extend(tls_record(&hello[25..]));
        for length in 0..records.len() {
            assert_eq!(
                probe(&records[..length]),
                Probe::NeedMore,
                "prefix {length}"
            );
        }
        let expected = Probe::Done(Some("www.corduit.example".into()));
        assert_eq!(probe(&records), expected);
        assert_eq!(probe(&tls_record(&hello)), expected);

        let mut malformed = hello.clone();
        malformed[49] = 0xff; // SNI extension length exceeds the handshake.
        assert_eq!(probe(&tls_record(&malformed)), Probe::Done(None));
        assert_eq!(
            probe(&tls_record(&client_hello(b"bad@name"))),
            Probe::Done(None)
        );
    }

    #[test]
    fn http_host_needs_a_complete_unambiguous_header() {
        assert_eq!(probe(b"GE"), Probe::NeedMore);
        assert_eq!(
            probe(b"GET / HTTP/1.1\r\nHost: A.Example:90\r\n"),
            Probe::NeedMore
        );
        assert_eq!(
            probe(b"GET / HTTP/1.1\r\nhOsT: A.Example.:90\r\n\r\npayload"),
            Probe::Done(Some("a.example".into()))
        );
        for request in [
            b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n".as_slice(),
            b"GET / HTTP/1.0\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: 192.168.1.1:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: 127.0.0.0x1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: 0x7f000001\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example:70000\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example/path\r\n\r\n",
            b"SSH-2.0-client\r\nHost: a.example\r\n\r\n",
        ] {
            assert_eq!(probe(request), Probe::Done(None), "{request:?}");
        }
    }

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        (server, client)
    }

    #[test]
    fn sniff_leaves_fragmented_header_and_pipelined_body_for_relay() {
        let (mut server, mut client) = socket_pair();
        let first = b"POST / HTTP/1.1\r\nHost: app.ex";
        let last = b"ample\r\nContent-Length: 4\r\n\r\nbody";
        client.write_all(first).unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            client.write_all(last).unwrap();
        });
        assert_eq!(peek_name(&server).as_deref(), Some("app.example"));
        assert_eq!(server.read_timeout().unwrap(), Some(Duration::from_secs(2)));
        let expected = [first.as_slice(), last].concat();
        let mut received = vec![0; expected.len()];
        server.read_exact(&mut received).unwrap();
        assert_eq!(received, expected);
        sender.join().unwrap();
    }

    #[test]
    fn http_host_after_a_large_header_survives_probe_growth() {
        let (mut reader, mut writer) = socket_pair();
        let header = format!(
            "GET / HTTP/1.1\r\nX-Pad: {}\r\nHost: site.example\r\n\r\nbody",
            "a".repeat(5000)
        );
        writer.write_all(header.as_bytes()).unwrap();
        assert_eq!(peek_name(&reader).as_deref(), Some("site.example"));
        let mut received = vec![0; header.len()];
        reader.read_exact(&mut received).unwrap();
        assert_eq!(received, header.as_bytes());
    }

    #[test]
    fn sniff_stops_on_partial_timeout_and_at_size_limit_without_consuming_data() {
        for prefix in [b"GET / HTTP/1.1\r\nHost: ".to_vec(), vec![b'A'; MAX_PREFIX]] {
            let (mut server, mut client) = socket_pair();
            client.write_all(&prefix).unwrap();
            let start = Instant::now();
            assert_eq!(peek_name(&server), None);
            assert!(start.elapsed() < Duration::from_secs(1));
            let mut remaining = vec![0; prefix.len()];
            server.read_exact(&mut remaining).unwrap();
            assert_eq!(remaining, prefix);
        }
    }
}
