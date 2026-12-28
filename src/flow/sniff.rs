//! Inspect the first client bytes of a TCP tunnel without consuming them.

use super::ObservedProtocol;
use crate::common::domain::{is_hostname, is_local_hostname};
use courierust::courierust_h1 as h1;
use courierust::courierust_io::{BufReader, SliceReader};
use std::net::TcpStream;
use std::time::{Duration, Instant};
pub(crate) mod initial;

pub(crate) const MAX_PREFIX: usize = 16 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_millis(150);

#[derive(Default, Debug, Eq, PartialEq)]
pub(crate) struct Observation {
    pub name: Option<String>,
    pub protocol: Option<ObservedProtocol>,
    pub url: Option<String>,
    /// Bytes still in the socket through the first HTTP header terminator.
    pub http_head: Option<(usize, bool)>,
    pub alpn: WebAlpn,
}

#[derive(Default, Debug, Eq, PartialEq)]
pub(crate) struct WebAlpn {
    pub http11: bool,
    pub h2: bool,
    http10: bool,
}

/// Leave all application bytes in the socket for the ordinary TCP relay.
pub(crate) fn peek(stream: &TcpStream) -> Option<Observation> {
    let previous = stream.read_timeout().ok()?;
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    let name = probe_stream(stream);
    let _ = stream.set_read_timeout(previous);
    name
}

fn probe_stream(stream: &TcpStream) -> Option<Observation> {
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
            if let Some(observation) = inspect(&buffer[..available]) {
                return Some(observation);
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
    match inspect_prefix(prefix, false) {
        Some(info) => Probe::Done(info.name),
        None => Probe::NeedMore,
    }
}

fn inspect(prefix: &[u8]) -> Option<Observation> {
    inspect_prefix(prefix, true)
}

fn inspect_prefix(prefix: &[u8], capture_url: bool) -> Option<Observation> {
    let prefix = &prefix[..prefix.len().min(MAX_PREFIX)];
    let mut protocol = None;
    let mut observation = Observation::default();
    let result = match prefix.first() {
        Some(22) => tls_name(prefix, &mut observation),
        Some(byte) if byte.is_ascii_alphabetic() => http_name(
            prefix,
            &mut protocol,
            capture_url.then_some(&mut observation),
        ),
        Some(_) => Probe::Done(None),
        None => Probe::NeedMore,
    };
    match result {
        Probe::Done(name) => Some(Observation {
            name: name.filter(|name| !is_local_hostname(name)),
            protocol: protocol.or(observation.protocol),
            ..observation
        }),
        Probe::NeedMore if prefix.len() == MAX_PREFIX => Some(Observation::default()),
        Probe::NeedMore => None,
    }
}

fn http_name(
    prefix: &[u8],
    protocol: &mut Option<ObservedProtocol>,
    observation: Option<&mut Observation>,
) -> Probe {
    let Some(line_end) = prefix.iter().position(|&byte| byte == b'\n') else {
        return if prefix.iter().any(|&byte| byte < b' ' && byte != b'\r') {
            Probe::Done(None)
        } else {
            Probe::NeedMore
        };
    };
    if !prefix[..=line_end].ends_with(b"\r\n") {
        return Probe::Done(None);
    }
    let Ok(request) = h1::parse_request_line(&prefix[..=line_end]) else {
        return Probe::Done(None);
    };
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
    let Some((host, port)) = host
        .to_str()
        .ok()
        .and_then(|s| crate::common::http::authority(s.trim_matches([' ', '\t']), Some(80)))
    else {
        return Probe::Done(None);
    };
    let name = hostname(host.as_bytes());
    if name.is_none() && host.parse::<std::net::IpAddr>().is_err() {
        return Probe::Done(None);
    }
    *protocol = Some(ObservedProtocol::Http);
    // A Host header on a proxy request may describe a different authority.
    // The same origin-form check must protect stale Fake-IP recovery, which
    // does not allocate a URL, and the ordinary socket observer.
    let target = request.target.as_str();
    if !target.starts_with('/') || target.contains(['#', '\\']) || prefix.starts_with(b"CONNECT ") {
        return Probe::Done(None);
    }
    if let Some(observation) = observation {
        observation.url = crate::common::http::routing_url(
            false,
            name.as_deref().unwrap_or(host),
            port,
            request.target.as_str(),
        );
        if observation.url.is_some() {
            observation.http_head = Some((end + 4, prefix.starts_with(b"HEAD ")));
        }
    }
    Probe::Done(name)
}

fn tls_name(mut records: &[u8], observation: &mut Observation) -> Probe {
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
                let Some((name, alpn)) = client_hello(body) else {
                    return Probe::Done(None);
                };
                if alpn.http11 || alpn.h2 || alpn.http10 {
                    observation.protocol = Some(ObservedProtocol::Https);
                    observation.alpn = alpn;
                }
                return Probe::Done(name);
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

fn client_hello(mut hello: &[u8]) -> Option<(Option<String>, WebAlpn)> {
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
    let mut web = None;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut extension = vector(&mut extensions, 2)?;
        if kind == [0, 16] {
            let mut protocols = vector(&mut extension, 2)?;
            if web.is_some() || !extension.is_empty() || protocols.is_empty() {
                return None;
            }
            let mut http = WebAlpn::default();
            while !protocols.is_empty() {
                let id = vector(&mut protocols, 1)?;
                if id.is_empty() {
                    return None;
                }
                match id {
                    b"h2" => http.h2 = true,
                    b"http/1.1" => http.http11 = true,
                    b"http/1.0" => http.http10 = true,
                    _ => (),
                }
            }
            web = Some(http);
            continue;
        }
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
    // Without ALPN a TLS ClientHello alone cannot identify HTTP.
    Some((name, web.unwrap_or_default()))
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
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    pub(crate) fn tls_record(body: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(body);
        record
    }

    pub(crate) fn client_hello(name: &[u8]) -> Vec<u8> {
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
    fn tls_protocol_requires_valid_web_alpn_and_is_independent_of_sni() {
        let original = client_hello(b"edge.example");
        assert_eq!(inspect(&tls_record(&original)).unwrap().protocol, None);
        for (ids, expected) in [
            (b"\x02h2".as_slice(), Some(ObservedProtocol::Https)),
            (b"\x02h2\x08http/1.1", Some(ObservedProtocol::Https)),
            (b"\x08http/1.0", Some(ObservedProtocol::Https)),
            (b"\x03dot\x08http/1.1", Some(ObservedProtocol::Https)),
            (b"\x03dot", None),
            (b"\x03h2", None),
        ] {
            let mut hello = original.clone();
            hello.extend([0, 16, 0, (ids.len() + 2) as u8, 0, ids.len() as u8]);
            hello.extend(ids);
            hello[3] = (hello.len() - 4) as u8;
            hello[46] = (hello.len() - 47) as u8;
            let mut records = tls_record(&hello[..12]);
            records.extend(tls_record(&hello[12..]));
            let info = inspect(&records).unwrap();
            assert_eq!(info.protocol, expected);
            assert_eq!(info.alpn.h2, ids.starts_with(b"\x02h2"));
            assert_eq!(info.alpn.http11, ids.ends_with(b"\x08http/1.1"));
            if ids != b"\x03h2" {
                assert_eq!(info.name.as_deref(), Some("edge.example"));
            }
        }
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
            b"GET http://other.test/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"CONNECT other.test:443 HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET /a#b HTTP/1.1\r\nHost: a.example\r\n\r\n",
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
        // Let the test control the interval between fragments without Nagle's delay.
        client.set_nodelay(true).unwrap();
        let first = b"POST / HTTP/1.1\r\nHost: app.ex";
        let last = b"ample\r\nContent-Length: 4\r\n\r\nbody";
        client.write_all(first).unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            client.write_all(last).unwrap();
        });
        let info = peek(&server).unwrap();
        assert_eq!(info.name.as_deref(), Some("app.example"));
        assert_eq!(info.protocol, Some(ObservedProtocol::Http));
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
        assert_eq!(peek(&reader).unwrap().name.as_deref(), Some("site.example"));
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
            assert_eq!(peek(&server).unwrap_or_default(), Observation::default());
            assert!(start.elapsed() < Duration::from_secs(1));
            let mut remaining = vec![0; prefix.len()];
            server.read_exact(&mut remaining).unwrap();
            assert_eq!(remaining, prefix);
        }
    }
}
