//! One DNS exchange per selected tunnel. Keep TLS sessions local to an
//! endpoint and apply the same absolute deadline below every record read.
use super::{BoxStream, Upstream, UpstreamProtocol};
use crate::common::roots::TlsCache;
use crate::common::stream::handshake::{Handshake, left};
use courierust::courierust_error::Error;
use courierust::courierust_h1 as h1;
use courierust::courierust_http::HeaderMap;
use courierust::courierust_io::{BufReader, Read, Write};
use courierust::courierust_tls::{ClientConfig, RootStore, TlsConnector, TlsVersion};
use recurse_x::Message;
use std::cell::RefCell;
use std::io;
use std::sync::Arc;
use std::time::Instant;

pub(super) struct Endpoint {
    pub server: Upstream,
    post: Option<String>,
    tls: TlsCache<Arc<TlsConnector>>,
}

impl Endpoint {
    pub(super) fn new(server: &Upstream) -> Self {
        let post = (server.protocol() == UpstreamProtocol::Https).then(|| {
            let (authority, path) = post_target(server);
            format!("POST {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: ")
        });
        Self {
            server: server.clone(),
            post,
            tls: TlsCache::new(),
        }
    }

    pub(super) fn exchange(
        &self,
        mut stream: BoxStream,
        query: &[u8],
        end: Instant,
        roots: &RootStore,
    ) -> io::Result<Message> {
        if !matches!(
            self.server.protocol(),
            UpstreamProtocol::Tcp | UpstreamProtocol::Tls | UpstreamProtocol::Https
        ) {
            return Err(invalid());
        }
        let size = u16::try_from(query.len()).map_err(|_| invalid())?;
        left(end)?;
        let wire = Wire(RefCell::new(Handshake {
            io: &mut *stream,
            end,
        }));
        let reply = if let Some(name) = self.server.tls_name() {
            let connector = self.tls.current(|now| {
                let alpn = if self.post.is_some() {
                    b"http/1.1".as_slice()
                } else {
                    b"dot"
                };
                Arc::new(TlsConnector::new(ClientConfig {
                    roots: roots.clone(),
                    verify: true,
                    alpn: vec![alpn.to_vec()],
                    now,
                    min_version: TlsVersion::Tls12,
                    max_version: TlsVersion::Tls13,
                    identity: None,
                    profile: None,
                }))
            });
            let tls = connector
                .connect(name, &wire, &wire)
                .map_err(|_| io::Error::other("DNS TLS handshake failed"))?;
            match &self.post {
                Some(head) => post(tls, head, query, size)?,
                None => framed(tls, query, size)?,
            }
        } else {
            framed(&wire, query, size)?
        };
        left(end)?;
        Ok(reply)
    }
}

struct Wire<'a>(RefCell<Handshake<'a>>);

impl Read for &Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        io::Read::read(&mut *self.0.borrow_mut(), buf).map_err(Into::into)
    }
}

impl Write for &Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        io::Write::write(&mut *self.0.borrow_mut(), buf).map_err(Into::into)
    }

    fn flush(&mut self) -> Result<(), Error> {
        io::Write::flush(&mut *self.0.borrow_mut()).map_err(Into::into)
    }
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNS exchange")
}

fn framed(mut io: impl Read + Write, query: &[u8], size: u16) -> io::Result<Message> {
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(query);
    io.write_all(&frame)
        .and_then(|_| io.flush())
        .map_err(io::Error::other)?;
    let mut input = BufReader::new(io, 2048);
    let n = input.read_u16().map_err(io::Error::other)?;
    if n < 12 {
        return Err(invalid());
    }
    Message::parse(&input.read_exact(usize::from(n)).map_err(io::Error::other)?)
        .map_err(io::Error::other)
}

fn seconds(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(u32::MAX))
}

pub(super) fn post_target(server: &Upstream) -> (String, &str) {
    let path = server
        .path()
        .filter(|path| *path != "/")
        .unwrap_or("/dns-query");
    let host = server
        .tls_name()
        .expect("HTTPS upstream has a TLS identity");
    let mut authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if server.port() != 443 {
        authority.push(':');
        authority.push_str(&server.port().to_string());
    }
    (authority, path)
}

fn post(mut io: impl Read + Write, head: &str, query: &[u8], size: u16) -> io::Result<Message> {
    let mut request = Vec::with_capacity(head.len() + 9 + query.len());
    request.extend_from_slice(head.as_bytes());
    request.extend_from_slice(size.to_string().as_bytes());
    request.extend_from_slice(b"\r\n\r\n");
    request.extend_from_slice(query);
    io.write_all(&request)
        .and_then(|_| io.flush())
        .map_err(io::Error::other)?;
    let mut reader = BufReader::new(io, 4096);
    let line = reader.read_until(b'\n', 8192).map_err(io::Error::other)?;
    let (status, _) = h1::parse_status_line(line.strip_suffix(b"\r\n").ok_or_else(invalid)?)
        .map_err(io::Error::other)?;
    let headers = h1::read_headers(&mut reader).map_err(io::Error::other)?;
    if status.as_u16() != 200 {
        return Err(invalid());
    }
    let limit = u16::MAX as usize;
    let body = match h1::body_length(&headers, None, Some(status)).map_err(io::Error::other)? {
        h1::BodyLen::Length(len) => h1::read_body_fixed(&mut reader, len, limit),
        h1::BodyLen::Chunked => h1::read_body_chunked(&mut reader, limit),
        h1::BodyLen::None => return Err(invalid()),
    }
    .map_err(io::Error::other)?;
    http_reply(&headers, &body)
}

pub(super) fn http_reply(headers: &HeaderMap, body: &[u8]) -> io::Result<Message> {
    if headers.get_all("content-type").count() != 1
        || !headers.get("content-type").is_some_and(|mime| {
            mime.as_bytes()
                .eq_ignore_ascii_case(b"application/dns-message")
        })
        || headers.contains_key("content-encoding")
    {
        return Err(invalid());
    }
    let mut reply = Message::parse(body).map_err(io::Error::other)?;
    // RFC 8484 §5.1. An intermediary may have served an older DNS message.
    // Never extend its lifetime or reuse a response requiring revalidation.
    let mut age = 0;
    for field in headers.get_all("age") {
        age = age.max(field.to_str().ok().and_then(seconds).unwrap_or(u32::MAX));
    }
    let mut limit = if headers.contains_key("expires") {
        0
    } else {
        u32::MAX
    };
    for field in headers.get_all("cache-control") {
        for directive in field.to_str().unwrap_or_default().split(',').map(str::trim) {
            if let Some((key, value)) = directive.split_once('=')
                && key.trim().eq_ignore_ascii_case("max-age")
            {
                limit = limit.min(seconds(value.trim()).unwrap_or(0));
            } else if !directive.eq_ignore_ascii_case("public")
                && !directive.eq_ignore_ascii_case("must-revalidate")
            {
                limit = 0;
            }
        }
    }
    for record in reply
        .answers
        .iter_mut()
        .chain(&mut reply.authorities)
        .chain(&mut reply.additionals)
    {
        record.ttl = record.ttl.min(limit).saturating_sub(age);
    }
    Ok(reply)
}
