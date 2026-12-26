//! HTTP/2 inside an authenticated CONNECT. The outer connection owns the
//! authority. Each complete request gets a fresh policy snapshot and route.
use super::{forward, plain::Buffered, *};
use crate::engine::inbound::http::{
    PROXY_MAX_BODY, error_response,
    h2::{Budget, Incoming, Payload},
};
use courierust::{
    courierust_body::Body,
    courierust_h2::{
        connection::{Config, Connection, Event},
        settings::Settings,
    },
    courierust_hpack::{HeaderField, HeaderList},
    courierust_http::Response,
};
use std::{
    cell::{Cell, RefCell},
    io,
};

pub(super) fn handle(
    ctx: &MitmContext<'_>,
    req: Incoming,
    budget: &mut Budget,
    cancel: &CancellationToken,
) -> Option<Response<Body>> {
    exchange(ctx, req, budget, cancel).unwrap_or_else(|_| {
        Some(error_response(
            StatusCode::BAD_GATEWAY,
            "Inspected HTTP/2 exchange failed",
        ))
    })
}

fn exchange(
    ctx: &MitmContext<'_>,
    incoming: Incoming,
    budget: &mut Budget,
    cancel: &CancellationToken,
) -> Result<Option<Response<Body>>> {
    let Incoming {
        request: mut req,
        content_digest,
    } = incoming;
    let path = req.uri.as_str();
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
        || !path.bytes().all(|c| c.is_ascii_graphic())
        || req.method == Method::CONNECT
        || !matches_authority(&req.headers, &ctx.host, ctx.port, 443)
    {
        return Ok(Some(error_response(
            StatusCode::BAD_REQUEST,
            "Invalid inspected origin",
        )));
    }
    let Some(mut policy) = Buffered::https(ctx, &req.method, path, &req.headers) else {
        return Ok(Some(error_response(
            StatusCode::FORBIDDEN,
            "HTTP/2 binding removed",
        )));
    };
    // Verify the transmitted representation before any transform or origin
    // dial. A policy which decodes or replaces an upload cannot preserve a
    // client-supplied digest. Never manufacture a new assertion on its behalf.
    if let Some(value) = &content_digest
        && (!policy.preserves_upload()
            || !valid_content_digest(value, req.body.as_bytes().unwrap_or_default()))
    {
        return Ok(Some(error_response(
            StatusCode::BAD_REQUEST,
            "Invalid or incompatible Content-Digest trailer",
        )));
    }
    if let Some(reply) = policy.request(&mut req.headers, &mut req.body)? {
        return Ok(Some(reply));
    }
    if !budget.resize(req.body.as_bytes().map_or(0, <[u8]>::len)) {
        return Err(Error::protocol(
            "Inspected upload exceeds the connection budget",
        ));
    }
    let path = policy.path();
    let url = forward::routing_url(true, &ctx.host, ctx.port, path)
        .ok_or_else(|| Error::protocol("Invalid HTTP/2 URL"))?;
    let decision = ctx.route(forward::http_context(
        req.method.as_str(),
        Some(&url),
        &req.headers,
    ));
    if decision.reject_drop {
        return Ok(None);
    }
    let head = req.method == Method::HEAD;
    let mut upstream = match ctx.open_upstream(decision, Some(cancel)) {
        Ok(Some(conn)) => conn,
        Ok(None) => return Ok(Some(forward::tiny_gif(head))),
        Err(Error::Routing { .. }) => {
            return Ok(Some(error_response(
                StatusCode::FORBIDDEN,
                "Rejected by policy",
            )));
        }
        Err(e) => return Err(e),
    };
    let limit = |length| policy.response_limit(PROXY_MAX_BODY, length);
    let response = if upstream.h2 {
        let length = req.body.as_bytes().map_or(0, <[u8]>::len);
        roundtrip(
            &mut *upstream.io,
            request_fields(
                &req.method,
                path,
                &req.headers,
                length,
                content_digest.is_some(),
            )?,
            head,
            req.body,
            content_digest,
            limit,
            budget,
        )?
    } else {
        // Choose the codec before sending any request bytes. Never replay a
        // failed POST over a second transport.
        let bytes = req.body.as_bytes().unwrap_or_default();
        let framing = if content_digest.is_some() {
            forward::StreamRequestFraming::Chunked {
                content_digest: true,
            }
        } else if bytes.is_empty() {
            forward::StreamRequestFraming::None {
                had_content_length: req.headers.contains_key("content-length"),
            }
        } else {
            forward::StreamRequestFraming::Length(bytes.len() as u64)
        };
        let fields = forward::build_streaming_request_head(
            &req.method,
            path,
            &req.headers,
            &ctx.host,
            ctx.port,
            framing,
        );
        if fields.len() > MAX_HEAD {
            return Err(Error::protocol("Inspected request headers exceed limit"));
        }
        upstream.write_all(&fields)?;
        if let Some(digest) = content_digest {
            if !bytes.is_empty() {
                write!(upstream, "{:x}\r\n", bytes.len())?;
                upstream.write_all(bytes)?;
                upstream.write_all(b"\r\n")?;
            }
            upstream.write_all(b"0\r\nContent-Digest: ")?;
            upstream.write_all(digest.as_bytes())?;
            upstream.write_all(b"\r\n\r\n")?;
        } else {
            upstream.write_all(bytes)?;
        }
        drop(req.body);
        budget.resize(0);
        upstream.flush()?;
        if let Ok(app) = upstream.app.lock() {
            SyncStream::shutdown(&*app, Shutdown::Write)?;
        }
        forward::read_buffered_response(&mut upstream, head, limit, |n| budget.resize(n), true)?
    };
    drop(upstream);
    // Both origin codecs have now removed transfer framing. Check the encoded
    // representation before any decoder or response script can consume it.
    if let Some(value) = response
        .trailers
        .as_ref()
        .and_then(|t| t.get("content-digest"))
        && (forward::bodyless_response(head, response.status)
            || response.headers.contains_key("content-digest")
            || !valid_content_digest(value, response.body.as_bytes().unwrap_or_default()))
    {
        return Err(Error::protocol("Invalid origin Content-Digest trailer"));
    }
    policy.response(response).map(Some)
}

// RFC 9530 dictionary with one or both mandatory-to-implement algorithms.
// Match the canonical encoding so only validated ASCII can reach HTTP/1.1.
fn valid_content_digest(field: &HeaderValue, bytes: &[u8]) -> bool {
    use courierust::courierust_crypto::base64;
    use ring::digest::{SHA256, SHA512, digest};

    if field.as_bytes().len() > 256 {
        return false;
    }
    let Ok(value) = field.to_str() else {
        return false;
    };
    let mut seen = [false; 2];
    for item in value.split(',') {
        let Some((key, encoded)) = item.trim_matches([' ', '\t']).split_once("=:") else {
            return false;
        };
        let (i, algorithm) = match key {
            "sha-256" => (0, &SHA256),
            "sha-512" => (1, &SHA512),
            _ => return false,
        };
        if seen[i]
            || !encoded.ends_with(':')
            || encoded.len() != algorithm.output_len().div_ceil(3) * 4 + 1
        {
            return false;
        }
        seen[i] = true;
        if encoded[..encoded.len() - 1] != base64::encode(digest(algorithm, bytes).as_ref()) {
            return false;
        }
    }
    true
}

// The client codec drives reads and writes synchronously on the same thread.
struct Wire<'a> {
    io: RefCell<&'a mut dyn OriginIo>,
    wrote: Cell<bool>,
}

impl CRead for &Wire<'_> {
    fn read(&mut self, dst: &mut [u8]) -> std::result::Result<usize, CError> {
        self.io.borrow_mut().read(dst)
    }
}

impl CWrite for &Wire<'_> {
    fn write(&mut self, src: &[u8]) -> std::result::Result<usize, CError> {
        let n = self.io.borrow_mut().write(src)?;
        self.wrote.set(n > 0);
        Ok(n)
    }

    fn flush(&mut self) -> std::result::Result<(), CError> {
        self.io.borrow_mut().flush()
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid HTTP/2 origin response")
}

fn request_fields(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    length: usize,
    content_digest: bool,
) -> io::Result<HeaderList> {
    let host = headers.get("host").ok_or_else(invalid)?;
    let mut fields = vec![
        HeaderField::new(
            HeaderName::from_lowercase(":method"),
            HeaderValue::from_bytes(method.as_str().as_bytes())?,
        ),
        HeaderField::new(
            HeaderName::from_lowercase(":scheme"),
            HeaderValue::from_static("https"),
        ),
        HeaderField::new(HeaderName::from_lowercase(":authority"), host.clone()),
        HeaderField::new_never_indexed(
            HeaderName::from_lowercase(":path"),
            HeaderValue::from_bytes(path.as_bytes())?,
        ),
    ];
    for (name, value) in headers.iter() {
        match name.as_str() {
            "host" | "content-length" | "expect" => continue,
            "te" if value.as_bytes().eq_ignore_ascii_case(b"trailers") => (),
            key if forward::is_hop_by_hop(key) || name.is_pseudo() => continue,
            _ => (),
        }
        fields.push(HeaderField::new_never_indexed(name.clone(), value.clone()));
    }
    // Some HTTP/2 servers only expose announced trailers to their handler.
    // Rebuild the declaration from the verified trailer, ignoring any list
    // supplied by the client or a header rewrite.
    if content_digest {
        fields.push(HeaderField::new(
            HeaderName::from_static("trailer"),
            HeaderValue::from_static("content-digest"),
        ));
    }
    if length > 0 || headers.contains_key("content-length") {
        fields.push(HeaderField::new(
            HeaderName::from_static("content-length"),
            HeaderValue::from_bytes(length.to_string().as_bytes())?,
        ));
    }
    if fields
        .iter()
        .map(|f| f.name.as_str().len() + f.value.as_bytes().len() + 32)
        .sum::<usize>()
        > MAX_HEAD
    {
        return Err(invalid());
    }
    Ok(fields)
}

fn roundtrip(
    io: &mut dyn OriginIo,
    fields: HeaderList,
    head: bool,
    body: Body,
    content_digest: Option<HeaderValue>,
    limit: impl Fn(Option<u64>) -> usize,
    budget: &mut Budget,
) -> io::Result<Response<Body>> {
    let data = match body {
        Body::Bytes(bytes) => bytes,
        Body::Empty => Default::default(),
        _ => return Err(invalid()),
    };
    let mut upload = data.len();
    let wire = Wire {
        io: RefCell::new(io),
        wrote: Cell::new(false),
    };
    let mut conn = Connection::new(
        &wire,
        &wire,
        Config {
            local_settings: Settings {
                enable_push: 0,
                max_header_list_size: MAX_HEAD as u32,
                ..Default::default()
            },
            max_send_buffer: data.len().max(1),
            ..Default::default()
        },
    );
    // The codec queues its initial SETTINGS on the first flush. No HEADERS
    // frame may precede it, even when the entire upload is already available.
    conn.flush()?;
    let id = conn.open_request(Default::default())?;
    conn.send_headers(id, &fields, data.is_empty() && content_digest.is_none())?;
    if !data.is_empty() {
        conn.send_data(id, data, content_digest.is_none())?;
    }
    if let Some(value) = content_digest {
        conn.send_trailers(
            id,
            &vec![HeaderField::new_never_indexed(
                HeaderName::from_static("content-digest"),
                value,
            )],
        )?;
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut interim = 0;
    let mut response = None;
    let mut bytes = Payload::default();
    let mut remaining = 0;
    let mut done = false;
    while !done {
        if conn.is_closed() || Instant::now() >= deadline {
            return Err(invalid());
        }
        loop {
            wire.wrote.set(false);
            conn.flush()?;
            if !wire.wrote.get() || conn.is_idle() {
                break;
            }
        }
        // An origin can start responding before it grants the last upload
        // credit. Keep the queued request charged until the codec drains it.
        if upload != 0 && conn.is_idle() {
            upload = 0;
            budget.resize(bytes.len());
        }
        conn.poll()?;
        // Drain errors queued alongside END_STREAM before accepting a body.
        while let Some(event) = conn.next_event() {
            match event {
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } if stream_id == id && response.is_none() => {
                    let mut status = None;
                    let mut map = HeaderMap::new();
                    for field in headers {
                        match field.name.as_str() {
                            ":status" if status.is_none() => {
                                let raw = field.value.to_str().map_err(|_| invalid())?;
                                if raw.len() != 3 || !raw.bytes().all(|b| b.is_ascii_digit()) {
                                    return Err(invalid());
                                }
                                let code = raw.parse().map_err(|_| invalid())?;
                                if !(100..=599).contains(&code) {
                                    return Err(invalid());
                                }
                                status = Some(StatusCode::from_u16(code));
                            }
                            _ if field.name.is_pseudo() => return Err(invalid()),
                            key if forward::is_hop_by_hop(key) => (),
                            _ => {
                                map.append(field.name, field.value);
                            }
                        }
                    }
                    let status = status.ok_or_else(invalid)?;
                    if status.is_informational() {
                        if end_stream || interim == 8 || status == StatusCode::SWITCHING_PROTOCOLS {
                            return Err(invalid());
                        }
                        interim += 1;
                        continue;
                    }
                    let length = forward::content_length(&mut map)?;
                    if forward::bodyless_response(head, status) {
                        let advertised = forward::bodyless_length(status, length);
                        if advertised != length {
                            if let Some(n) = advertised {
                                map.insert(
                                    HeaderName::from_static("content-length"),
                                    HeaderValue::from_bytes(n.to_string().as_bytes())?,
                                );
                            } else {
                                map.remove("content-length");
                            }
                        }
                    } else {
                        remaining = limit(length.filter(|_| body::identity(&map)));
                        if length.is_some_and(|n| n > remaining as u64) {
                            return Err(invalid());
                        }
                    }
                    let mut out = Response::with_status(status);
                    out.version = Version::HTTP_2;
                    out.headers = map;
                    response = Some(out);
                    done = end_stream;
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } if stream_id == id && response.is_some() => {
                    remaining = remaining.checked_sub(data.len()).ok_or_else(invalid)?;
                    if !budget.resize(upload + bytes.len() + data.len()) {
                        return Err(invalid());
                    }
                    bytes.append(data);
                    done = end_stream;
                }
                Event::Trailers { stream_id, headers } if stream_id == id => {
                    let reply = response.as_mut().ok_or_else(invalid)?;
                    if !headers.is_empty() && forward::bodyless_response(head, reply.status) {
                        return Err(invalid());
                    }
                    let mut trailers = HeaderMap::new();
                    for field in headers {
                        // Keep terminal metadata separate from headers. Late
                        // framing, credentials and routing fields never cross.
                        if matches!(
                            field.name.as_str(),
                            "grpc-status"
                                | "grpc-message"
                                | "grpc-status-details-bin"
                                | "content-digest"
                        ) {
                            if trailers.contains_key(field.name.as_str()) {
                                return Err(invalid());
                            }
                            trailers.insert(field.name, field.value);
                        }
                    }
                    if !trailers.is_empty() {
                        reply.trailers = Some(trailers);
                    }
                    done = true;
                }
                Event::PeerSettings(_)
                | Event::Ping { .. }
                | Event::PriorityUpdate { .. }
                | Event::StreamClosed { .. } => (),
                Event::GoAway { last_stream_id, .. } if last_stream_id >= id => (),
                _ => return Err(invalid()),
            }
        }
    }
    let mut response = response.ok_or_else(invalid)?;
    response.body = bytes.into_body();
    Ok(response)
}

#[test]
fn digest_trailer_requires_every_member_to_match_the_wire_body() {
    let sha256 = "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:";
    let sha512 = "sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:";
    let check =
        |s: &str| valid_content_digest(&HeaderValue::from_bytes(s.as_bytes()).unwrap(), b"abc");
    assert!(check(sha256));
    assert!(check(sha512));
    assert!(check(&format!("{sha512}, {sha256}")));
    for value in [
        String::new(),
        format!("{sha256},"),
        format!("{sha256},{sha256}"),
        format!("{sha256};foo"),
        format!("{sha256}, {}", sha512.replace("knw", "knx")),
        sha256.replace("sha-256", "unknown"),
        sha256.replace('=', ""),
        sha256.replace("Fa0", "Fa1"),
        sha256.replace(":u", ":v"),
    ] {
        assert!(!check(&value), "{value}");
    }
}
