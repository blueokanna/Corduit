//! RFC 8484 POST over an already authenticated HTTP/3 connection.
use super::{
    ClientConnection, Error, Result, Session, decode_fields, encode_fields, frame, response_status,
    valid_connect_field, varint,
};
use crate::common::stream::handshake::left;
use courierust::courierust_http::{HeaderMap, HeaderName, HeaderValue};
use std::sync::Arc;
use std::time::Instant;

const MIME: &str = "application/dns-message";
const MAX_BODY: usize = u16::MAX as usize;

fn invalid() -> Error {
    Error::protocol("Invalid DNS over HTTP/3 response")
}

fn response(block: &[u8]) -> Result<Option<(HeaderMap, Option<usize>)>> {
    let fields = decode_fields(block)?;
    let status = response_status(&fields)?;
    let mut headers = HeaderMap::new();
    let mut size = None;
    for (name, value) in fields.into_iter().skip(1) {
        if name == "content-length" {
            if status < 200
                || size.is_some()
                || value.is_empty()
                || !value.iter().all(u8::is_ascii_digit)
            {
                return Err(invalid());
            }
            let n = std::str::from_utf8(&value)
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(invalid)?;
            size = Some(usize::from(n));
        } else if !valid_connect_field(&name, &value) {
            return Err(invalid());
        }
        headers.append(
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?,
            HeaderValue::from_bytes(&value).map_err(|_| invalid())?,
        );
    }
    match status {
        100..=199 => Ok(None),
        200 => Ok(Some((headers, size))),
        _ => Err(invalid()),
    }
}

pub(crate) fn dns_post(
    connection: Arc<ClientConnection>,
    authority: &str,
    path: &str,
    query: &[u8],
    end: Instant,
) -> Result<(HeaderMap, Vec<u8>)> {
    let mut session = Session::start(connection, false, end)?;
    let length = query.len().to_string();
    let fields = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
        ("accept", MIME),
        ("content-type", MIME),
        ("content-length", &length),
    ];
    let size = fields
        .iter()
        .map(|(name, value)| 32 + name.len() + value.len())
        .sum::<usize>();
    if size as u64 > session.settings().field_limit {
        return Err(Error::protocol("DoH3 request exceeds server field limit"));
    }
    let block = encode_fields(&fields);
    let mut wire = Vec::with_capacity(block.len() + query.len() + 18);
    for (kind, payload) in [(1, block.as_slice()), (0, query)] {
        wire.push(kind);
        wire.extend(varint::encode(payload.len() as u64));
        wire.extend_from_slice(payload);
    }
    let (_, mut input, (headers, length)) = session.exchange(&wire, true, end, response)?;
    let mut body = Vec::with_capacity(length.unwrap_or(512));
    let mut frames = 0;
    loop {
        left(end)?;
        while let Some((kind, payload)) = frame(&mut input.buf, MAX_BODY as u64)? {
            frames += 1;
            if frames > 4096 {
                return Err(invalid());
            }
            match kind {
                0 if body.len() + payload.len() <= length.unwrap_or(MAX_BODY) => {
                    body.extend_from_slice(&payload)
                }
                // Refuse trailers, push promises and connection-level frames.
                0..=9 | 13 => return Err(invalid()),
                _ => {}
            }
        }
        let progress = session.control()?;
        match input.stream.try_read_buf(&mut input.buf, 4096)? {
            Some(0) => {
                if !input.buf.is_empty() || length.is_some_and(|size| body.len() != size) {
                    return Err(invalid());
                }
                return Ok((headers, body));
            }
            None if !progress => {
                session.connection.input_ready().wait(left(end)?);
            }
            _ => {}
        }
    }
}
