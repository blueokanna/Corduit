//! HTTP/3 setup and static QPACK for tunnels and DNS.
mod dns;
pub(crate) use dns::dns_post;
mod session;
use crate::engine::error::{Error, Result};
use crate::protocol::quic::{ClientConnection, QuicSendStream};
use courierust::courierust_h3::qpack::{
    DynamicTable, decode_field_line, encode_field_line, encode_field_section_prefix,
};
use courierust::courierust_hpack::huffman::HuffmanDecoder;
use courierust::courierust_quic::varint;
pub(super) use session::{Incoming, Session, frame, number};
#[cfg(test)]
pub(super) use session::{MAX_CONTROL, Settings};
use std::time::Instant;

pub(super) const MAX_FIELDS: usize = 65536;

pub(super) fn valid_connect_field(name: &str, value: &[u8]) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
        && !value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
        && !matches!(value.first(), Some(b' ' | b'\t'))
        && !matches!(value.last(), Some(b' ' | b'\t'))
        && !matches!(
            name,
            "connection"
                | "proxy-connection"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "keep-alive"
                | "te"
        )
}

/// Responses have one pseudo-header. A malformed response is a protocol
/// error even when the first field looks like a denial.
pub(super) fn response_status(fields: &[(String, Vec<u8>)]) -> Result<u16> {
    let invalid = || Error::protocol("Invalid HTTP/3 response status");
    let ((name, value), rest) = fields.split_first().ok_or_else(invalid)?;
    if name != ":status"
        || value.len() != 3
        || !value.iter().all(u8::is_ascii_digit)
        || rest.iter().any(|(name, _)| name.starts_with(':'))
    {
        return Err(invalid());
    }
    let status = value
        .iter()
        .fold(0u16, |n, &b| n * 10 + u16::from(b - b'0'));
    if !(100..600).contains(&status) || status == 101 {
        return Err(invalid());
    }
    Ok(status)
}

/// The caller keeps all three critical streams open for the connection lifetime.
pub(super) fn setup(
    connection: &ClientConnection,
    settings: &[u8],
    deadline: Instant,
) -> Result<Vec<QuicSendStream>> {
    let mut streams = Vec::with_capacity(3);
    for kind in [0, 2, 3] {
        let mut stream = connection
            .open_uni_until(Some(deadline))
            .map_err(|e| Error::network(format!("HTTP/3 setup stream: {e}")))?;
        let mut bytes = vec![kind];
        if kind == 0 {
            bytes.push(4);
            bytes.extend(varint::encode(settings.len() as u64));
            bytes.extend_from_slice(settings);
        }
        stream.send_control(&bytes, deadline)?;
        streams.push(stream);
    }
    Ok(streams)
}

pub(super) fn encode_fields(fields: &[(&str, impl AsRef<[u8]>)]) -> Vec<u8> {
    encode_sensitive(fields, |_| false)
}

pub(super) fn encode_sensitive(
    fields: &[(&str, impl AsRef<[u8]>)],
    sensitive: impl Fn(&str) -> bool,
) -> Vec<u8> {
    let table = DynamicTable::new(0);
    let mut out = Vec::with_capacity(128);
    encode_field_section_prefix(0, 0, 0, &mut out);
    for (name, value) in fields {
        let start = out.len();
        encode_field_line(name, value.as_ref(), &table, 0, &mut out);
        if out[start] & 0x80 == 0
            && (matches!(*name, "proxy-authorization" | "hysteria-auth") || sensitive(name))
        {
            // Both use literal values. N is bit 5 with a name reference,
            // bit 4 with a literal name (RFC 9204 sections 4.5.4 and 4.5.6).
            out[start] |= if out[start] & 0x40 != 0 { 0x20 } else { 0x10 };
        }
    }
    out
}

pub(super) fn decode_fields(block: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    // A zero-capacity decoder has no insertions. Reject dynamic references
    // before decoding any field or computing a relative index.
    if !block.starts_with(&[0, 0]) {
        return Err(Error::protocol("Unsupported QPACK field section prefix"));
    }
    let table = DynamicTable::new(0);
    let huff = HuffmanDecoder::new();
    let mut pos = 2;
    let mut budget = MAX_FIELDS;
    let mut fields = Vec::new();
    while pos < block.len() {
        let line = decode_field_line(block, &mut pos, &table, 0, &huff)
            .map_err(|e| Error::protocol(format!("QPACK field: {e}")))?;
        budget = budget
            .checked_sub(32 + line.name.len() + line.value.len())
            .ok_or_else(|| Error::protocol("HTTP/3 field section too large"))?;
        fields.push((line.name, line.value));
    }
    Ok(fields)
}
