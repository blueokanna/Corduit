//! Xray's Tun and TunMulti carry a stream of uncompressed protobuf byte fields.
use super::authority;
use crate::engine::error::{Error, Result};
use courierust::courierust_bytes::Bytes;
use courierust::courierust_grpc::{
    CONTENT_TYPE, DEFAULT_MAX_MESSAGE_SIZE, TE_VALUE, proto, status,
};
use courierust::courierust_hpack::{HeaderField, HeaderList};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use nextjson::Map;
use std::io::{self, Read};

const FRAME_PREFIX: usize = 5;
// One tag and at most four varint bytes for the 4 MiB message limit.
const MAX_FIELD_PREFIX: usize = 1 + 4;

pub(in crate::engine::outbound) struct Grpc {
    host: String,
    path: String,
    pub multi: bool,
}

impl Grpc {
    pub(super) fn parse(options: &Map, sni: &str, inline: bool) -> Result<Self> {
        let mut service = None;
        let mut multi = None;
        let mut host = sni;
        for (key, value) in options.iter() {
            match key {
                "type" if inline => (),
                "authority" => {
                    host = value
                        .as_str()
                        .ok_or_else(|| Error::config("Invalid gRPC authority"))?
                }
                "grpc-service-name" | "serviceName" if service.is_none() => {
                    service = Some(
                        value
                            .as_str()
                            .ok_or_else(|| Error::config("Invalid gRPC service name"))?,
                    );
                }
                "multiMode" if multi.is_none() => {
                    multi = Some(
                        value
                            .as_bool()
                            .ok_or_else(|| Error::config("Invalid gRPC multiMode"))?,
                    );
                }
                "grpc-mode" if multi.is_none() => {
                    multi = Some(match value.as_str() {
                        Some("gun") => false,
                        Some("multi") => true,
                        _ => return Err(Error::config("Invalid gRPC mode")),
                    });
                }
                _ => return Err(Error::config("Unsupported or conflicting gRPC option")),
            }
        }
        let multi = multi.unwrap_or(false);
        let service = service.unwrap_or("");
        let valid = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
        if service.len() > 1024
            || !service.bytes().all(|b| valid(b) || b == b'/')
            || service.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err(Error::config("Invalid gRPC service path"));
        }
        let path = if let Some(custom) = service.strip_prefix('/') {
            if !custom.contains('/') || custom.split('/').any(str::is_empty) {
                return Err(Error::config("Expected a full gRPC method path"));
            }
            service.to_owned()
        } else {
            let method = if multi { "TunMulti" } else { "Tun" };
            format!("/{}/{method}", service.replace('/', "%2F"))
        };
        Ok(Self {
            host: authority(host)?,
            path,
            multi,
        })
    }

    pub(super) fn headers(&self) -> io::Result<HeaderList> {
        let field = |name, value| HeaderField::new(HeaderName::from_lowercase(name), value);
        Ok(vec![
            field(":method", HeaderValue::from_static("POST")),
            field(":scheme", HeaderValue::from_static("https")),
            field(":authority", HeaderValue::from_bytes(self.host.as_bytes())?),
            field(":path", HeaderValue::from_bytes(self.path.as_bytes())?),
            field("content-type", HeaderValue::from_static(CONTENT_TYPE)),
            field("te", HeaderValue::from_static(TE_VALUE)),
        ])
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid gRPC response")
}

pub(super) fn validate_headers(
    headers: &[HeaderField],
    initial: bool,
    end: bool,
) -> io::Result<()> {
    let mut content = None;
    let mut encoding = None;
    let mut http_encoding = None;
    let mut grpc_status = None;
    for field in headers {
        let slot = match field.name.as_str() {
            "content-type" => &mut content,
            "grpc-encoding" => &mut encoding,
            "content-encoding" => &mut http_encoding,
            "grpc-status" => &mut grpc_status,
            _ => continue,
        };
        let value = field.value.to_str().map_err(|_| invalid())?;
        if slot.replace(value).is_some() {
            return Err(invalid());
        }
    }
    match (initial, content) {
        (true, Some(CONTENT_TYPE | "application/grpc+proto")) | (false, None) => (),
        _ => return Err(invalid()),
    }
    for value in [encoding, http_encoding].into_iter().flatten() {
        if !initial || value != "identity" {
            return Err(invalid());
        }
    }
    if grpc_status.is_some() != end {
        return Err(invalid());
    }
    let Some(value) = grpc_status else {
        return Ok(());
    };
    if !value.bytes().all(|b| b.is_ascii_digit()) || value.len() > 1 && value.starts_with('0') {
        return Err(invalid());
    }
    let code = value.parse::<u32>().map_err(|_| invalid())?;
    if code != status::OK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            courierust::Error::grpc(code, status::name(code)),
        ));
    }
    Ok(())
}

pub(super) fn encode(data: &[u8]) -> io::Result<Bytes> {
    if data.len() > DEFAULT_MAX_MESSAGE_SIZE - MAX_FIELD_PREFIX {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // frame_message copies a complete protobuf. Reserve its prefix in the same
    // allocation so the Hunk payload is copied only once, including for TunMulti.
    let mut wire = Vec::with_capacity(FRAME_PREFIX + MAX_FIELD_PREFIX + data.len());
    wire.extend_from_slice(&[0; FRAME_PREFIX]);
    proto::encode_bytes_field(&mut wire, 1, data);
    let size = (wire.len() - FRAME_PREFIX) as u32;
    wire[1..FRAME_PREFIX].copy_from_slice(&size.to_be_bytes());
    Ok(Bytes::from(wire))
}

#[derive(Default)]
pub(super) struct Decoder {
    // Reuse the frame prefix for the field tag and length while inside a message.
    prefix: [u8; FRAME_PREFIX],
    filled: usize,
    message: usize,
    field: usize,
}

impl Decoder {
    // Track lengths instead of collecting a message. A MultiHunk can span
    // several HTTP/2 receive windows, and any read can time out mid-varint.
    pub(super) fn read(
        &mut self,
        input: &mut impl Read,
        out: &mut [u8],
        multi: bool,
    ) -> io::Result<usize> {
        for _ in 0..64 {
            if self.field > 0 {
                let limit = out.len().min(self.field);
                let n = input.read(&mut out[..limit])?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.field -= n;
                self.message -= n;
                return Ok(n);
            }
            if self.message == 0 {
                let n = input.read(&mut self.prefix[self.filled..])?;
                if n == 0 {
                    if self.filled == 0 {
                        return Ok(0);
                    }
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.filled += n;
                if self.filled < FRAME_PREFIX {
                    continue;
                }
                self.filled = 0;
                self.message = u32::from_be_bytes(self.prefix[1..].try_into().unwrap()) as usize;
                if self.prefix[0] != 0
                    || self.message > DEFAULT_MAX_MESSAGE_SIZE
                    || self.message == 1
                {
                    return Err(invalid());
                }
                continue;
            }
            input.read_exact(&mut self.prefix[self.filled..=self.filled])?;
            let byte = self.prefix[self.filled];
            self.message -= 1;
            if self.filled == 0 {
                if byte != 0x0a {
                    return Err(invalid());
                }
                self.filled = 1;
                continue;
            }
            if byte & 0x80 != 0 {
                if self.filled + 1 == MAX_FIELD_PREFIX || self.message == 0 {
                    return Err(invalid());
                }
                self.filled += 1;
                continue;
            }
            if byte == 0 && self.filled > 1 {
                return Err(invalid());
            }
            let mut length = &self.prefix[1..=self.filled];
            let field = proto::read_varint(&mut length).map_err(|_| invalid())? as usize;
            if field > self.message
                || (!multi && field != self.message)
                || self.message - field == 1
            {
                return Err(invalid());
            }
            self.filled = 0;
            self.field = field;
        }
        Err(crate::common::stream::yield_read())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hunks_match_courierust_framing_at_varint_boundaries() {
        for (size, prefix) in [
            (0, &[10, 0][..]),
            (127, &[10, 127]),
            (128, &[10, 128, 1]),
            (16384, &[10, 128, 128, 1]),
        ] {
            let payload = vec![42; size];
            let message = [prefix, &payload].concat();
            let frame = courierust::courierust_grpc::frame_message(&message, false);
            assert_eq!(encode(&payload).unwrap().as_slice(), frame);
        }
    }

    #[test]
    fn maximum_hunk_streams_before_the_remaining_payload_arrives() {
        let mut input = &[0, 0, 64, 0, 0, 10, 0xfb, 0xff, 0xff, 1, 42][..];
        let mut decoder = Decoder::default();
        let mut byte = [0];
        assert_eq!(decoder.read(&mut input, &mut byte, false).unwrap(), 1);
        assert_eq!(byte, [42]);
        assert_eq!(
            decoder
                .read(&mut input, &mut byte, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn fragmented_multihunk_streams_across_timeouts() {
        let mut wire = vec![0, 0, 0, 0, 0x86, 10, 0x80, 1];
        wire.extend(0..128);
        wire.extend([10, 1, 255]);
        let mut decoder = Decoder::default();
        let mut output = Vec::new();
        struct Timeout;
        impl Read for Timeout {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        for b in wire {
            let mut byte = [0];
            let mut reader = std::io::Cursor::new([b]).chain(Timeout);
            let result = decoder.read(&mut reader, &mut byte, true);
            match result {
                Ok(1) => output.push(byte[0]),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => (),
                other => panic!("unexpected read {other:?}"),
            }
        }
        assert_eq!(output, (0..128).chain([255]).collect::<Vec<u8>>());
    }

    #[test]
    fn empty_messages_yield_without_waiting_for_more_network_input() {
        let mut wire = vec![0; 64 * 5];
        wire.extend_from_slice(&encode(b"ok").unwrap());
        let mut input = wire.as_slice();
        let mut decoder = Decoder::default();
        let mut buf = [0; 2];
        let error = decoder.read(&mut input, &mut buf, false).unwrap_err();
        assert!(
            error
                .get_ref()
                .unwrap()
                .is::<crate::common::stream::ReadBudget>()
        );
        assert_eq!(decoder.read(&mut input, &mut buf, false).unwrap(), 2);
        assert_eq!(&buf, b"ok");
    }

    #[test]
    fn refuses_invalid_lengths_compression_and_repeated_single_fields() {
        for mut bytes in [
            &[1, 0, 0, 0, 2, 10, 0][..],
            &[2, 0, 0, 0, 0],
            &[0, 0, 64, 0, 1],
            &[0, 0, 0, 0, 1],
            &[0, 0, 0, 0, 2, 18, 0],
            &[0, 0, 0, 0, 4, 10, 0x81, 0, 42],
            &[0, 0, 0, 0, 6, 10, 0x80, 0x80, 0x80, 0x80, 0],
            &[0, 0, 0, 0, 2, 10, 1],
            &[0, 0, 0, 0, 2, 10, 128],
            &[0, 0, 0, 0, 4, 10, 0, 10, 0],
        ] {
            assert_eq!(
                Decoder::default()
                    .read(&mut bytes, &mut [0; 2], false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
