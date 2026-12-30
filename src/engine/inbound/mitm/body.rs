//! Bounded message inspection. A Surge response script is optional once
//! its byte limit is crossed. Keep the original encoding and validators in
//! that case, and resume streaming without losing already consumed bytes.
use super::{Error, HeaderMap, MAX_HEAD, MAX_STREAM_BODY, Result, forward};
use crate::engine::http_module::BODY_LIMIT;
use std::io::{BufRead, Read, Write};

mod compressed;

pub(super) enum Prepared {
    Transform(Vec<u8>),
    Original(Vec<u8>),
    /// Bytes to prepend to the untouched remainder, in its wire framing.
    Resume(Vec<u8>),
}

#[derive(Clone, Copy, PartialEq)]
enum Coding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
}

pub(super) fn identity(headers: &HeaderMap) -> bool {
    !headers.contains_key("content-encoding")
        || matches!(Coding::parse(headers), Ok(Coding::Identity))
}

impl Coding {
    fn parse(headers: &HeaderMap) -> Result<Self> {
        let invalid = || Error::protocol("Unsupported HTTP policy body");
        if headers.contains_key("content-range") || headers.get_all("content-encoding").count() > 1
        {
            return Err(invalid());
        }
        let Some(value) = headers.get("content-encoding") else {
            return Ok(Self::Identity);
        };
        match value.as_bytes().trim_ascii() {
            s if s.eq_ignore_ascii_case(b"identity") => Ok(Self::Identity),
            s if s.eq_ignore_ascii_case(b"gzip") => Ok(Self::Gzip),
            s if s.eq_ignore_ascii_case(b"deflate") => Ok(Self::Deflate),
            s if s.eq_ignore_ascii_case(b"br") => Ok(Self::Brotli),
            _ => Err(invalid()),
        }
    }

    /// Leave the original buffer intact if the decoded body is too large.
    fn decode(self, bytes: &mut Vec<u8>, limit: usize) -> Result<bool> {
        if bytes.len() > BODY_LIMIT {
            return Ok(false);
        }
        let mut plain = Vec::new();
        match self {
            Self::Identity => return Ok(bytes.len() <= limit),
            Self::Gzip => compressed::gzip(bytes, &mut plain, limit)?,
            Self::Deflate => compressed::deflate(bytes, &mut plain, limit)?,
            Self::Brotli => {
                if !compressed::brotli(bytes, &mut plain, limit)? {
                    return Ok(false);
                }
            }
        }
        if plain.len() > limit {
            return Ok(false);
        }
        *bytes = plain;
        Ok(true)
    }
}

pub(super) fn probe(
    reader: &mut impl BufRead,
    headers: &HeaderMap,
    chunked: bool,
    length: Option<u64>,
    limit: usize,
) -> Result<Prepared> {
    let limit = limit.min(BODY_LIMIT);
    let coding = Coding::parse(headers)?;
    let wire_limit = if coding == Coding::Identity {
        limit
    } else {
        BODY_LIMIT
    } as u64;
    let mut bytes = Vec::new();
    if chunked {
        let mut line = Vec::new();
        loop {
            let size = forward::read_chunk_size(reader, &mut line, 8192)?;
            if size == 0 {
                forward::discard_chunk_trailers(reader, &mut line, MAX_HEAD)?;
                break;
            }
            let buffered = bytes.len() as u64;
            if size > MAX_STREAM_BODY - buffered {
                return Err(Error::protocol("chunked body exceeds limit"));
            }
            if size > wire_limit - buffered {
                // Reconstruct just the consumed prefix. Do not allocate the
                // next chunk or pass on an extension from the origin.
                let mut prefix = Vec::with_capacity(bytes.len() + 40);
                if buffered > 0 {
                    write!(prefix, "{buffered:x}\r\n")?;
                    prefix.extend_from_slice(&bytes);
                    prefix.extend_from_slice(b"\r\n");
                }
                write!(prefix, "{size:x}\r\n")?;
                return Ok(Prepared::Resume(prefix));
            }
            forward::copy_body(reader, &mut bytes, size)?;
            forward::read_chunk_end(reader)?;
        }
    } else if let Some(n) = length {
        if n > wire_limit {
            return Ok(Prepared::Resume(bytes));
        }
        forward::copy_body(reader, &mut bytes, n)?;
    } else {
        reader.take(wire_limit).read_to_end(&mut bytes)?;
        if bytes.len() as u64 == wire_limit && !reader.fill_buf()?.is_empty() {
            return Ok(Prepared::Resume(bytes));
        }
    }
    if coding.decode(&mut bytes, limit)? {
        Ok(Prepared::Transform(bytes))
    } else {
        Ok(Prepared::Original(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{copy_chunked_framed, copy_to_eof, policy_body};
    use super::*;
    use std::io::Cursor;

    #[test]
    fn brotli_and_deflate_require_exact_streams_and_leave_the_next_message_intact() {
        use courierust::courierust_http::{HeaderName, HeaderValue};
        // Node.js zlib.brotliCompressSync and zlib.deflateSync on 'original'.
        for (name, hex) in [
            ("Br", "1b0700f82500c2905885"),
            ("deflate", "789ccb2fca4ccfcc4bcc01000f330356"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("content-encoding"),
                HeaderValue::from_static(name),
            );
            let encoded = crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap();
            let length = encoded.len();
            let mut wire = encoded.clone();
            wire.extend_from_slice(b"next");
            for n in 0..=length + 1 {
                let mut input = wire.as_slice();
                let result = probe(&mut input, &headers, false, Some(n as u64), 8);
                assert_eq!(input, &wire[n..]);
                if n == length {
                    assert!(
                        matches!(result.unwrap(), Prepared::Transform(bytes) if bytes == b"original")
                    );
                } else {
                    assert!(result.is_err(), "{name} accepted {n} bytes");
                }
            }
            let mut chunked = format!("{length:x}\r\n").into_bytes();
            chunked.extend_from_slice(&encoded);
            chunked.extend_from_slice(b"\r\n0\r\n\r\nnext");
            let mut input = chunked.as_slice();
            assert!(
                matches!(probe(&mut input, &headers, true, None, 7).unwrap(), Prepared::Original(bytes) if bytes == encoded)
            );
            assert_eq!(input, b"next");
            headers.append(
                HeaderName::from_static("content-encoding"),
                HeaderValue::from_static("identity"),
            );
            assert!(probe(&mut encoded.as_slice(), &headers, false, None, 8).is_err());
        }
    }

    #[test]
    fn gzip_checks_all_members_and_the_trailer_at_the_limit() {
        use flate2::{Compression, write::GzEncoder};
        let member = |bytes: &[u8]| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        };
        let mut empty = member(b"");
        assert!(Coding::Gzip.decode(&mut empty, 0).unwrap());
        assert!(empty.is_empty());
        let mut wire = member(b"first");
        wire.extend(member(b"second"));
        let mut exact = wire.clone();
        assert!(Coding::Gzip.decode(&mut exact, 11).unwrap());
        assert_eq!(exact, b"firstsecond");
        for limit in [0, 5, 10] {
            let mut bytes = wire.clone();
            assert!(!Coding::Gzip.decode(&mut bytes, limit).unwrap());
            assert_eq!(bytes, wire);
        }
        let crc = wire.len() - 8;
        wire[crc] ^= 1;
        assert!(Coding::Gzip.decode(&mut wire, 11).is_err());
    }

    #[test]
    fn compressed_bodies_obey_the_exact_decoded_cap() {
        use flate2::{Compression, write::ZlibEncoder};
        for (size, hex) in [
            (BODY_LIMIT, "5bffff8f5f222c1e0b0472ef1f00"),
            (BODY_LIMIT + 1, "9b000010f825c2e2b14040f7fe01"),
        ] {
            let data = vec![b'a'; size];
            let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
            zlib.write_all(&data).unwrap();
            for (coding, mut encoded) in [
                (
                    Coding::Brotli,
                    crate::crypto::codec::hex_decode(hex.as_bytes()).unwrap(),
                ),
                (Coding::Deflate, zlib.finish().unwrap()),
            ] {
                let original = encoded.clone();
                assert_eq!(
                    coding.decode(&mut encoded, BODY_LIMIT).unwrap(),
                    size == BODY_LIMIT
                );
                assert_eq!(&encoded, if size == BODY_LIMIT { &data } else { &original });
                assert!(encoded.capacity() <= BODY_LIMIT + 1);
            }
        }
    }

    #[test]
    fn chunked_script_fallback_preserves_payload_and_validates_remaining_framing() {
        let headers = HeaderMap::new();
        let framed = b"1\r\na\r\n2\r\nbc\r\n3;test=1\r\ndef\r\n0\r\nX-Late: ignored\r\n\r\nnext";
        for limit in 1..=6 {
            let mut input = framed.as_slice();
            match probe(&mut input, &headers, true, None, limit).unwrap() {
                Prepared::Transform(bytes) => {
                    assert_eq!(limit, 6);
                    assert_eq!(bytes, b"abcdef");
                }
                Prepared::Resume(prefix) => {
                    assert!(limit < 6);
                    let mut replay = Cursor::new(prefix).chain(&mut input);
                    let mut wire = Vec::new();
                    assert_eq!(copy_chunked_framed(&mut replay, &mut wire, 6).unwrap(), 6);
                    assert!(!wire.contains(&b';') && !wire.contains(&b':'));
                    assert_eq!(
                        policy_body(&mut wire.as_slice(), &headers, true, None).unwrap(),
                        b"abcdef"
                    );
                }
                _ => panic!("unexpected encoding"),
            }
            assert_eq!(input, b"next");
        }
        for wire in ["2\r\nab\r\n2\r\ncd!!", "2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"] {
            let mut input = wire.as_bytes();
            let Prepared::Resume(prefix) = probe(&mut input, &headers, true, None, 2).unwrap()
            else {
                panic!()
            };
            let mut replay = Cursor::new(prefix).chain(input);
            let budget = if wire.ends_with("!!") { 8 } else { 3 };
            assert!(copy_chunked_framed(&mut replay, &mut Vec::new(), budget).is_err());
        }
    }

    #[test]
    fn close_delimited_oversize_streams_after_the_bounded_prefix() {
        let mut input = &b"abcdef"[..];
        let Prepared::Resume(prefix) =
            probe(&mut input, &HeaderMap::new(), false, None, 3).unwrap()
        else {
            panic!()
        };
        assert_eq!(prefix, b"abc");
        let mut wire = Vec::new();
        copy_to_eof(&mut Cursor::new(prefix).chain(input), &mut wire, 6).unwrap();
        assert_eq!(wire, b"abcdef");
    }

    #[test]
    fn optional_script_obeys_the_hard_cap_on_wire_and_decoded_data() {
        use courierust::courierust_http::{HeaderName, HeaderValue};
        use flate2::{Compression, write::GzEncoder};
        let mut headers = HeaderMap::new();
        let payload = vec![b'a'; BODY_LIMIT + 1];
        let mut fixed = payload.as_slice();
        let result = probe(
            &mut fixed,
            &headers,
            false,
            Some(payload.len() as u64),
            BODY_LIMIT,
        )
        .unwrap();
        assert!(matches!(result, Prepared::Resume(bytes) if bytes.is_empty()));
        assert_eq!(fixed.len(), payload.len());
        let mut close = payload.as_slice();
        let Prepared::Resume(prefix) =
            probe(&mut close, &headers, false, None, BODY_LIMIT).unwrap()
        else {
            panic!()
        };
        assert_eq!(prefix.len(), BODY_LIMIT);
        assert_eq!(close, b"a");
        headers.insert(
            HeaderName::from_static("content-encoding"),
            HeaderValue::from_static("gzip"),
        );
        for size in [BODY_LIMIT, BODY_LIMIT + 1] {
            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
            gz.write_all(&payload[..size]).unwrap();
            let encoded = gz.finish().unwrap();
            let result = probe(
                &mut encoded.as_slice(),
                &headers,
                false,
                Some(encoded.len() as u64),
                BODY_LIMIT,
            )
            .unwrap();
            match result {
                Prepared::Original(bytes) => {
                    assert_eq!(size, BODY_LIMIT + 1);
                    assert_eq!(bytes, encoded);
                }
                Prepared::Transform(bytes) => {
                    assert_eq!(size, BODY_LIMIT);
                    assert_eq!(bytes, payload[..size]);
                    assert!(bytes.capacity() <= BODY_LIMIT + 1);
                }
                _ => panic!("the compressed message fit in the wire budget"),
            }
        }
    }
}
