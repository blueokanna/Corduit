//! One extended CONNECT per QUIC connection. The request stream and HTTP
//! datagrams share the same reader, including during setup and shutdown.
use super::{IDLE, MAX_CAPSULE, MAX_UDP, MasqueOutbound, Received, capsule, datagram, remaining};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::h3;
use crate::protocol::quic::{
    ClientConfig, ClientConnection, QuicClient, QuicError, QuicRecvStream, QuicSendStream,
};
use bytes::{Buf, Bytes, BytesMut};
use courierust::courierust_quic::varint;
use std::sync::Arc;
use std::time::Instant;

const MAX_UNI: usize = 8;
const MAX_CONTROL: u64 = 16384;
const ENABLE_CONNECT: u64 = 8;
const H3_DATAGRAM: u64 = 0x33;
const MAX_FIELD_SECTION_SIZE: u64 = 6;

fn network(error: QuicError) -> Error {
    Error::network(format!("MASQUE QUIC: {error}"))
}

fn number(input: &mut &[u8]) -> Result<u64> {
    let (value, size) =
        varint::decode(input).map_err(|_| Error::protocol("Truncated HTTP/3 integer"))?;
    *input = &input[size..];
    Ok(value)
}

fn frame(buf: &mut BytesMut, limit: u64) -> Result<Option<(u64, Bytes)>> {
    let Ok((kind, a)) = varint::decode(buf) else {
        return Ok(None);
    };
    let Ok((length, b)) = varint::decode(&buf[a..]) else {
        return Ok(None);
    };
    if length > limit {
        return Err(Error::protocol("MASQUE HTTP/3 frame exceeds limit"));
    }
    if buf.len() < a + b + length as usize {
        return Ok(None);
    }
    buf.advance(a + b);
    Ok(Some((kind, buf.split_to(length as usize).freeze())))
}

#[derive(Debug)]
struct Settings {
    datagrams: bool,
    field_limit: u64,
}

fn settings(mut payload: &[u8], transport_datagrams: bool) -> Result<Settings> {
    let mut seen = std::collections::HashSet::new();
    let mut extended = false;
    let mut datagrams = false;
    let mut field_limit = u64::MAX;
    while !payload.is_empty() {
        let id = number(&mut payload)?;
        let value = number(&mut payload)?;
        if !seen.insert(id) || matches!(id, 2..=5) || seen.len() > 128 {
            return Err(Error::protocol("Invalid MASQUE HTTP/3 SETTINGS"));
        }
        match id {
            ENABLE_CONNECT => extended = value == 1,
            H3_DATAGRAM if value > 1 || value == 1 && !transport_datagrams => {
                return Err(Error::protocol(
                    "Inconsistent MASQUE HTTP/3 DATAGRAM negotiation",
                ));
            }
            H3_DATAGRAM => datagrams = value == 1,
            MAX_FIELD_SECTION_SIZE => field_limit = value,
            _ => {}
        }
    }
    if !extended {
        return Err(Error::protocol(
            "MASQUE HTTP/3 extended CONNECT unavailable",
        ));
    }
    Ok(Settings {
        datagrams,
        field_limit,
    })
}

fn headers(proxy: &MasqueOutbound, path: &str, limit: u64) -> Result<Vec<u8>> {
    let mut fields = vec![
        (":method", b"CONNECT".to_vec()),
        (":protocol", b"connect-udp".to_vec()),
        (":scheme", b"https".to_vec()),
        (
            ":authority",
            format!("{}:{}", proxy.identity, proxy.port).into_bytes(),
        ),
        (":path", path.as_bytes().to_vec()),
        ("capsule-protocol", b"?1".to_vec()),
    ];
    if let Some(auth) = &proxy.auth {
        fields.push(("proxy-authorization", format!("Basic {auth}").into_bytes()));
    }
    let size = fields
        .iter()
        .map(|(k, v)| 32 + k.len() + v.len())
        .sum::<usize>();
    if size as u64 > limit {
        return Err(Error::protocol(
            "MASQUE HTTP/3 request exceeds peer field limit",
        ));
    }
    let block = h3::encode_fields(&fields);
    let mut request = vec![1];
    request.extend(varint::encode(block.len() as u64));
    request.extend(block);
    Ok(request)
}

/// `false` denotes an informational response. The request remains open.
fn accepted(block: &[u8]) -> Result<bool> {
    let fields = h3::decode_fields(block)?;
    let status = h3::response_status(&fields)?;
    if status >= 300 {
        return Err(super::super::http::connect_failure(
            status,
            format!("MASQUE HTTP/3 CONNECT refused with status {status}"),
        ));
    }
    let mut confirmed = false;
    for (name, value) in &fields[1..] {
        if name.is_empty()
            || !name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
            })
            || value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
            || matches!(
                name.as_str(),
                "connection"
                    | "proxy-connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "upgrade"
                    | "keep-alive"
            )
        {
            return Err(Error::protocol("Invalid MASQUE HTTP/3 response field"));
        }
        if name == "capsule-protocol" {
            if confirmed || value != b"?1" || status < 200 {
                return Err(Error::protocol("Invalid MASQUE HTTP/3 capsule-protocol"));
            }
            confirmed = true;
        }
    }
    if status >= 200 && !confirmed {
        return Err(Error::protocol("MASQUE HTTP/3 capsule-protocol missing"));
    }
    Ok(confirmed)
}

struct Incoming {
    stream: QuicRecvStream,
    kind: Option<u64>,
    buf: BytesMut,
}

impl Incoming {
    fn new(stream: QuicRecvStream) -> Self {
        Self {
            stream,
            kind: None,
            buf: BytesMut::new(),
        }
    }

    fn read(&mut self) -> Result<bool> {
        let mut bytes = [0; 4096];
        match self.stream.try_read(&mut bytes)? {
            Some(0) => Err(Error::network("MASQUE HTTP/3 stream closed")),
            Some(n) => {
                self.buf.extend_from_slice(&bytes[..n]);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

pub(super) struct Session {
    connection: Arc<ClientConnection>,
    local: Vec<QuicSendStream>,
    remote: Vec<Incoming>,
    critical: [bool; 4],
    settings: Option<Settings>,
    goaway: Option<u64>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close();
    }
}

impl Session {
    pub(super) fn connect(proxy: &MasqueOutbound, end: Instant) -> Result<Self> {
        let addr = crate::common::socket::resolve_host(&proxy.host, proxy.port, remaining(end)?)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::network("No MASQUE proxy address"))?;
        let mut config = ClientConfig::new(addr, proxy.identity.clone());
        config.handshake_timeout = remaining(end)?;
        config.idle_timeout = IDLE;
        config.max_concurrent_bidi_streams = 0;
        config.max_concurrent_uni_streams = MAX_UNI as u64;
        config.initial_max_stream_data = 128 * 1024;
        config.initial_max_data = 512 * 1024;
        #[cfg(test)]
        {
            config.fixture_root = proxy.fixture_root;
        }
        let mut session = Self {
            connection: QuicClient::new(config)
                .connect()
                .map_err(super::super::tcp::quic_setup_error)?,
            local: Vec::new(),
            remote: Vec::new(),
            critical: [false; 4],
            settings: None,
            goaway: None,
        };
        let mut local = vec![H3_DATAGRAM as u8, 1, MAX_FIELD_SECTION_SIZE as u8];
        local.extend(varint::encode(h3::MAX_FIELDS as u64));
        session.local = h3::setup(&session.connection, &local, end)?;
        while session.settings.is_none() {
            remaining(end)?;
            if !session.control()? {
                session.connection.input_ready().wait(remaining(end)?);
            }
        }
        Ok(session)
    }

    /// Peer QPACK and control streams can arrive in any order. Read at most
    /// one chunk per stream per pass so an extension cannot starve the request.
    fn control(&mut self) -> Result<bool> {
        let mut progress = false;
        for _ in 0..MAX_UNI {
            let Some(stream) = self.connection.try_accept_uni().map_err(network)? else {
                break;
            };
            if self.remote.len() == MAX_UNI {
                return Err(Error::protocol("Too many HTTP/3 streams"));
            }
            self.remote.push(Incoming::new(stream));
        }
        let mut i = 0;
        while i < self.remote.len() {
            let input = &mut self.remote[i];
            progress |= input.read()?;
            if input.kind.is_none() {
                let Ok((kind, len)) = varint::decode(&input.buf) else {
                    i += 1;
                    continue;
                };
                if kind == 1 {
                    return Err(Error::protocol("Unexpected HTTP/3 push stream"));
                }
                if kind > 3 {
                    self.remote.swap_remove(i);
                    continue;
                }
                if std::mem::replace(&mut self.critical[kind as usize], true) {
                    return Err(Error::protocol("Duplicate HTTP/3 critical stream"));
                }
                input.kind = Some(kind);
                input.buf.advance(len);
            }
            i += 1;
            if input.kind != Some(0) {
                // No dynamic entries are permitted. Set Dynamic Table Capacity
                // to zero (0x20) is the only valid encoder instruction here.
                if input
                    .buf
                    .iter()
                    .any(|&b| input.kind != Some(2) || b != 0x20)
                {
                    return Err(Error::protocol("Unexpected MASQUE QPACK instruction"));
                }
                input.buf.clear();
                continue;
            }
            while let Some((kind, payload)) = frame(&mut input.buf, MAX_CONTROL)? {
                if self.settings.is_none() {
                    if kind != 4 {
                        return Err(Error::protocol("HTTP/3 SETTINGS must be first"));
                    }
                    self.settings = Some(settings(&payload, self.connection.supports_datagrams())?);
                    continue;
                }
                match kind {
                    7 => {
                        let mut bytes = &payload[..];
                        let id = number(&mut bytes)?;
                        if !bytes.is_empty()
                            || id & 3 != 0
                            || id == 0
                            || self.goaway.is_some_and(|old| id > old)
                        {
                            return Err(Error::protocol("MASQUE HTTP/3 GOAWAY"));
                        }
                        self.goaway = Some(id);
                    }
                    0..=6 | 8 | 9 | 13 => {
                        return Err(Error::protocol("Invalid MASQUE HTTP/3 control frame"));
                    }
                    _ => {}
                }
            }
        }
        Ok(progress)
    }

    pub(super) fn open(
        mut self,
        proxy: &MasqueOutbound,
        path: &str,
        end: Instant,
    ) -> Result<Request> {
        let settings = self.settings.as_ref().expect("connect waits for SETTINGS");
        let datagrams = settings.datagrams;
        let block = headers(proxy, path, settings.field_limit)?;
        let (mut send, recv) = self.connection.open_bi_until(Some(end)).map_err(network)?;
        self.control()?;
        if self.goaway.is_some() {
            return Err(Error::protocol("MASQUE HTTP/3 server is draining"));
        }
        send.send_control(&block, end)?;
        let mut input = Incoming::new(recv);
        loop {
            remaining(end)?;
            let progress = self.control()?;
            if !input.read()? && !progress {
                self.connection.input_ready().wait(remaining(end)?);
            }
            while let Some((kind, payload)) = frame(&mut input.buf, h3::MAX_FIELDS as u64)? {
                match kind {
                    1 => {
                        if accepted(&payload)? {
                            return Ok(Request {
                                session: self,
                                send,
                                input,
                                datagrams,
                            });
                        }
                    }
                    0..=9 | 13 => {
                        return Err(Error::protocol("Invalid frame before CONNECT-UDP response"));
                    }
                    _ => {}
                }
            }
        }
    }
}

pub(super) struct Request {
    session: Session,
    send: QuicSendStream,
    input: Incoming,
    datagrams: bool,
}

fn payload(mut packet: &[u8], stream: u64) -> Result<Option<&[u8]>> {
    if number(&mut packet)? != stream / 4 || number(&mut packet)? != 0 {
        return Ok(None);
    }
    if packet.len() > MAX_UDP {
        return Err(Error::protocol("Oversized MASQUE HTTP/3 UDP datagram"));
    }
    Ok(Some(packet))
}

impl Request {
    pub(super) fn close(&self) {
        self.session.connection.close();
    }

    pub(super) fn send(&mut self, data: &[u8], deadline: Instant) -> Result<()> {
        remaining(deadline)?;
        if self.datagrams {
            let mut packet = Vec::with_capacity(data.len() + 2);
            packet.extend(varint::encode(self.send.id() / 4));
            packet.push(0);
            packet.extend_from_slice(data);
            return self
                .session
                .connection
                .send_datagram(packet)
                .map_err(network);
        }
        let body = capsule(data);
        let mut packet = vec![0];
        packet.extend(varint::encode(body.len() as u64));
        packet.extend(body);
        if let Err(error) = self.send.send_control(&packet, deadline) {
            // A partial DATA frame cannot be retried on this stream.
            self.close();
            return Err(error.into());
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, capsules: &mut BytesMut) -> Result<Received> {
        let mut progress = self.session.control()?;
        // Consume buffered DATA before attempting a new read, including DATA
        // that arrived in the same stream chunk as the successful HEADERS.
        for pass in 0..2 {
            while let Some((kind, data)) = frame(&mut self.input.buf, MAX_CAPSULE + 16)? {
                match kind {
                    0 => {
                        capsules.extend_from_slice(&data);
                        if let Some(bytes) = datagram(capsules)? {
                            return Ok(Received::Packet(bytes));
                        }
                    }
                    1..=9 | 13 => return Err(Error::protocol("Unexpected HTTP/3 tunnel frame")),
                    _ => {}
                }
            }
            if pass == 0 {
                progress |= self.input.read()?;
            }
        }
        if let Some(packet) = self.session.connection.try_datagram().map_err(network)? {
            if !self.datagrams {
                return Err(Error::protocol("Unnegotiated HTTP/3 DATAGRAM"));
            }
            let Some(data) = payload(&packet, self.send.id())? else {
                return Ok(Received::Retry);
            };
            let start = packet.len() - data.len();
            return Ok(Received::Packet(Bytes::from(packet).slice(start..)));
        }
        Ok(if progress {
            Received::Retry
        } else {
            Received::Wait(self.session.connection.input_ready())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_require_extended_connect_and_consistent_datagrams() {
        for (wire, transport) in [
            (&[][..], true),
            (&[8, 0], true),
            (&[8, 2], true),
            (&[8, 1, 8, 1], true),
            (&[8, 1, 2, 1], true),
            (&[8, 1, 0x33, 2], true),
            (&[8, 1, 0x33, 1], false),
            (&[8, 1, 0x33, 0x40], true),
            (&[8, 1, 6], true),
        ] {
            assert!(settings(wire, transport).is_err(), "{wire:?}");
        }
        assert!(!settings(&[8, 1], false).unwrap().datagrams);
        assert!(!settings(&[8, 1, 0x33, 0], true).unwrap().datagrams);
        let negotiated = settings(&[0x33, 1, 8, 1, 6, 0x41, 0x23, 0x21, 0], true).unwrap();
        assert!(negotiated.datagrams);
        assert_eq!(negotiated.field_limit, 0x123);
    }

    #[test]
    fn request_obeys_peer_limit_and_marks_basic_credentials_sensitive() {
        use courierust::courierust_h3::qpack::{DynamicTable, decode_field_line};
        use courierust::courierust_hpack::huffman::HuffmanDecoder;
        let proxy = MasqueOutbound::new(crate::engine::config::OutboundConfig {
            tag: "relay".into(),
            outbound_type: crate::engine::config::OutboundType::Masque,
            server: Some("127.0.0.1".into()),
            port: Some(8443),
            options: [
                ("alpn".into(), nextjson::from_str(r#"["h3"]"#).unwrap()),
                ("sni".into(), nextjson::Value::from("localhost")),
                ("username".into(), nextjson::Value::from("u")),
                ("password".into(), nextjson::Value::from("p")),
            ]
            .into(),
        })
        .unwrap();
        let path = "/.well-known/masque/udp/dns.example/53/";
        let mut buf = BytesMut::from(&headers(&proxy, path, u64::MAX).unwrap()[..]);
        let (kind, block) = frame(&mut buf, MAX_CONTROL).unwrap().unwrap();
        assert_eq!(kind, 1);
        assert!(buf.is_empty());
        let mut pos = 2;
        let mut size = 0;
        let table = DynamicTable::new(0);
        let huff = HuffmanDecoder::new();
        for (key, value) in [
            (":method", "CONNECT"),
            (":protocol", "connect-udp"),
            (":scheme", "https"),
            (":authority", "localhost:8443"),
            (":path", path),
            ("capsule-protocol", "?1"),
            ("proxy-authorization", "Basic dTpw"),
        ] {
            let line = decode_field_line(&block, &mut pos, &table, 0, &huff).unwrap();
            assert_eq!(line.name, key);
            assert_eq!(line.value, value.as_bytes());
            assert_eq!(line.never_indexed, key == "proxy-authorization");
            size += 32 + key.len() as u64 + value.len() as u64;
        }
        assert_eq!(pos, block.len());
        assert!(headers(&proxy, path, size).is_ok());
        assert!(headers(&proxy, path, size - 1).is_err());
    }

    #[test]
    fn response_requires_a_single_status_and_capsule_confirmation() {
        let check = |fields: &[(&str, &str)]| {
            let fields: Vec<_> = fields
                .iter()
                .map(|(k, v)| (*k, v.as_bytes().to_vec()))
                .collect();
            accepted(&h3::encode_fields(&fields))
        };
        let status = (":status", "200");
        let capsule = ("capsule-protocol", "?1");
        assert!(!check(&[(":status", "103")]).unwrap());
        assert!(check(&[status, capsule]).unwrap());
        assert!(check(&[(":status", "201"), capsule]).unwrap());
        for status in ["401", "407"] {
            assert!(matches!(
                check(&[(":status", status)]),
                Err(Error::Auth { .. })
            ));
        }
        assert!(matches!(
            check(&[(":status", "407"), status]),
            Err(Error::Protocol { .. })
        ));
        for fields in [
            &[status][..],
            &[capsule, status],
            &[status, status, capsule],
            &[status, capsule, capsule],
            &[status, ("capsule-protocol", "?0")],
            &[(":status", "407"), capsule],
            &[(":status", "101"), capsule],
            &[status, ("connection", "close"), capsule],
            &[status, ("bad", "a\nb"), capsule],
            &[status, (":path", "/"), capsule],
        ] {
            assert!(check(fields).is_err(), "{fields:?}");
        }
        for malformed in [&[1, 0, 0xd9][..], &[0, 0, 0x80], &[0, 0, 0xff]] {
            assert!(accepted(malformed).is_err());
        }
        let mut many = vec![0, 0];
        many.extend([0xd9; 2048]);
        assert!(h3::decode_fields(&many).is_err());
    }

    #[test]
    fn incremental_frames_preserve_early_data_and_split_capsules() {
        let body = capsule(&[0x5a; 128]);
        let mut input = BytesMut::new();
        let mut capsules = BytesMut::new();
        let mut wire = vec![0, 1, body[0], 0];
        wire.extend(varint::encode((body.len() - 1) as u64));
        wire.extend_from_slice(&body[1..]);
        for (idx, byte) in wire.iter().enumerate() {
            input.extend_from_slice(&[*byte]);
            if let Some((kind, data)) = frame(&mut input, MAX_CAPSULE + 16).unwrap() {
                assert_eq!(kind, 0);
                capsules.extend_from_slice(&data);
            }
            let received = datagram(&mut capsules).unwrap();
            if idx + 1 == wire.len() {
                assert_eq!(received.unwrap().as_ref(), &[0x5a; 128]);
            } else {
                assert!(received.is_none());
            }
        }
        input.extend_from_slice(&[1, 2, 0, 0, 0, 3, 0, 1, 0]);
        assert_eq!(frame(&mut input, MAX_CONTROL).unwrap().unwrap().0, 1);
        assert_eq!(
            frame(&mut input, MAX_CONTROL).unwrap().unwrap().1.as_ref(),
            &[0, 1, 0]
        );
        input.extend_from_slice(&[4]);
        input.extend_from_slice(&varint::encode(MAX_CONTROL + 1));
        assert!(frame(&mut input, MAX_CONTROL).is_err());
    }

    #[test]
    fn datagrams_are_scoped_to_request_and_registered_context() {
        assert_eq!(
            payload(&[0x40, 64, 0, 1, 2], 256).unwrap(),
            Some(&[1, 2][..])
        );
        assert_eq!(payload(&[0, 0], 0).unwrap(), Some(&[][..]));
        assert_eq!(payload(&[0, 1, 2], 0).unwrap(), None);
        assert_eq!(payload(&[1, 0, 2], 0).unwrap(), None);
        assert!(payload(&[0, 0x40], 0).is_err());
        assert!(payload(&[0; MAX_UDP + 3], 0).is_err());
    }
}
