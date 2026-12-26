//! One extended CONNECT per QUIC connection. The request stream and HTTP
//! datagrams share the same reader, including during setup and shutdown.
use super::{IDLE, MAX_CAPSULE, MAX_UDP, MasqueOutbound, Received, capsule, datagram, remaining};
use crate::engine::error::{Error, Result};
#[cfg(test)]
use crate::engine::outbound::h3::MAX_CONTROL;
use crate::engine::outbound::h3::{self, frame, number};
use crate::protocol::quic::{ClientConfig, QuicError, QuicSendStream};
use bytes::{Bytes, BytesMut};
use courierust::courierust_quic::varint;
use std::time::Instant;

fn network(error: QuicError) -> Error {
    Error::network(format!("MASQUE QUIC: {error}"))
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
        if !h3::valid_connect_field(name, value) {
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

pub(super) struct Session(h3::Session);

impl Session {
    pub(super) fn connect(proxy: &MasqueOutbound, end: Instant) -> Result<Self> {
        let addr = crate::common::socket::resolve_host(&proxy.host, proxy.port, remaining(end)?)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::network("No MASQUE proxy address"))?;
        let mut config = ClientConfig::new(addr, proxy.identity.clone());
        config.handshake_timeout = remaining(end)?;
        config.idle_timeout = IDLE;
        config.initial_max_stream_data = 128 * 1024;
        config.initial_max_data = 512 * 1024;
        #[cfg(test)]
        {
            config.fixture_root = proxy.fixture_root;
        }
        h3::Session::connect(config, true, end, None, &[]).map(Self)
    }

    pub(super) fn open(self, proxy: &MasqueOutbound, path: &str, end: Instant) -> Result<Request> {
        let mut session = self.0;
        let datagrams = session.settings().datagrams;
        let block = headers(proxy, path, session.settings().field_limit)?;
        let (send, input, ()) =
            session.request(&block, end, |block| Ok(accepted(block)?.then_some(())))?;
        Ok(Request {
            session,
            send,
            input,
            datagrams,
        })
    }
}

pub(super) struct Request {
    session: h3::Session,
    send: QuicSendStream,
    input: h3::Incoming,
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
        let settings = |wire: &[u8], transport| h3::Settings::parse(wire, transport, true);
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
