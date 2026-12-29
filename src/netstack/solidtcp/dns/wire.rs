//! RecurseX wire adapter for the single-question UDP and TCP responder.

use super::{DnsQuery, DnsQueryType, DnsVerdict, Result, SolidTcpError, Transport};
use recurse_x::edns::EdnsOption;
use recurse_x::wire::WireBytes;
use recurse_x::{Error, Message, Name, Opcode, Question, RData, Rcode, Record, RrClass, RrType};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const A_RECORD: usize = 16;
pub(super) const MAX_SPELLING: usize = MAX_NAME - 2;
pub(super) const MAX_SIMPLE: usize = HEADER + MAX_NAME + 4 + A_RECORD;
pub(in crate::netstack::solidtcp) const MAX_QUERY: usize = 4096;
const MAX_UDP: usize = 1232;
const MAX_TCP: usize = u16::MAX as usize;

/// A strict subset for the common, unextended IN A and AAAA requests. A miss
/// goes through the full decoder, including all malformed input diagnostics.
pub(super) fn simple_question<'a>(
    data: &[u8],
    scratch: &'a mut [u8; MAX_SPELLING],
) -> Option<(&'a str, bool)> {
    if !(19..=HEADER + MAX_NAME + 4).contains(&data.len())
        || data[2..12] != [1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    {
        return None;
    }
    let (labels, tail) = data[HEADER..].split_at(data.len() - HEADER - 5);
    let ipv6 = match tail {
        [0, 0, 1, 0, 1] => false,
        [0, 0, 28, 0, 1] => true,
        _ => return None,
    };
    // Each label length after the first becomes a dot. The wire length
    // already excludes the final zero, so the exact output fits in 253 bytes.
    let mut written = 0;
    let mut input = labels;
    while let Some((&size, rest)) = input.split_first() {
        if !(1..=63).contains(&size) {
            return None;
        }
        let (label, remaining) = rest.split_at_checked(usize::from(size))?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        if written != 0 {
            scratch[written] = b'.';
            written += 1;
        }
        scratch[written..written + label.len()].copy_from_slice(label);
        written += label.len();
        input = remaining;
    }
    Some((std::str::from_utf8(&scratch[..written]).ok()?, ipv6))
}

pub(super) fn simple_answer<'a>(
    data: &[u8],
    ip: Option<Ipv4Addr>,
    ttl: u32,
    scratch: &'a mut [u8; MAX_SIMPLE],
) -> &'a [u8] {
    let len = data.len() + if ip.is_some() { A_RECORD } else { 0 };
    let bytes = &mut scratch[..len];
    bytes[..data.len()].copy_from_slice(data);
    bytes[2..4].copy_from_slice(&[0x81, 0x80]);
    if let Some(ip) = ip {
        bytes[7] = 1;
        bytes[data.len()..].copy_from_slice(&ipv4_record(ip, ttl));
    }
    bytes
}

fn ipv4_record(ip: Ipv4Addr, ttl: u32) -> [u8; A_RECORD] {
    let [t0, t1, t2, t3] = ttl.to_be_bytes();
    let [a, b, c, d] = ip.octets();
    [
        0xc0,
        HEADER as u8,
        0,
        1,
        0,
        1,
        t0,
        t1,
        t2,
        t3,
        0,
        4,
        a,
        b,
        c,
        d,
    ]
}

pub(super) struct Request {
    pub(super) query: DnsQuery,
    pub(super) network: u64,
    message: Message,
    pub(super) transport: Transport,
}

fn dns_error(error: Error) -> SolidTcpError {
    SolidTcpError::DnsError(error.to_string())
}

impl Request {
    pub(super) fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_for(data, Transport::Udp)
    }

    pub(super) fn parse_for(data: &[u8], transport: Transport) -> Result<Self> {
        Self::decode(data, transport).map_err(dns_error)
    }

    fn decode(data: &[u8], transport: Transport) -> recurse_x::Result<Self> {
        // Reject unwanted sections before the decoder reserves space for their records.
        if data.len() > MAX_QUERY
            || data.u16_at(4)? != 1
            || data.u32_at(6)? != 0
            || data.u16_at(10)? > 1
        {
            return Err(Error::wire("expected one DNS question and at most one OPT"));
        }
        let mut message = Message::parse(data)?;
        let flags = message.flags;
        if flags.qr
            || flags.opcode != Opcode::QUERY
            || flags.tc
            || flags.aa
            || flags.ra
            || message.rcode() != 0
            || data.u16_at(2)? & 0x0040 != 0
            || !message.additionals.is_empty()
        {
            return Err(Error::wire("expected a standard DNS query"));
        }
        if let Some(edns) = &mut message.edns {
            // A TUN client's subnet must not leave through the configured resolver.
            edns.options
                .retain(|option| !matches!(option, EdnsOption::Ecs(_)));
        }
        let question = message
            .question()
            .ok_or_else(|| Error::wire("missing question"))?;
        // The first name cannot point to a prior label. RecurseX checks pointers and
        // canonicalizes ASCII, so recover the spelling from its validated label spans.
        let name = data.slice_at(HEADER, question.qname.wire_len())?;
        if !name.eq_ignore_ascii_case(question.qname.as_bytes()) {
            return Err(Error::wire("invalid first question name"));
        }
        // Message::parse permits a trailing suffix. TUN accepts only the declared
        // question and, optionally, a root-owned OPT with exactly its declared data.
        let mut end = HEADER + name.len() + 4;
        if message.edns.is_some() {
            if data.byte_at(end)? != 0 {
                return Err(Error::wire("expected an uncompressed OPT root"));
            }
            end += 11 + usize::from(data.u16_at(end + 9)?);
        }
        if end != data.len() {
            return Err(Error::wire("unexpected data after DNS query"));
        }
        let mut domain = String::with_capacity(name.len());
        let mut offset = 1;
        for label in question.qname.labels() {
            let text = std::str::from_utf8(name.slice_at(offset, label.len())?)
                .map_err(|_| Error::wire("invalid DNS label encoding"))?;
            // The policy and resolver accept plain dotted names. In particular,
            // Name::from_ascii interprets backslashes as presentation escapes.
            if text.contains(['.', '\\']) || text.chars().any(char::is_control) {
                return Err(Error::wire("ambiguous DNS label"));
            }
            if !domain.is_empty() {
                domain.push('.');
            }
            domain.push_str(text);
            offset += label.len() + 1;
        }
        let query = DnsQuery {
            id: message.id,
            domain,
            qtype: DnsQueryType::from_u16(question.qtype.to_u16()),
            qclass: question.qclass.to_u16(),
        };
        Ok(Self {
            network: courierust::courierust_net::outbound::generation(),
            query,
            message,
            transport,
        })
    }

    // Even a compressed A record needs 16 bytes. One extra forces whole-section truncation.
    pub(super) fn answer_limit(&self) -> usize {
        let max = match self.transport {
            Transport::Udp => MAX_UDP,
            Transport::Tcp => MAX_TCP,
        };
        max / 16 + 1
    }

    pub(super) fn name(&self) -> &Name {
        &self.message.questions[0].qname
    }

    pub(super) fn unsupported_edns(&self) -> bool {
        self.message
            .edns
            .as_ref()
            .is_some_and(|opt| opt.version != 0)
    }

    pub(super) fn native_record(
        &self,
        engine: &crate::dns::engine_resolver::EngineResolver,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>> {
        let response = engine.answer_record_before(&self.message, deadline);
        if self.network != courierust::courierust_net::outbound::generation() {
            return self.answer(Rcode::SERVFAIL, &[], 0);
        }
        let limit = self.message.edns.as_ref().map_or(512, |opt| {
            usize::from(opt.udp_payload_size).clamp(512, MAX_UDP)
        });
        encode_reply(response, &self.query.domain, self.transport, limit).map_err(dns_error)
    }

    pub(super) fn local_answer(
        &self,
        rcode: Rcode,
        addresses: &[IpAddr],
        ttl: u32,
    ) -> Result<DnsVerdict> {
        Ok(DnsVerdict::Answer {
            bytes: self.answer(rcode, addresses, ttl)?,
            faked_domain: None,
        })
    }

    /// Encode the single IN A answer after the policy has selected a Fake-IP lease.
    pub(super) fn fake_ip_a(&self, ip: Ipv4Addr, ttl: u32) -> Result<Vec<u8>> {
        if self.message.edns.is_some() {
            return self.answer(Rcode::NOERROR, &[IpAddr::V4(ip)], ttl);
        }
        // The question is already validated. Even a 255-byte name fits with
        // this one compressed answer in the original 512-byte UDP limit.
        let name = self.name().as_bytes();
        let mut bytes = Vec::with_capacity(HEADER + name.len() + 4 + A_RECORD);
        bytes.extend_from_slice(&self.query.id.to_be_bytes());
        bytes.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        bytes.extend_from_slice(&ipv4_record(ip, ttl));
        restore_question_spelling(&mut bytes, &self.query.domain).map_err(dns_error)?;
        Ok(bytes)
    }

    pub(super) fn answer(&self, rcode: Rcode, addresses: &[IpAddr], ttl: u32) -> Result<Vec<u8>> {
        encode(
            &self.message,
            &self.query.domain,
            rcode,
            addresses,
            ttl,
            self.transport,
        )
        .map_err(dns_error)
    }
}

fn header_only(id: u16, rcode: Rcode) -> Vec<u8> {
    Message::new(id)
        .error_response(rcode)
        .to_bytes()
        .expect("a header-only DNS error always fits")
}

// Public builders can also receive a caller-created query without a wire packet.
pub(super) fn build(query: &DnsQuery, rcode: Rcode, addresses: &[IpAddr], ttl: u32) -> Vec<u8> {
    // Other has no original type number. Only the TUN path can forward it intact.
    if query.qtype == DnsQueryType::Other {
        return header_only(query.id, Rcode::NOTIMP);
    }
    let mut message = Message::new(query.id);
    let result = Name::from_ascii(&query.domain).and_then(|qname| {
        if query.domain.contains('\\') || query.domain.chars().any(char::is_control) {
            return Err(Error::wire("ambiguous DNS name"));
        }
        message.questions.push(Question {
            qname,
            qtype: RrType(query.qtype.to_u16()),
            qclass: RrClass(query.qclass),
        });
        encode(
            &message,
            &query.domain,
            rcode,
            addresses,
            ttl,
            Transport::Udp,
        )
    });
    result.unwrap_or_else(|_| header_only(query.id, Rcode::FORMERR))
}

fn encode(
    request: &Message,
    domain: &str,
    rcode: Rcode,
    addresses: &[IpAddr],
    ttl: u32,
    transport: Transport,
) -> recurse_x::Result<Vec<u8>> {
    // RecurseX copies the question and creates a fresh OPT without client options.
    // Keep the existing TUN reply flags for both positive and negative answers.
    let mut reply = request.error_response(rcode);
    reply.flags.rd = true;
    reply.flags.cd = false;
    // These answers are synthesized locally, including those built from real IPs.
    reply.flags.ad = false;
    let limit = match &mut reply.edns {
        Some(opt) => {
            opt.udp_payload_size = opt.udp_payload_size.min(MAX_UDP as u16);
            usize::from(opt.udp_payload_size)
        }
        None => 512,
    };
    let question = request
        .question()
        .ok_or_else(|| Error::wire("missing question"))?;
    reply.answers = addresses
        .iter()
        .map(|ip| {
            let (rr_type, rdata) = match ip {
                IpAddr::V4(v4) => (RrType::A, RData::A(*v4)),
                IpAddr::V6(v6) => (RrType::AAAA, RData::Aaaa(*v6)),
            };
            Record {
                name: question.qname.clone(),
                rr_type,
                class: RrClass::IN,
                ttl,
                rdata,
            }
        })
        .collect();
    encode_reply(reply, domain, transport, limit)
}

fn encode_reply(
    reply: Message,
    domain: &str,
    transport: Transport,
    limit: usize,
) -> recurse_x::Result<Vec<u8>> {
    // A TCP retry must be able to retrieve an RRset that exceeded the UDP budget.
    let mut bytes = reply.to_udp_bytes(match transport {
        Transport::Udp => limit,
        Transport::Tcp => MAX_TCP,
    })?;
    restore_question_spelling(&mut bytes, domain)?;
    Ok(bytes)
}

fn restore_question_spelling(bytes: &mut [u8], domain: &str) -> recurse_x::Result<()> {
    // A dot in the plain name occupies the next label's length octet on
    // the wire. Only restore ASCII letters, leaving all framing to RecurseX.
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        let spelling = domain.strip_suffix('.').unwrap_or(domain);
        let dst = bytes
            .get_mut(HEADER + 1..HEADER + 1 + spelling.len())
            .ok_or_else(|| Error::wire("missing response question"))?;
        for (byte, original) in dst.iter_mut().zip(spelling.bytes()) {
            if original.is_ascii_uppercase() {
                *byte = original;
            }
        }
    }
    Ok(())
}

#[test]
fn simple_dns_matches_full_decoder_for_mutations_and_casing() {
    let mut name = [0; MAX_SPELLING];
    let mut reply = [0; MAX_SIMPLE];
    let sample = b"\x12\x34\x01\x00\0\x01\0\0\0\0\0\0\x05MiXeD\x04test\0\0\x01\0\x01";
    for offset in 0..sample.len() {
        for byte in 0..=255 {
            let mut packet = *sample;
            packet[offset] = byte;
            if let Some((domain, v6)) = simple_question(&packet, &mut name) {
                let full = Request::parse(&packet).unwrap();
                assert_eq!(domain, full.query.domain);
                let ip = (!v6).then_some(Ipv4Addr::new(198, 18, 0, 3));
                let addresses = ip.map(IpAddr::V4);
                assert_eq!(
                    simple_answer(&packet, ip, 10, &mut reply),
                    full.answer(Rcode::NOERROR, addresses.as_slice(), 10)
                        .unwrap()
                );
            }
        }
    }
    for n in 0..sample.len() {
        assert!(simple_question(&sample[..n], &mut name).is_none());
    }
    for lengths in [vec![63, 63, 63, 61], vec![1; 127]] {
        let mut packet = sample[..HEADER].to_vec();
        for size in lengths {
            packet.push(size);
            packet.extend(std::iter::repeat_n(b'z', usize::from(size)));
        }
        packet.extend_from_slice(&[0, 0, 1, 0, 1]);
        let (domain, v6) = simple_question(&packet, &mut name).unwrap();
        assert!(!v6);
        assert_eq!(domain.len(), MAX_SPELLING);
        let ip = Ipv4Addr::new(198, 18, 0, 3);
        let full = Request::parse(&packet).unwrap();
        assert_eq!(domain, full.query.domain);
        let bytes = simple_answer(&packet, Some(ip), u32::MAX, &mut reply);
        assert_eq!(bytes.len(), MAX_SIMPLE);
        assert_eq!(
            bytes,
            full.answer(Rcode::NOERROR, &[ip.into()], u32::MAX).unwrap()
        );
        packet.insert(HEADER, 1);
        packet.insert(HEADER + 1, b'z');
        assert!(simple_question(&packet, &mut name).is_none());
    }
}

#[test]
fn fake_ipv4_wire_matches_the_general_answer() {
    let packet = b"\x12\x34\x01\x30\0\x01\0\0\0\0\0\0\x05MiXeD\x04test\0\0\x01\0\x01";
    let mut edns = packet.to_vec();
    edns[11] = 1;
    edns.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    let ip = Ipv4Addr::new(198, 18, 0, 3);
    for packet in [packet.as_slice(), edns.as_slice()] {
        for transport in [Transport::Udp, Transport::Tcp] {
            let request = Request::parse_for(packet, transport).unwrap();
            assert_eq!(
                request.fake_ip_a(ip, 10).unwrap(),
                request.answer(Rcode::NOERROR, &[ip.into()], 10).unwrap()
            );
        }
    }
}
