//! RecurseX wire adapter for the single-question UDP and TCP responder.

use super::{DnsQuery, DnsQueryType, Result, SolidTcpError, Transport};
use recurse_x::edns::EdnsOption;
use recurse_x::wire::WireBytes;
use recurse_x::{Error, Message, Name, Opcode, Question, RData, Rcode, Record, RrClass, RrType};
use std::net::IpAddr;

const HEADER: usize = 12;
pub(in crate::netstack::solidtcp) const MAX_QUERY: usize = 4096;
const MAX_UDP: usize = 1232;
const MAX_TCP: usize = u16::MAX as usize;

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
    ) -> Result<Vec<u8>> {
        let response = engine.answer_record(&self.message);
        if self.network != courierust::courierust_net::outbound::generation() {
            return self.answer(Rcode::SERVFAIL, &[], 0);
        }
        let limit = self.message.edns.as_ref().map_or(512, |opt| {
            usize::from(opt.udp_payload_size).clamp(512, MAX_UDP)
        });
        encode_reply(response, &self.query.domain, self.transport, limit).map_err(dns_error)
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
    Ok(bytes)
}
