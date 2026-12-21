//! IKEv2 payload helpers (Notify, Traffic Selector, Configuration,
//! Identification, EAP, certificates) and encrypted payload processing.

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto::util::ct_eq;
use crate::protocol::error::{ProtocolError, Result};
use crate::protocol::random::EntropySource;

use super::params::{Prf, Suite, aead_open, aead_seal, cbc_decrypt, cbc_encrypt};
use super::{
    HEADER_LEN, Header, OwnedPayload, Payload, Proposal, encode_identification, encode_sa, payload,
};

/// Notify message types (RFC 7296 §3.10.1).
pub mod notify {
    pub const UNSUPPORTED_CRITICAL_PAYLOAD: u16 = 1;
    pub const INVALID_IKE_SPI: u16 = 4;
    pub const INVALID_MAJOR_VERSION: u16 = 5;
    pub const INVALID_SYNTAX: u16 = 7;
    pub const INVALID_MESSAGE_ID: u16 = 9;
    pub const INVALID_SPI: u16 = 11;
    pub const NO_PROPOSAL_CHOSEN: u16 = 14;
    pub const INVALID_KE_PAYLOAD: u16 = 17;
    pub const AUTHENTICATION_FAILED: u16 = 24;
    pub const SINGLE_PAIR_REQUIRED: u16 = 34;
    pub const NO_ADDITIONAL_SAS: u16 = 35;
    pub const INTERNAL_ADDRESS_FAILURE: u16 = 36;
    pub const FAILED_CP_REQUIRED: u16 = 37;
    pub const TS_UNACCEPTABLE: u16 = 38;
    pub const INVALID_SELECTORS: u16 = 39;
    pub const TEMPORARY_FAILURE: u16 = 43;
    pub const CHILD_SA_NOT_FOUND: u16 = 44;

    pub const INITIAL_CONTACT: u16 = 16384;
    pub const SET_WINDOW_SIZE: u16 = 16385;
    pub const ADDITIONAL_TS_POSSIBLE: u16 = 16386;
    pub const IPCOMP_SUPPORTED: u16 = 16387;
    pub const NAT_DETECTION_SOURCE_IP: u16 = 16388;
    pub const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
    pub const COOKIE: u16 = 16390;
    pub const USE_TRANSPORT_MODE: u16 = 16391;
    pub const HTTP_CERT_LOOKUP_SUPPORTED: u16 = 16392;
    pub const REKEY_SA: u16 = 16393;
    pub const ESP_TFC_PADDING_NOT_SUPPORTED: u16 = 16394;
    pub const NON_FIRST_FRAGMENTS_ALSO: u16 = 16395;
    pub const MOBIKE_SUPPORTED: u16 = 16396;
    pub const NO_NATS_ALLOWED: u16 = 16397;
    /// RFC 7427 signature authentication hash algorithm list.
    pub const SIGNATURE_HASH_ALGORITHMS: u16 = 16431;
}

/// IKEv2 protocol identifiers used by SA/Notify/Delete payloads.
pub mod protocol_id {
    pub const IKE: u8 = 1;
    pub const AH: u8 = 2;
    pub const ESP: u8 = 3;
}

/// Identification payload types (RFC 7296 §3.5).
pub mod id_type {
    pub const IPV4_ADDR: u8 = 1;
    pub const FQDN: u8 = 2;
    pub const RFC822_ADDR: u8 = 3;
    pub const IPV6_ADDR: u8 = 5;
}

/// Authentication methods (RFC 7296 §3.8).
pub mod auth_method {
    pub const RSA_DIGITAL_SIGNATURE: u8 = 1;
    pub const SHARED_KEY: u8 = 2;
    pub const DSS_DIGITAL_SIGNATURE: u8 = 3;
    pub const EAP: u8 = 8;
    pub const ECDSA_256: u8 = 9;
    pub const ECDSA_384: u8 = 10;
    pub const ECDSA_521: u8 = 11;
    /// RFC 7427 generic Digital Signature authentication.
    pub const DIGITAL_SIGNATURE: u8 = 14;
}

/// Configuration payload types (RFC 7296 §3.15).
pub mod cp_type {
    pub const REQUEST: u8 = 1;
    pub const REPLY: u8 = 2;
    pub const SET: u8 = 3;
    pub const ACK: u8 = 4;
}

/// Configuration attribute identifiers (RFC 7296 §3.15.1).
pub mod cp_attr {
    pub const INTERNAL_IP4_ADDRESS: u16 = 1;
    pub const INTERNAL_IP4_NETMASK: u16 = 2;
    pub const INTERNAL_IP4_DNS: u16 = 3;
    pub const INTERNAL_IP4_NBNS: u16 = 4;
    pub const INTERNAL_IP4_DHCP: u16 = 6;
    pub const APPLICATION_VERSION: u16 = 7;
    pub const INTERNAL_IP6_ADDRESS: u16 = 8;
    pub const INTERNAL_IP6_DNS: u16 = 10;
    pub const INTERNAL_IP4_SUBNET: u16 = 13;
    pub const SUPPORTED_ATTRIBUTES: u16 = 14;
    pub const INTERNAL_IP6_SUBNET: u16 = 15;
}

/// Traffic selector types.
pub mod ts_type {
    pub const IPV4_ADDR_RANGE: u8 = 7;
    pub const IPV6_ADDR_RANGE: u8 = 8;
}

/// A decoded IKEv2 Notify payload body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    pub protocol_id: u8,
    pub spi: Vec<u8>,
    pub notify_type: u16,
    pub data: Vec<u8>,
}

impl Notify {
    pub fn new(protocol_id: u8, spi: Vec<u8>, notify_type: u16, data: Vec<u8>) -> Self {
        Self {
            protocol_id,
            spi,
            notify_type,
            data,
        }
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < 4 {
            return Err(ProtocolError::Protocol(
                "truncated IKE Notify payload".into(),
            ));
        }
        let protocol_id = input[0];
        let spi_size = input[1] as usize;
        let notify_type = u16::from_be_bytes([input[2], input[3]]);
        if spi_size > 32 || input.len() < 4 + spi_size {
            return Err(ProtocolError::Protocol(
                "invalid IKE Notify SPI size".into(),
            ));
        }
        Ok(Self {
            protocol_id,
            spi: input[4..4 + spi_size].to_vec(),
            notify_type,
            data: input[4 + spi_size..].to_vec(),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.spi.len() > 32 || self.spi.len() > u8::MAX as usize {
            return Err(ProtocolError::Protocol("IKE Notify SPI is too long".into()));
        }
        let mut out = Vec::with_capacity(4 + self.spi.len() + self.data.len());
        out.push(self.protocol_id);
        out.push(self.spi.len() as u8);
        out.extend_from_slice(&self.notify_type.to_be_bytes());
        out.extend_from_slice(&self.spi);
        out.extend_from_slice(&self.data);
        Ok(out)
    }
}

/// One traffic selector entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficSelector {
    pub ts_type: u8,
    pub protocol_id: u8,
    pub start_port: u16,
    pub end_port: u16,
    pub start_addr: Vec<u8>,
    pub end_addr: Vec<u8>,
}

impl TrafficSelector {
    pub fn ipv4(
        start: [u8; 4],
        end: [u8; 4],
        protocol_id: u8,
        start_port: u16,
        end_port: u16,
    ) -> Self {
        Self {
            ts_type: ts_type::IPV4_ADDR_RANGE,
            protocol_id,
            start_port,
            end_port,
            start_addr: start.to_vec(),
            end_addr: end.to_vec(),
        }
    }

    pub fn ipv6(
        start: [u8; 16],
        end: [u8; 16],
        protocol_id: u8,
        start_port: u16,
        end_port: u16,
    ) -> Self {
        Self {
            ts_type: ts_type::IPV6_ADDR_RANGE,
            protocol_id,
            start_port,
            end_port,
            start_addr: start.to_vec(),
            end_addr: end.to_vec(),
        }
    }

    fn addr_len(&self) -> Result<usize> {
        match self.ts_type {
            ts_type::IPV4_ADDR_RANGE => Ok(4),
            ts_type::IPV6_ADDR_RANGE => Ok(16),
            _ => Err(ProtocolError::Protocol(
                "unsupported IKEv2 traffic selector type".into(),
            )),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let addr_len = self.addr_len()?;
        if self.start_addr.len() != addr_len || self.end_addr.len() != addr_len {
            return Err(ProtocolError::Protocol(
                "invalid traffic selector address length".into(),
            ));
        }
        let len = 8 + 2 * addr_len;
        let mut out = Vec::with_capacity(len);
        out.push(self.ts_type);
        out.push(self.protocol_id);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.start_port.to_be_bytes());
        out.extend_from_slice(&self.end_port.to_be_bytes());
        out.extend_from_slice(&self.start_addr);
        out.extend_from_slice(&self.end_addr);
        Ok(out)
    }
}

/// Encode a TSi/TSr payload body.
pub fn encode_traffic_selectors(selectors: &[TrafficSelector]) -> Result<Vec<u8>> {
    if selectors.is_empty() || selectors.len() > u8::MAX as usize {
        return Err(ProtocolError::Protocol(
            "invalid IKEv2 traffic selector count".into(),
        ));
    }
    let entries: Vec<Vec<u8>> = selectors
        .iter()
        .map(TrafficSelector::encode)
        .collect::<Result<_>>()?;
    let body_len: usize = entries.iter().map(Vec::len).sum();
    let total = 4 + body_len;
    if total > u16::MAX as usize {
        return Err(ProtocolError::Protocol(
            "IKEv2 traffic selector payload is too large".into(),
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(selectors.len() as u8);
    out.extend_from_slice(&[0, 0, 0]);
    for entry in entries {
        out.extend_from_slice(&entry);
    }
    Ok(out)
}

/// Decode a TSi/TSr payload body.
pub fn decode_traffic_selectors(input: &[u8]) -> Result<Vec<TrafficSelector>> {
    if input.len() < 4 {
        return Err(ProtocolError::Protocol(
            "truncated IKEv2 traffic selector payload".into(),
        ));
    }
    let count = input[0] as usize;
    if count == 0 {
        return Err(ProtocolError::Protocol(
            "invalid IKEv2 traffic selector payload header".into(),
        ));
    }
    let mut offset = 4;
    let mut selectors = Vec::with_capacity(count);
    for _ in 0..count {
        if offset + 8 > input.len() {
            return Err(ProtocolError::Protocol(
                "truncated IKEv2 traffic selector".into(),
            ));
        }
        let ts_type = input[offset];
        let protocol_id = input[offset + 1];
        let len = u16::from_be_bytes([input[offset + 2], input[offset + 3]]) as usize;
        let addr_len = match ts_type {
            ts_type::IPV4_ADDR_RANGE => 4,
            ts_type::IPV6_ADDR_RANGE => 16,
            _ => {
                return Err(ProtocolError::Protocol(
                    "unsupported IKEv2 traffic selector type".into(),
                ));
            }
        };
        if len != 8 + 2 * addr_len || offset + len > input.len() {
            return Err(ProtocolError::Protocol(
                "invalid IKEv2 traffic selector length".into(),
            ));
        }
        let start_port = u16::from_be_bytes([input[offset + 4], input[offset + 5]]);
        let end_port = u16::from_be_bytes([input[offset + 6], input[offset + 7]]);
        if start_port > end_port {
            return Err(ProtocolError::Protocol(
                "IKEv2 traffic selector port range is reversed".into(),
            ));
        }
        let start_addr = input[offset + 8..offset + 8 + addr_len].to_vec();
        let end_addr = input[offset + 8 + addr_len..offset + 8 + 2 * addr_len].to_vec();
        if start_addr > end_addr {
            return Err(ProtocolError::Protocol(
                "IKEv2 traffic selector address range is reversed".into(),
            ));
        }
        selectors.push(TrafficSelector {
            ts_type,
            protocol_id,
            start_port,
            end_port,
            start_addr,
            end_addr,
        });
        offset += len;
    }
    if offset != input.len() {
        return Err(ProtocolError::Protocol(
            "trailing bytes in IKEv2 traffic selectors".into(),
        ));
    }
    Ok(selectors)
}

/// One Configuration payload attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigAttribute {
    pub type_id: u16,
    pub value: Vec<u8>,
}

impl ConfigAttribute {
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        if input.len() < 4 {
            return Err(ProtocolError::Protocol(
                "truncated IKEv2 configuration attribute".into(),
            ));
        }
        let raw_type = u16::from_be_bytes([input[0], input[1]]);
        let type_id = raw_type & 0x7fff;
        let len = u16::from_be_bytes([input[2], input[3]]) as usize;
        if 4 + len > input.len() {
            return Err(ProtocolError::Protocol(
                "invalid IKEv2 configuration attribute length".into(),
            ));
        }
        Ok((
            Self {
                type_id,
                value: input[4..4 + len].to_vec(),
            },
            4 + len,
        ))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.type_id & 0x8000 != 0 || self.value.len() > u16::MAX as usize {
            return Err(ProtocolError::Protocol(
                "invalid IKEv2 configuration attribute".into(),
            ));
        }
        let mut out = Vec::with_capacity(4 + self.value.len());
        out.extend_from_slice(&self.type_id.to_be_bytes());
        out.extend_from_slice(&(self.value.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.value);
        Ok(out)
    }
}

/// Encode a Configuration payload body.
pub fn encode_config_payload(kind: u8, attrs: &[ConfigAttribute]) -> Result<Vec<u8>> {
    let entries: Vec<Vec<u8>> = attrs
        .iter()
        .map(ConfigAttribute::encode)
        .collect::<Result<_>>()?;
    let len = 4 + entries.iter().map(Vec::len).sum::<usize>();
    if len > u16::MAX as usize {
        return Err(ProtocolError::Protocol(
            "IKEv2 configuration payload is too large".into(),
        ));
    }
    let mut out = Vec::with_capacity(len);
    out.push(kind);
    out.extend_from_slice(&[0, 0, 0]);
    for entry in entries {
        out.extend_from_slice(&entry);
    }
    Ok(out)
}

/// Decode a Configuration payload body.
pub fn decode_config_payload(input: &[u8]) -> Result<(u8, Vec<ConfigAttribute>)> {
    if input.len() < 4 {
        return Err(ProtocolError::Protocol(
            "truncated IKEv2 configuration payload".into(),
        ));
    }
    let kind = input[0];
    let mut attrs = Vec::new();
    let mut offset = 4;
    while offset < input.len() {
        let (attr, used) = ConfigAttribute::decode(&input[offset..])?;
        attrs.push(attr);
        offset += used;
    }
    Ok((kind, attrs))
}

/// Decode a Delete payload body into its protocol id and SPI values.
pub fn decode_delete(input: &[u8]) -> Result<(u8, Vec<Vec<u8>>)> {
    if input.len() < 4 {
        return Err(ProtocolError::Protocol(
            "truncated IKEv2 Delete payload".into(),
        ));
    }
    let protocol_id = input[0];
    let spi_size = input[1] as usize;
    let count = u16::from_be_bytes([input[2], input[3]]) as usize;
    // Deletion of an IKE SA carries no SPIs (SPI size/count zero). Child SA
    // deletions carry 4-byte AH/ESP SPIs.
    if protocol_id == protocol_id::IKE {
        if spi_size != 0 || count != 0 || input.len() != 4 {
            return Err(ProtocolError::Protocol(
                "invalid IKEv2 Delete payload".into(),
            ));
        }
        return Ok((protocol_id::IKE, Vec::new()));
    }
    if (protocol_id == protocol_id::ESP || protocol_id == protocol_id::AH) && spi_size != 4 {
        return Err(ProtocolError::Protocol(
            "invalid IKEv2 Delete payload".into(),
        ));
    }
    if spi_size == 0 || count == 0 || input.len() != 4 + spi_size * count {
        return Err(ProtocolError::Protocol(
            "invalid IKEv2 Delete payload".into(),
        ));
    }
    let mut spis = Vec::with_capacity(count);
    for index in 0..count {
        let start = 4 + index * spi_size;
        spis.push(input[start..start + spi_size].to_vec());
    }
    Ok((protocol_id, spis))
}

/// Encode a Delete payload body.
pub fn encode_delete(protocol_id: u8, spis: &[Vec<u8>]) -> Result<Vec<u8>> {
    if protocol_id == protocol_id::IKE {
        if !spis.is_empty() {
            return Err(ProtocolError::Protocol(
                "IKE SA Delete payload must not carry SPIs".into(),
            ));
        }
        return Ok(vec![protocol_id::IKE, 0, 0, 0]);
    }
    let spi_size = spis.first().map_or(0, Vec::len);
    if spis.is_empty()
        || spi_size == 0
        || spi_size > u8::MAX as usize
        || spis.len() > u16::MAX as usize
        || spis.iter().any(|spi| spi.len() != spi_size)
        || ((protocol_id == protocol_id::ESP || protocol_id == protocol_id::AH) && spi_size != 4)
    {
        return Err(ProtocolError::Protocol(
            "invalid IKEv2 Delete payload".into(),
        ));
    }
    let mut out = Vec::with_capacity(4 + spi_size * spis.len());
    out.push(protocol_id);
    out.push(spi_size as u8);
    out.extend_from_slice(&(spis.len() as u16).to_be_bytes());
    for spi in spis {
        out.extend_from_slice(spi);
    }
    Ok(out)
}

/// Encode a simple identification payload body (without generic header).
pub fn identification_body(id_type: u8, data: &[u8]) -> Result<Vec<u8>> {
    encode_identification(&super::Identification {
        id_type,
        data: data.to_vec(),
    })
}

fn encode_payload_list(payloads: &[OwnedPayload]) -> Result<Vec<u8>> {
    if payloads.len() > 255 {
        return Err(ProtocolError::Protocol(
            "invalid encrypted IKE payload count".into(),
        ));
    }
    let mut out = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let next = payloads.get(index + 1).map_or(payload::NONE, |p| p.kind);
        let len = payload.body.len() + 4;
        if len > u16::MAX as usize {
            return Err(ProtocolError::Protocol("IKE payload is too large".into()));
        }
        out.push(next);
        out.push(if payload.critical { 0x80 } else { 0 });
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&payload.body);
    }
    Ok(out)
}

fn decode_payload_list<'a>(first: u8, body: &'a [u8]) -> Result<Vec<Payload<'a>>> {
    let mut payloads = Vec::new();
    let mut next = first;
    let mut offset = 0;
    while next != payload::NONE {
        if offset + 4 > body.len() {
            return Err(ProtocolError::Protocol(
                "truncated IKE payload header".into(),
            ));
        }
        let following = body[offset];
        let flags = body[offset + 1];
        if flags & 0x7f != 0 {
            return Err(ProtocolError::Protocol(
                "IKE payload reserved bits are set".into(),
            ));
        }
        let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        if len < 4 || offset + len > body.len() {
            return Err(ProtocolError::Protocol("invalid IKE payload length".into()));
        }
        payloads.push(Payload {
            kind: next,
            critical: flags & 0x80 != 0,
            next: following,
            body: &body[offset + 4..offset + len],
        });
        offset += len;
        next = following;
    }
    if offset != body.len() {
        return Err(ProtocolError::Protocol(
            "trailing bytes after IKE payload chain".into(),
        ));
    }
    Ok(payloads)
}

fn owned(payloads: &[Payload<'_>]) -> Vec<OwnedPayload> {
    payloads
        .iter()
        .map(|p| OwnedPayload {
            kind: p.kind,
            critical: p.critical,
            body: p.body.to_vec(),
        })
        .collect()
}

/// Encrypt+authenticate `inner` into a complete IKEv2 message protected by
/// the IKE SA keys. `encryption_key` and `integrity_key` correspond to the
/// sender direction (SK_ei/SK_ai for initiator, SK_er/SK_ar for responder).
pub fn encode_encrypted(
    header: Header,
    suite: &Suite,
    encryption_key: &[u8],
    integrity_key: &[u8],
    inner: &[OwnedPayload],
) -> Result<Vec<u8>> {
    encode_encrypted_with_fill(
        header,
        suite,
        encryption_key,
        integrity_key,
        inner,
        &mut |bytes| crate::protocol::random::fill(bytes),
    )
}

/// Encrypt an IKEv2 message with caller-provided board entropy.
pub fn encode_encrypted_with_rng<R: EntropySource>(
    header: Header,
    suite: &Suite,
    encryption_key: &[u8],
    integrity_key: &[u8],
    inner: &[OwnedPayload],
    random: &mut R,
) -> Result<Vec<u8>> {
    encode_encrypted_with_fill(
        header,
        suite,
        encryption_key,
        integrity_key,
        inner,
        &mut |bytes| random.fill_bytes(bytes),
    )
}

fn encode_encrypted_with_fill(
    header: Header,
    suite: &Suite,
    encryption_key: &[u8],
    integrity_key: &[u8],
    inner: &[OwnedPayload],
    fill: &mut impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    // An INFORMATIONAL exchange (for example DPD) may carry zero inner
    // payloads; in that case the Encrypted payload's Next Payload is NONE.
    let inner_bytes = encode_payload_list(inner)?;
    let first_kind = inner.first().map_or(payload::NONE, |p| p.kind);
    let enc = suite.encryption;
    if enc.is_aead() {
        let iv_len = enc.iv_len();
        let tag_len = enc.tag_len();
        let sk_len = 4 + iv_len + inner_bytes.len() + 1 + tag_len;
        let total = HEADER_LEN + sk_len;
        if total > u16::MAX as usize {
            return Err(ProtocolError::Protocol("IKEv2 message is too large".into()));
        }
        let mut header = header;
        header.next_payload = payload::ENCRYPTED;
        let placeholder = header;
        let mut full_header = Vec::with_capacity(total);
        placeholder.encode(&mut full_header, total)?;
        full_header.push(first_kind);
        full_header.push(0);
        full_header.extend_from_slice(&(sk_len as u16).to_be_bytes());
        let aad = full_header.clone();
        let mut iv = [0u8; 8];
        fill(&mut iv)?;
        let mut plaintext = Vec::with_capacity(inner_bytes.len() + 1);
        plaintext.extend_from_slice(&inner_bytes);
        plaintext.push(0); // Pad Length = 0.
        let sealed = aead_seal(enc, encryption_key, &iv, &plaintext, &aad)?;
        full_header.extend_from_slice(&iv);
        full_header.extend_from_slice(&sealed);
        Ok(full_header)
    } else {
        let block = enc.block_size();
        let integ = suite
            .integrity
            .ok_or_else(|| ProtocolError::Protocol("missing integrity transform".into()))?;
        let mac_len = integ.mac_len();
        let pad_len = (block - ((inner_bytes.len() + 1) % block)) % block;
        let cipher_len = inner_bytes.len() + pad_len + 1;
        let sk_len = 4 + block + cipher_len + mac_len;
        let total = HEADER_LEN + sk_len;
        if total > u16::MAX as usize {
            return Err(ProtocolError::Protocol("IKEv2 message is too large".into()));
        }
        let mut header = header;
        header.next_payload = payload::ENCRYPTED;
        let mut message = Vec::with_capacity(total);
        header.encode(&mut message, total)?;
        message.push(first_kind);
        message.push(0);
        message.extend_from_slice(&(sk_len as u16).to_be_bytes());
        let mut iv = [0u8; 16];
        fill(&mut iv)?;
        message.extend_from_slice(&iv);
        let mut plaintext = Vec::with_capacity(cipher_len);
        plaintext.extend_from_slice(&inner_bytes);
        plaintext.resize(plaintext.len() + pad_len, 0);
        plaintext.push(pad_len as u8);
        cbc_encrypt(enc, encryption_key, &iv, &mut plaintext)?;
        message.extend_from_slice(&plaintext);
        let mac = integ.mac(integrity_key, &message);
        message.extend_from_slice(&mac);
        Ok(message)
    }
}

/// Verify and decrypt an IKEv2 message carrying an Encrypted payload.
/// Returns the header and the inner payloads.
pub fn decode_encrypted(
    input: &[u8],
    suite: &Suite,
    encryption_key: &[u8],
    integrity_key: &[u8],
) -> Result<(Header, Vec<OwnedPayload>)> {
    let packet = super::decode(input)?;
    let header = packet.header;
    let payloads = packet.payloads;
    let Some((last_index, sk)) = payloads.iter().enumerate().next_back() else {
        return Err(ProtocolError::Protocol(
            "IKEv2 message has no payloads".into(),
        ));
    };
    if sk.kind != payload::ENCRYPTED
        || payloads[..last_index]
            .iter()
            .any(|p| p.kind == payload::ENCRYPTED)
    {
        return Err(ProtocolError::Protocol(
            "IKEv2 Encrypted payload must be the only/last payload".into(),
        ));
    }
    // Locate the start of the SK payload in the wire message. An Encrypted
    // payload with no inner payloads (sk.next == NONE) is valid and decodes
    // to an empty payload list.
    let mut offset = HEADER_LEN;
    let mut next = header.next_payload;
    let mut sk_header_start = None;
    while next != payload::NONE {
        if offset + 4 > input.len() {
            return Err(ProtocolError::Protocol(
                "truncated IKE payload header".into(),
            ));
        }
        let following = input[offset];
        let len = u16::from_be_bytes([input[offset + 2], input[offset + 3]]) as usize;
        if next == payload::ENCRYPTED {
            sk_header_start = Some(offset);
            break;
        }
        offset += len;
        next = following;
    }
    let sk_start = sk_header_start
        .ok_or_else(|| ProtocolError::Protocol("missing IKEv2 Encrypted payload".into()))?;
    let sk_bytes = &input[sk_start + 4..];
    let enc = suite.encryption;
    let plaintext = if enc.is_aead() {
        if sk_bytes.len() < 8 + 16 {
            return Err(ProtocolError::Protocol(
                "truncated IKEv2 AEAD encrypted payload".into(),
            ));
        }
        let aad = &input[..sk_start + 4];
        aead_open(enc, encryption_key, &sk_bytes[..8], &sk_bytes[8..], aad)?
    } else {
        let integ = suite
            .integrity
            .ok_or_else(|| ProtocolError::Protocol("missing integrity transform".into()))?;
        let mac_len = integ.mac_len();
        if sk_bytes.len() < 16 + mac_len || !(sk_bytes.len() - mac_len).is_multiple_of(16) {
            return Err(ProtocolError::Protocol(
                "invalid IKEv2 CBC encrypted payload length".into(),
            ));
        }
        let mac_offset = input.len() - mac_len;
        let expected = integ.mac(integrity_key, &input[..mac_offset]);
        if !ct_eq(&expected, &input[mac_offset..]) {
            return Err(ProtocolError::Protocol(
                "IKEv2 integrity check failed".into(),
            ));
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&sk_bytes[..16]);
        let mut cipher = sk_bytes[16..sk_bytes.len() - mac_len].to_vec();
        cbc_decrypt(enc, encryption_key, &iv, &mut cipher)?;
        let pad_len = *cipher
            .last()
            .ok_or_else(|| ProtocolError::Protocol("empty IKEv2 CBC plaintext".into()))?
            as usize;
        if pad_len + 1 > cipher.len() {
            return Err(ProtocolError::Protocol("invalid IKEv2 CBC padding".into()));
        }
        cipher.truncate(cipher.len() - 1 - pad_len);
        cipher
    };
    // Strip the Pad Length byte for AEAD modes as well.
    let (inner_bytes, pad_len) = if enc.is_aead() {
        let (last, rest) = plaintext
            .split_last()
            .ok_or_else(|| ProtocolError::Protocol("empty IKEv2 AEAD plaintext".into()))?;
        (rest.to_vec(), *last as usize)
    } else {
        (plaintext, 0)
    };
    if pad_len > 255 || pad_len > inner_bytes.len() {
        return Err(ProtocolError::Protocol(
            "invalid IKEv2 encrypted padding".into(),
        ));
    }
    let inner = &inner_bytes[..inner_bytes.len() - pad_len];
    let decoded = decode_payload_list(sk.next, inner)?;
    Ok((header, owned(&decoded)))
}

/// Build a Notify payload (owned) from fields.
pub fn notify_payload(
    protocol_id: u8,
    spi: Vec<u8>,
    notify_type: u16,
    data: Vec<u8>,
) -> Result<OwnedPayload> {
    Ok(OwnedPayload::new(
        payload::NOTIFY,
        Notify::new(protocol_id, spi, notify_type, data).encode()?,
    ))
}

/// Parse all Notify payloads in a decoded payload slice.
pub fn notifies(payloads: &[Payload<'_>]) -> Result<Vec<Notify>> {
    payloads
        .iter()
        .filter(|p| p.kind == payload::NOTIFY)
        .map(|p| Notify::decode(p.body))
        .collect()
}

/// Compute the initiator/responder signed octets for IKE_AUTH.
pub fn signed_octets(
    initiator: bool,
    sa_init_message: &[u8],
    peer_nonce: &[u8],
    prf: Prf,
    sk_p: &[u8],
    id_body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(sa_init_message.len() + peer_nonce.len() + prf.output_len());
    out.extend_from_slice(sa_init_message);
    out.extend_from_slice(peer_nonce);
    out.extend_from_slice(&prf.mac(sk_p, id_body));
    let _ = initiator;
    out
}

/// Shared-key AUTH data: `prf(prf(psk, "Key Pad for IKEv2"), signed_octets)`.
pub fn psk_auth(prf: Prf, psk: &[u8], signed_octets: &[u8]) -> Vec<u8> {
    let pad = prf.mac(psk, b"Key Pad for IKEv2");
    prf.mac(&pad, signed_octets)
}

/// Helper to encode an SA payload as an OwnedPayload.
pub fn sa_payload(suite: &Suite, protocol_id: u8, number: u8, spi: u32) -> Result<OwnedPayload> {
    let proposal = if protocol_id == protocol_id::IKE {
        suite.ike_proposal(number)
    } else {
        suite.esp_proposal(number, spi)
    };
    Ok(OwnedPayload::new(
        payload::SECURITY_ASSOCIATION,
        encode_sa(&[proposal])?,
    ))
}

/// Helper to build an IKEv2 nonce payload with random 32-byte nonce.
pub fn random_nonce() -> Result<(Vec<u8>, OwnedPayload)> {
    random_nonce_with_fill(&mut |bytes| crate::protocol::random::fill(bytes))
}

/// Build an IKEv2 nonce payload with caller-provided board entropy.
pub fn random_nonce_with_rng<R: EntropySource>(random: &mut R) -> Result<(Vec<u8>, OwnedPayload)> {
    random_nonce_with_fill(&mut |bytes| random.fill_bytes(bytes))
}

fn random_nonce_with_fill(
    fill: &mut impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<(Vec<u8>, OwnedPayload)> {
    let mut nonce = vec![0u8; 32];
    fill(&mut nonce)?;
    Ok((nonce.clone(), OwnedPayload::new(payload::NONCE, nonce)))
}

/// Parse the selected suite from an SA payload body.
pub fn parse_selected_suite(
    body: &[u8],
    protocol_id: u8,
    require_dh: bool,
) -> Result<(Suite, Proposal)> {
    let proposals = super::decode_sa(body)?;
    if proposals.len() != 1 {
        return Err(ProtocolError::Protocol(
            "IKEv2 responder must select exactly one proposal".into(),
        ));
    }
    let proposal = proposals[0].clone();
    let suite = Suite::from_proposal(&proposal, protocol_id, require_dh)?;
    Ok((suite, proposal))
}

/// Extract the selected IKE suite from a SA_INIT response.
pub fn parse_ike_suite(sa_body: &[u8]) -> Result<Suite> {
    parse_selected_suite(sa_body, protocol_id::IKE, true).map(|(suite, _)| suite)
}

/// Extract the selected ESP suite from an IKE_AUTH or CREATE_CHILD_SA response.
pub fn parse_esp_suite(sa_body: &[u8], parent_prf: Prf) -> Result<(Suite, u32)> {
    let (suite, proposal) = parse_selected_suite(sa_body, protocol_id::ESP, false)?;
    if proposal.spi.len() != 4 {
        return Err(ProtocolError::Protocol(
            "ESP proposal must carry a 4-byte SPI".into(),
        ));
    }
    Ok((
        Suite {
            prf: parent_prf,
            ..suite
        },
        u32::from_be_bytes(proposal.spi[..4].try_into().unwrap()),
    ))
}

/// Ensure a slice has a single payload of the requested kind and return it.
pub fn single_payload<'a>(payloads: &'a [Payload<'a>], kind: u8) -> Result<&'a [u8]> {
    let mut found = None;
    for p in payloads {
        if p.kind == kind {
            if found.is_some() {
                return Err(ProtocolError::Protocol(format!(
                    "duplicate IKEv2 payload {kind}"
                )));
            }
            found = Some(p.body);
        }
    }
    found.ok_or_else(|| ProtocolError::Protocol(format!("missing IKEv2 payload {kind}")))
}

/// Return the first payload of the given kind, if present.
pub fn find_payload<'a>(payloads: &'a [Payload<'a>], kind: u8) -> Option<&'a [u8]> {
    payloads.iter().find(|p| p.kind == kind).map(|p| p.body)
}

/// Build a NAT detection hash: SHA1(spi_i || spi_r || ip || port).
pub fn nat_detection_hash(spi_i: u64, spi_r: u64, addr: core::net::SocketAddr) -> Vec<u8> {
    use crate::crypto::digest::Digest;
    use crate::crypto::hash::Sha1;
    let mut sha = Sha1::new();
    sha.update(&spi_i.to_be_bytes());
    sha.update(&spi_r.to_be_bytes());
    match addr.ip() {
        core::net::IpAddr::V4(ip) => sha.update(&ip.octets()),
        core::net::IpAddr::V6(ip) => sha.update(&ip.octets()),
    }
    sha.update(&addr.port().to_be_bytes());
    sha.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ikev2::params::{Encryption, Integrity, Prf};

    fn header() -> Header {
        Header {
            initiator_spi: 1,
            responder_spi: 2,
            next_payload: 0,
            version: super::super::VERSION_2_0,
            exchange_type: super::super::EXCHANGE_IKE_AUTH,
            flags: 0x08,
            message_id: 1,
        }
    }

    #[test]
    fn notify_ts_cp_delete_round_trip() {
        let n = Notify::new(0, vec![], notify::USE_TRANSPORT_MODE, vec![]);
        assert_eq!(Notify::decode(&n.encode().unwrap()).unwrap(), n);
        let selectors = vec![
            TrafficSelector::ipv4([10, 0, 0, 0], [10, 0, 0, 255], 0, 0, 65535),
            TrafficSelector::ipv6([0; 16], [0xff; 16], 6, 0, 65535),
        ];
        let body = encode_traffic_selectors(&selectors).unwrap();
        assert_eq!(decode_traffic_selectors(&body).unwrap(), selectors);
        let cp = encode_config_payload(
            cp_type::REQUEST,
            &[ConfigAttribute {
                type_id: cp_attr::INTERNAL_IP4_ADDRESS,
                value: vec![0; 4],
            }],
        )
        .unwrap();
        let (kind, attrs) = decode_config_payload(&cp).unwrap();
        assert_eq!(kind, cp_type::REQUEST);
        assert_eq!(attrs[0].type_id, cp_attr::INTERNAL_IP4_ADDRESS);
        let del = encode_delete(protocol_id::ESP, &[vec![1, 2, 3, 4]]).unwrap();
        assert_eq!(
            decode_delete(&del).unwrap(),
            (protocol_id::ESP, vec![vec![1, 2, 3, 4]])
        );
        let ike_delete = encode_delete(protocol_id::IKE, &[]).unwrap();
        assert_eq!(ike_delete, [protocol_id::IKE, 0, 0, 0]);
        assert_eq!(
            decode_delete(&ike_delete).unwrap(),
            (protocol_id::IKE, Vec::new())
        );
        assert!(encode_delete(protocol_id::IKE, &[vec![1, 2, 3, 4]]).is_err());
        assert!(decode_delete(&[protocol_id::IKE, 4, 0, 1, 1, 2, 3, 4]).is_err());
    }

    #[test]
    fn encrypted_messages_round_trip_all_profiles() {
        let suites = [
            Suite {
                encryption: Encryption::AesGcm128,
                prf: Prf::HmacSha256,
                integrity: None,
                dh_group: Some(31),
            },
            Suite {
                encryption: Encryption::AesGcm256,
                prf: Prf::HmacSha256,
                integrity: None,
                dh_group: Some(31),
            },
            Suite {
                encryption: Encryption::AesCbc256,
                prf: Prf::HmacSha256,
                integrity: Some(Integrity::HmacSha256_128),
                dh_group: Some(14),
            },
        ];
        for suite in suites {
            let enc_key = vec![0x11u8; suite.encryption.key_material_len()];
            let integ_key = vec![0x22u8; suite.integrity.map_or(0, |i| i.key_len())];
            let inner = vec![
                OwnedPayload::new(payload::IDENTIFICATION_INITIATOR, vec![1, 2, 3]),
                OwnedPayload::new(payload::AUTHENTICATION, vec![4, 5, 6, 7]),
            ];
            let message = encode_encrypted(header(), &suite, &enc_key, &integ_key, &inner).unwrap();
            let (decoded_header, decoded) =
                decode_encrypted(&message, &suite, &enc_key, &integ_key).unwrap();
            assert_eq!(decoded_header.message_id, 1);
            assert_eq!(decoded, inner);

            let mut tampered = message.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(decode_encrypted(&tampered, &suite, &enc_key, &integ_key).is_err());
        }
    }

    #[test]
    fn psk_auth_is_deterministic_and_keyed() {
        let a = psk_auth(Prf::HmacSha256, b"secret", b"signed");
        let b = psk_auth(Prf::HmacSha256, b"secret", b"signed");
        let c = psk_auth(Prf::HmacSha256, b"other", b"signed");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
    }
}
