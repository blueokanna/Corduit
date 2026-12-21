//! Bounded IKEv2 packet and security-association codecs.
//!
//! This module only handles the RFC 7296 wire representation. Session state,
//! authentication and ESP are deliberately kept above the codec so malformed
//! network input cannot mutate a live security association. Every length is
//! checked before slicing, and encoders reject values that cannot be represented
//! by the protocol's 16-bit length fields.

use alloc::string::ToString;
use alloc::vec::Vec;

use super::error::{ProtocolError, Result};
use crate::crypto::aead::{Aead, AesGcm};
use crate::crypto::hash::Sha256;
use crate::crypto::mac::Hmac;

pub mod dh;
pub mod esp;
pub mod message;
pub mod params;
#[cfg(feature = "std")]
pub mod session;

/// IKEv2's fixed header size.
pub const HEADER_LEN: usize = 28;
/// Maximum representable IKE message length.
pub const MAX_PACKET_LEN: usize = u16::MAX as usize;
/// Upper bound for one PRF+ expansion requested by a security association.
pub const MAX_PRF_OUTPUT: usize = 4096;
/// Maximum plaintext accepted inside one encrypted IKE payload.
pub const MAX_ENCRYPTED_PLAINTEXT: usize = MAX_PACKET_LEN - HEADER_LEN - 4 - 8 - 16;
/// IKEv2 version 2.0.
pub const VERSION_2_0: u8 = 0x20;

/// IKEv2 exchange types from RFC 7296 section 3.1.
pub const EXCHANGE_IKE_SA_INIT: u8 = 34;
pub const EXCHANGE_IKE_AUTH: u8 = 35;
pub const EXCHANGE_CREATE_CHILD_SA: u8 = 36;
pub const EXCHANGE_INFORMATIONAL: u8 = 37;

/// IKE payload type identifiers.
pub mod payload {
    pub const NONE: u8 = 0;
    pub const SECURITY_ASSOCIATION: u8 = 33;
    pub const KEY_EXCHANGE: u8 = 34;
    pub const IDENTIFICATION_INITIATOR: u8 = 35;
    pub const IDENTIFICATION_RESPONDER: u8 = 36;
    pub const CERTIFICATE: u8 = 37;
    pub const CERTIFICATE_REQUEST: u8 = 38;
    pub const AUTHENTICATION: u8 = 39;
    pub const NONCE: u8 = 40;
    pub const NOTIFY: u8 = 41;
    pub const DELETE: u8 = 42;
    pub const VENDOR_ID: u8 = 43;
    pub const TRAFFIC_SELECTOR_INITIATOR: u8 = 44;
    pub const TRAFFIC_SELECTOR_RESPONDER: u8 = 45;
    pub const ENCRYPTED: u8 = 46;
    pub const CONFIGURATION: u8 = 47;
    pub const EAP: u8 = 48;
}

/// Transform types in an SA proposal.
pub mod transform {
    pub const ENCRYPTION: u8 = 1;
    pub const PSEUDO_RANDOM_FUNCTION: u8 = 2;
    pub const INTEGRITY: u8 = 3;
    pub const DIFFIE_HELLMAN: u8 = 4;
    pub const EXTENDED_SEQUENCE_NUMBERS: u8 = 5;
}

/// A decoded IKEv2 fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub initiator_spi: u64,
    pub responder_spi: u64,
    pub next_payload: u8,
    pub version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: u32,
}

impl Header {
    pub(crate) fn decode(input: &[u8]) -> Result<(Self, usize)> {
        if input.len() < HEADER_LEN {
            return Err(ProtocolError::Protocol("truncated IKEv2 header".into()));
        }
        let length = u32::from_be_bytes(input[24..28].try_into().unwrap()) as usize;
        if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&length) || length > input.len() {
            return Err(ProtocolError::Protocol(
                "invalid IKEv2 message length".into(),
            ));
        }
        let header = Self {
            initiator_spi: u64::from_be_bytes(input[0..8].try_into().unwrap()),
            responder_spi: u64::from_be_bytes(input[8..16].try_into().unwrap()),
            next_payload: input[16],
            version: input[17],
            exchange_type: input[18],
            flags: input[19],
            message_id: u32::from_be_bytes(input[20..24].try_into().unwrap()),
        };
        if header.version >> 4 != 2 {
            return Err(ProtocolError::Protocol("unsupported IKE version".into()));
        }
        Ok((header, length))
    }

    fn encode(&self, output: &mut Vec<u8>, length: usize) -> Result<()> {
        if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&length) {
            return Err(ProtocolError::Protocol("IKEv2 message is too large".into()));
        }
        if self.version >> 4 != 2 {
            return Err(ProtocolError::Protocol("unsupported IKE version".into()));
        }
        output.extend_from_slice(&self.initiator_spi.to_be_bytes());
        output.extend_from_slice(&self.responder_spi.to_be_bytes());
        output.extend_from_slice(&[
            self.next_payload,
            self.version,
            self.exchange_type,
            self.flags,
        ]);
        output.extend_from_slice(&self.message_id.to_be_bytes());
        output.extend_from_slice(&(length as u32).to_be_bytes());
        Ok(())
    }
}

/// One decoded generic IKE payload. The body excludes the four-byte generic
/// payload header and borrows the original packet buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload<'a> {
    pub kind: u8,
    pub critical: bool,
    pub next: u8,
    pub body: &'a [u8],
}

/// A decoded IKEv2 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    pub header: Header,
    pub payloads: Vec<Payload<'a>>,
}

/// Decode one complete IKEv2 message. The input must contain exactly the
/// message declared by its header. Callers reading into a larger buffer must
/// slice it to the received datagram length first.
pub fn decode(input: &[u8]) -> Result<Packet<'_>> {
    let (header, length) = Header::decode(input)?;
    if length != input.len() {
        return Err(ProtocolError::Protocol(
            "trailing bytes after IKE message".into(),
        ));
    }
    let message = &input[..length];
    let mut payloads = Vec::new();
    let mut next = header.next_payload;
    let mut offset = HEADER_LEN;
    while next != payload::NONE {
        if offset + 4 > message.len() {
            return Err(ProtocolError::Protocol(
                "truncated IKE payload header".into(),
            ));
        }
        let following = message[offset];
        let flags = message[offset + 1];
        if flags & 0x7f != 0 {
            return Err(ProtocolError::Protocol(
                "IKE payload reserved bits are set".into(),
            ));
        }
        let payload_len = u16::from_be_bytes([message[offset + 2], message[offset + 3]]) as usize;
        if payload_len < 4 || offset + payload_len > message.len() {
            return Err(ProtocolError::Protocol("invalid IKE payload length".into()));
        }
        let encrypted = next == payload::ENCRYPTED;
        payloads.push(Payload {
            kind: next,
            critical: flags & 0x80 != 0,
            next: following,
            body: &message[offset + 4..offset + payload_len],
        });
        offset += payload_len;
        if encrypted {
            if offset != message.len() {
                return Err(ProtocolError::Protocol(
                    "trailing bytes after encrypted IKE payload".into(),
                ));
            }
            next = payload::NONE;
        } else {
            next = following;
        }
    }
    if offset != message.len() {
        return Err(ProtocolError::Protocol(
            "trailing bytes after IKE payload chain".into(),
        ));
    }
    Ok(Packet { header, payloads })
}

/// An owned payload used while constructing an IKE message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPayload {
    pub kind: u8,
    pub critical: bool,
    pub body: Vec<u8>,
}

impl OwnedPayload {
    pub fn new(kind: u8, body: Vec<u8>) -> Self {
        Self {
            kind,
            critical: false,
            body,
        }
    }

    pub fn critical(mut self) -> Self {
        self.critical = true;
        self
    }
}

/// Encode a complete IKEv2 packet and derive the generic payload chain from
/// the order of `payloads`.
pub fn encode(header: Header, payloads: &[OwnedPayload]) -> Result<Vec<u8>> {
    if payloads.len() > 255 {
        return Err(ProtocolError::Protocol("too many IKE payloads".into()));
    }
    let body_len = payloads.iter().try_fold(0usize, |size, payload| {
        let length = payload
            .body
            .len()
            .checked_add(4)
            .ok_or_else(|| ProtocolError::Protocol("IKE payload length overflow".into()))?;
        if length > u16::MAX as usize {
            return Err(ProtocolError::Protocol("IKE payload is too large".into()));
        }
        size.checked_add(length)
            .ok_or_else(|| ProtocolError::Protocol("IKE message length overflow".into()))
    })?;
    let total = HEADER_LEN
        .checked_add(body_len)
        .ok_or_else(|| ProtocolError::Protocol("IKE message length overflow".into()))?;
    let mut output = Vec::with_capacity(total);
    let mut header = header;
    header.next_payload = payloads
        .first()
        .map_or(payload::NONE, |payload| payload.kind);
    header.encode(&mut output, total)?;
    for (index, payload) in payloads.iter().enumerate() {
        if payload.kind == payload::NONE {
            return Err(ProtocolError::Protocol(
                "IKE payload type NONE cannot be encoded as a payload".into(),
            ));
        }
        let next = payloads
            .get(index + 1)
            .map_or(payload::NONE, |payload| payload.kind);
        let length = payload.body.len() + 4;
        output.extend_from_slice(&[next, if payload.critical { 0x80 } else { 0 }]);
        output.extend_from_slice(&(length as u16).to_be_bytes());
        output.extend_from_slice(&payload.body);
    }
    Ok(output)
}

fn encode_payload_bytes(payloads: &[OwnedPayload]) -> Result<Vec<u8>> {
    if payloads.is_empty() || payloads.len() > 255 {
        return Err(ProtocolError::Protocol(
            "encrypted IKE payload chain is empty or too long".into(),
        ));
    }
    let mut output = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        if payload.kind == payload::NONE || payload.body.len() > u16::MAX as usize - 4 {
            return Err(ProtocolError::Protocol(
                "invalid encrypted IKE payload".into(),
            ));
        }
        let next = payloads
            .get(index + 1)
            .map_or(payload::NONE, |next| next.kind);
        let length = payload.body.len() + 4;
        output.extend_from_slice(&[next, if payload.critical { 0x80 } else { 0 }]);
        output.extend_from_slice(&(length as u16).to_be_bytes());
        output.extend_from_slice(&payload.body);
    }
    Ok(output)
}

fn decode_payload_bytes(input: &[u8], first: u8) -> Result<Vec<OwnedPayload>> {
    if first == payload::NONE || input.is_empty() {
        return Err(ProtocolError::Protocol(
            "empty encrypted IKE payload chain".into(),
        ));
    }
    let mut output = Vec::new();
    let mut next = first;
    let mut offset = 0usize;
    while next != payload::NONE {
        if output.len() == 255 || input.len() - offset < 4 {
            return Err(ProtocolError::Protocol(
                "invalid encrypted IKE payload chain".into(),
            ));
        }
        let following = input[offset];
        let flags = input[offset + 1];
        if flags & 0x7f != 0 {
            return Err(ProtocolError::Protocol(
                "encrypted IKE payload reserved bits are set".into(),
            ));
        }
        let length = u16::from_be_bytes([input[offset + 2], input[offset + 3]]) as usize;
        if length < 4 || length > input.len() - offset {
            return Err(ProtocolError::Protocol(
                "invalid encrypted IKE payload length".into(),
            ));
        }
        output.push(OwnedPayload {
            kind: next,
            critical: flags & 0x80 != 0,
            body: input[offset + 4..offset + length].to_vec(),
        });
        offset += length;
        next = following;
    }
    if offset != input.len() {
        return Err(ProtocolError::Protocol(
            "trailing bytes in encrypted IKE payload chain".into(),
        ));
    }
    Ok(output)
}

/// Encrypt an IKEv2 SK payload with AES-GCM as specified by RFC 5282.
///
/// `key` is the AES key prefix selected from `SK_ei` or `SK_er`, `salt` is the
/// four-byte implicit nonce prefix, and `iv` is the unique eight-byte explicit
/// IV. The caller must provide a monotonically increasing or otherwise unique
/// IV for each message under the same key.
pub fn encrypt_sk_aes_gcm(
    mut header: Header,
    unencrypted: &[OwnedPayload],
    encrypted: &[OwnedPayload],
    key: &[u8],
    salt: [u8; 4],
    iv: [u8; 8],
) -> Result<Vec<u8>> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(ProtocolError::Protocol(
            "invalid IKE AES-GCM key length".into(),
        ));
    }
    if encrypted.is_empty() {
        return Err(ProtocolError::Protocol(
            "IKE SK payload must contain an inner payload".into(),
        ));
    }
    let inner = encode_payload_bytes(encrypted)?;
    if inner.len() > MAX_ENCRYPTED_PLAINTEXT - 1 {
        return Err(ProtocolError::Protocol(
            "IKE encrypted payload is too large".into(),
        ));
    }
    let mut plaintext = inner;
    plaintext.push(0);
    let body_len = 8usize
        .checked_add(plaintext.len())
        .and_then(|length| length.checked_add(16))
        .ok_or_else(|| ProtocolError::Protocol("IKE encrypted payload overflow".into()))?;
    let mut outer = unencrypted.to_vec();
    outer.push(OwnedPayload::new(payload::ENCRYPTED, vec![0; body_len]));
    header.next_payload = outer[0].kind;
    let mut packet = encode(header, &outer)?;
    let sk_offset = packet
        .len()
        .checked_sub(body_len)
        .ok_or_else(|| ProtocolError::Protocol("IKE SK payload offset overflow".into()))?;
    // The generic SK header carries the first payload hidden inside SK.
    packet[sk_offset - 4] = encrypted[0].kind;
    let aad_end = sk_offset;
    let aad = &packet[..aad_end];
    let cipher =
        AesGcm::new(key).map_err(|_| ProtocolError::Crypto("invalid AES-GCM key length".into()))?;
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&salt);
    nonce[4..].copy_from_slice(&iv);
    let ciphertext = cipher
        .encrypt(&nonce, &plaintext, aad)
        .map_err(|error| ProtocolError::Crypto(error.to_string()))?;
    packet[sk_offset..sk_offset + 8].copy_from_slice(&iv);
    packet[sk_offset + 8..].copy_from_slice(&ciphertext);
    Ok(packet)
}

/// Decrypt and validate the final SK payload of an AES-GCM IKEv2 message.
///
/// The returned payloads own their buffers so the caller can discard the
/// received datagram immediately after authentication succeeds.
pub fn decrypt_sk_aes_gcm(
    input: &[u8],
    key: &[u8],
    salt: [u8; 4],
) -> Result<(Header, Vec<OwnedPayload>)> {
    let packet = decode(input)?;
    let encrypted = packet
        .payloads
        .last()
        .filter(|payload| payload.kind == payload::ENCRYPTED)
        .ok_or_else(|| ProtocolError::Protocol("IKE SK payload is not final".into()))?;
    if encrypted.body.len() < 8 + 16 + 1 || !matches!(key.len(), 16 | 24 | 32) {
        return Err(ProtocolError::Protocol("invalid IKE SK payload".into()));
    }
    let sk_offset = input.len() - encrypted.body.len();
    let aad_end = sk_offset;
    if aad_end > input.len() {
        return Err(ProtocolError::Protocol(
            "invalid IKE SK associated data".into(),
        ));
    }
    let iv: [u8; 8] = encrypted.body[..8]
        .try_into()
        .map_err(|_| ProtocolError::Protocol("invalid IKE SK IV".into()))?;
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&salt);
    nonce[4..].copy_from_slice(&iv);
    let cipher =
        AesGcm::new(key).map_err(|_| ProtocolError::Crypto("invalid AES-GCM key length".into()))?;
    let plaintext = cipher
        .decrypt(&nonce, &encrypted.body[8..], &input[..aad_end])
        .map_err(|error| ProtocolError::Crypto(error.to_string()))?;
    let pad_len = *plaintext
        .last()
        .ok_or_else(|| ProtocolError::Protocol("missing IKE SK pad length".into()))?
        as usize;
    if pad_len + 1 > plaintext.len() {
        return Err(ProtocolError::Protocol("invalid IKE SK padding".into()));
    }
    let end = plaintext.len() - pad_len - 1;
    let first = input[sk_offset - 4];
    Ok((
        packet.header,
        decode_payload_bytes(&plaintext[..end], first)?,
    ))
}

/// One IKEv2 transform attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub type_id: u16,
    pub value: Vec<u8>,
}

/// One transform in an SA proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transform {
    pub type_id: u8,
    pub transform_id: u16,
    pub attributes: Vec<Attribute>,
}

/// One proposal in an SA payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub number: u8,
    pub protocol_id: u8,
    pub spi: Vec<u8>,
    pub transforms: Vec<Transform>,
}

/// Decode the body of an SA payload into proposals and transforms.
pub fn decode_sa(input: &[u8]) -> Result<Vec<Proposal>> {
    let mut cursor = Cursor::new(input);
    let mut proposals = Vec::new();
    let mut previous_number = 0u8;
    while cursor.remaining() != 0 {
        if cursor.remaining() < 8 {
            return Err(ProtocolError::Protocol("truncated IKE proposal".into()));
        }
        let next = cursor.u8()?;
        cursor.u8()?;
        let length = cursor.u16()? as usize;
        if length < 8 || length > cursor.remaining() + 4 {
            return Err(ProtocolError::Protocol(
                "invalid IKE proposal length".into(),
            ));
        }
        let proposal_start = cursor.position();
        let number = cursor.u8()?;
        let protocol_id = cursor.u8()?;
        let spi_size = cursor.u8()? as usize;
        let transform_count = cursor.u8()? as usize;
        let spi = cursor.take(spi_size)?.to_vec();
        let mut transforms = Vec::with_capacity(transform_count);
        while cursor.position() - proposal_start < length - 4 {
            if transforms.len() == transform_count || cursor.remaining() < 8 {
                return Err(ProtocolError::Protocol(
                    "invalid IKE transform count".into(),
                ));
            }
            let transform_next = cursor.u8()?;
            cursor.u8()?;
            let transform_length = cursor.u16()? as usize;
            if transform_length < 8 || transform_length > cursor.remaining() + 4 {
                return Err(ProtocolError::Protocol(
                    "invalid IKE transform length".into(),
                ));
            }
            let transform_start = cursor.position();
            let type_id = cursor.u8()?;
            cursor.u8()?;
            let transform_id = cursor.u16()?;
            let mut attributes = Vec::new();
            while cursor.position() - transform_start < transform_length - 4 {
                if transform_length - 4 - (cursor.position() - transform_start) < 4 {
                    return Err(ProtocolError::Protocol(
                        "truncated IKE transform attribute".into(),
                    ));
                }
                let kind = cursor.u16()?;
                let compact = kind & 0x8000 != 0;
                let type_id = kind & 0x7fff;
                if compact {
                    attributes.push(Attribute {
                        type_id,
                        value: (cursor.u16()?).to_be_bytes().to_vec(),
                    });
                } else {
                    let size = cursor.u16()? as usize;
                    attributes.push(Attribute {
                        type_id,
                        value: cursor.take(size)?.to_vec(),
                    });
                }
            }
            if cursor.position() - transform_start != transform_length - 4 {
                return Err(ProtocolError::Protocol(
                    "IKE transform boundary mismatch".into(),
                ));
            }
            transforms.push(Transform {
                type_id,
                transform_id,
                attributes,
            });
            if (transform_next == 0 && transforms.len() != transform_count)
                || (transform_next != 0 && transforms.len() == transform_count)
            {
                return Err(ProtocolError::Protocol(
                    "invalid IKE transform chain".into(),
                ));
            }
        }
        if cursor.position() - proposal_start != length - 4 || transforms.len() != transform_count {
            return Err(ProtocolError::Protocol(
                "IKE proposal boundary mismatch".into(),
            ));
        }
        // Requests number proposals 1..N, while an SA_INIT response echoes
        // the selected proposal's original number (which may be greater than
        // one). Require nonzero, strictly increasing numbers instead.
        if number == 0 || number <= previous_number {
            return Err(ProtocolError::Protocol(
                "IKE proposal numbers are not ordered".into(),
            ));
        }
        previous_number = number;
        proposals.push(Proposal {
            number,
            protocol_id,
            spi,
            transforms,
        });
        if (next == 0 && cursor.remaining() != 0) || (next != 0 && cursor.remaining() == 0) {
            return Err(ProtocolError::Protocol("invalid IKE proposal chain".into()));
        }
    }
    Ok(proposals)
}

fn encode_proposal(proposal: &Proposal, next: u8) -> Result<Vec<u8>> {
    if proposal.number == 0
        || proposal.spi.len() > u8::MAX as usize
        || proposal.transforms.is_empty()
        || proposal.transforms.len() > u8::MAX as usize
    {
        return Err(ProtocolError::Protocol(
            "invalid IKE proposal fields".into(),
        ));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&[
        proposal.number,
        proposal.protocol_id,
        proposal.spi.len() as u8,
        proposal.transforms.len() as u8,
    ]);
    body.extend_from_slice(&proposal.spi);
    for (transform_index, transform) in proposal.transforms.iter().enumerate() {
        if transform.type_id == 0 || transform.attributes.len() > u16::MAX as usize {
            return Err(ProtocolError::Protocol(
                "invalid IKE transform fields".into(),
            ));
        }
        let mut transform_body = Vec::new();
        transform_body.push(transform.type_id);
        transform_body.push(0);
        transform_body.extend_from_slice(&transform.transform_id.to_be_bytes());
        for attribute in &transform.attributes {
            if attribute.type_id & 0x8000 != 0 || attribute.value.len() > u16::MAX as usize {
                return Err(ProtocolError::Protocol(
                    "invalid IKE transform attribute".into(),
                ));
            }
            if attribute.value.len() == 2 {
                transform_body.extend_from_slice(&(attribute.type_id | 0x8000).to_be_bytes());
                transform_body.extend_from_slice(&attribute.value);
            } else {
                transform_body.extend_from_slice(&attribute.type_id.to_be_bytes());
                transform_body.extend_from_slice(&(attribute.value.len() as u16).to_be_bytes());
                transform_body.extend_from_slice(&attribute.value);
            }
        }
        let length = transform_body
            .len()
            .checked_add(4)
            .ok_or_else(|| ProtocolError::Protocol("IKE transform length overflow".into()))?;
        if length > u16::MAX as usize {
            return Err(ProtocolError::Protocol("IKE transform is too large".into()));
        }
        let next_transform = if transform_index + 1 == proposal.transforms.len() {
            0
        } else {
            3
        };
        body.extend_from_slice(&[next_transform, 0]);
        body.extend_from_slice(&(length as u16).to_be_bytes());
        body.extend_from_slice(&transform_body);
    }
    let length = body
        .len()
        .checked_add(4)
        .ok_or_else(|| ProtocolError::Protocol("IKE proposal length overflow".into()))?;
    if length > u16::MAX as usize {
        return Err(ProtocolError::Protocol("IKE proposal is too large".into()));
    }
    let mut output = Vec::with_capacity(length);
    output.extend_from_slice(&[next, 0]);
    output.extend_from_slice(&(length as u16).to_be_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Encode a set of offered SA proposals into the body of an SA payload.
pub fn encode_sa(proposals: &[Proposal]) -> Result<Vec<u8>> {
    if proposals.is_empty() || proposals.len() > u8::MAX as usize {
        return Err(ProtocolError::Protocol("invalid IKE proposal count".into()));
    }
    let mut output = Vec::new();
    for (index, proposal) in proposals.iter().enumerate() {
        if proposal.number != (index + 1) as u8 {
            return Err(ProtocolError::Protocol(
                "invalid IKE proposal fields".into(),
            ));
        }
        let next = if index + 1 == proposals.len() { 0 } else { 2 };
        output.extend_from_slice(&encode_proposal(proposal, next)?);
    }
    Ok(output)
}

/// Encode the selected proposal in an SA response. RFC 7296 §3.3.1 requires
/// the accepted proposal to preserve the proposal number from the request,
/// which need not be 1 when the initiator offered several proposals.
pub fn encode_sa_selected(proposal: &Proposal) -> Result<Vec<u8>> {
    encode_proposal(proposal, 0)
}

/// HMAC-SHA-256 as the IKEv2 PRF used by the first implementation profile.
pub fn prf_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut output = [0u8; 32];
    Hmac::<Sha256>::mac_into(key, data, &mut output);
    output
}

/// RFC 7296 PRF+ expansion with a bounded output size.
pub fn prf_plus_sha256(key: &[u8], seed: &[u8], length: usize) -> Result<Vec<u8>> {
    if length > MAX_PRF_OUTPUT {
        return Err(ProtocolError::Protocol(
            "IKE PRF+ output exceeds the configured bound".into(),
        ));
    }
    if length == 0 {
        return Ok(Vec::new());
    }
    let blocks = length.div_ceil(32);
    if blocks > u8::MAX as usize {
        return Err(ProtocolError::Protocol(
            "IKE PRF+ block counter overflow".into(),
        ));
    }
    let mut output = Vec::with_capacity(blocks * 32);
    let mut previous = Vec::new();
    for counter in 1..=blocks {
        let mut input = Vec::with_capacity(previous.len() + seed.len() + 1);
        if counter != 1 {
            input.extend_from_slice(&previous);
        }
        input.extend_from_slice(seed);
        input.push(counter as u8);
        previous = prf_sha256(key, &input).to_vec();
        output.extend_from_slice(&previous);
    }
    output.truncate(length);
    Ok(output)
}

/// Initial IKE SA key material for HMAC-SHA-256 PRF suites.
///
/// The arrays hold the maximum material needed by the supported AES-GCM and
/// HMAC-SHA-256 profiles. A negotiated cipher or integrity algorithm selects a
/// prefix of the corresponding array. Keeping the derivation result in one
/// fixed layout prevents the exchange code from accidentally shifting keys
/// when a shorter encryption key is negotiated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IkeSaKeys {
    pub sk_d: [u8; 32],
    pub sk_ai: [u8; 32],
    pub sk_ar: [u8; 32],
    pub sk_ei: [u8; 32],
    pub sk_er: [u8; 32],
    pub sk_pi: [u8; 32],
    pub sk_pr: [u8; 32],
}

/// Derive the IKE SA keys described by RFC 7296 section 2.14.
///
/// The caller supplies the nonces and the Diffie-Hellman shared secret in wire
/// order. `spi_i` and `spi_r` are the eight-byte header values. Each returned
/// field contains 32 bytes so the negotiated algorithm can take its required
/// prefix without changing the RFC-defined key ordering.
pub fn derive_ike_sa_keys(
    nonce_i: &[u8],
    nonce_r: &[u8],
    dh_shared: &[u8],
    spi_i: u64,
    spi_r: u64,
) -> Result<IkeSaKeys> {
    if !(16..=256).contains(&nonce_i.len()) || !(16..=256).contains(&nonce_r.len()) {
        return Err(ProtocolError::Protocol("invalid IKE nonce length".into()));
    }
    if dh_shared.is_empty() {
        return Err(ProtocolError::Protocol(
            "empty IKE Diffie-Hellman secret".into(),
        ));
    }
    let mut nonce_seed = Vec::with_capacity(nonce_i.len() + nonce_r.len());
    nonce_seed.extend_from_slice(nonce_i);
    nonce_seed.extend_from_slice(nonce_r);
    let skeyseed = prf_sha256(&nonce_seed, dh_shared);
    let mut seed = nonce_seed;
    seed.extend_from_slice(&spi_i.to_be_bytes());
    seed.extend_from_slice(&spi_r.to_be_bytes());
    let material = prf_plus_sha256(&skeyseed, &seed, 224)?;
    let (chunks, remainder) = material.as_chunks::<32>();
    if !remainder.is_empty() || chunks.len() != 7 {
        return Err(ProtocolError::Protocol(
            "invalid IKE key material length".into(),
        ));
    }
    Ok(IkeSaKeys {
        sk_d: chunks[0],
        sk_ai: chunks[1],
        sk_ar: chunks[2],
        sk_ei: chunks[3],
        sk_er: chunks[4],
        sk_pi: chunks[5],
        sk_pr: chunks[6],
    })
}

/// A decoded Key Exchange payload body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyExchange {
    pub group: u16,
    pub key_exchange: Vec<u8>,
}

pub fn decode_key_exchange(input: &[u8]) -> Result<KeyExchange> {
    if input.len() < 4 || input[2] != 0 || input[3] != 0 {
        return Err(ProtocolError::Protocol(
            "invalid IKE key exchange payload".into(),
        ));
    }
    let key_exchange = &input[4..];
    if key_exchange.is_empty() {
        return Err(ProtocolError::Protocol(
            "empty IKE key exchange value".into(),
        ));
    }
    Ok(KeyExchange {
        group: u16::from_be_bytes([input[0], input[1]]),
        key_exchange: key_exchange.to_vec(),
    })
}

pub fn encode_key_exchange(key_exchange: &KeyExchange) -> Result<Vec<u8>> {
    if key_exchange.key_exchange.is_empty()
        || key_exchange.key_exchange.len() > u16::MAX as usize - 4
    {
        return Err(ProtocolError::Protocol(
            "invalid IKE key exchange value".into(),
        ));
    }
    let mut output = Vec::with_capacity(key_exchange.key_exchange.len() + 4);
    output.extend_from_slice(&key_exchange.group.to_be_bytes());
    output.extend_from_slice(&[0, 0]);
    output.extend_from_slice(&key_exchange.key_exchange);
    Ok(output)
}

/// Decode an IKE nonce payload body. RFC 7296 limits nonces to 16..256 bytes.
pub fn decode_nonce(input: &[u8]) -> Result<Vec<u8>> {
    if !(16..=256).contains(&input.len()) {
        return Err(ProtocolError::Protocol("invalid IKE nonce length".into()));
    }
    Ok(input.to_vec())
}

pub fn encode_nonce(input: &[u8]) -> Result<Vec<u8>> {
    if !(16..=256).contains(&input.len()) {
        return Err(ProtocolError::Protocol("invalid IKE nonce length".into()));
    }
    Ok(input.to_vec())
}

/// A decoded Identification payload body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    pub id_type: u8,
    pub data: Vec<u8>,
}

pub fn decode_identification(input: &[u8]) -> Result<Identification> {
    if input.len() < 4 || input[1..4] != [0, 0, 0] || input[4..].is_empty() {
        return Err(ProtocolError::Protocol(
            "invalid IKE identification payload".into(),
        ));
    }
    Ok(Identification {
        id_type: input[0],
        data: input[4..].to_vec(),
    })
}

pub fn encode_identification(input: &Identification) -> Result<Vec<u8>> {
    if input.data.is_empty() || input.data.len() > u16::MAX as usize - 4 {
        return Err(ProtocolError::Protocol(
            "invalid IKE identification value".into(),
        ));
    }
    let mut output = Vec::with_capacity(input.data.len() + 4);
    output.extend_from_slice(&[input.id_type, 0, 0, 0]);
    output.extend_from_slice(&input.data);
    Ok(output)
}

/// A decoded Authentication payload body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authentication {
    pub method: u8,
    pub data: Vec<u8>,
}

pub fn decode_authentication(input: &[u8]) -> Result<Authentication> {
    if input.len() < 4 || input[1..4] != [0, 0, 0] || input[4..].is_empty() {
        return Err(ProtocolError::Protocol(
            "invalid IKE authentication payload".into(),
        ));
    }
    Ok(Authentication {
        method: input[0],
        data: input[4..].to_vec(),
    })
}

pub fn encode_authentication(input: &Authentication) -> Result<Vec<u8>> {
    if input.data.is_empty() || input.data.len() > u16::MAX as usize - 4 {
        return Err(ProtocolError::Protocol(
            "invalid IKE authentication value".into(),
        ));
    }
    let mut output = Vec::with_capacity(input.data.len() + 4);
    output.extend_from_slice(&[input.method, 0, 0, 0]);
    output.extend_from_slice(&input.data);
    Ok(output)
}

struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn position(&self) -> usize {
        self.offset
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(size)
            .ok_or_else(|| ProtocolError::Protocol("IKE cursor overflow".into()))?;
        if end > self.input.len() {
            return Err(ProtocolError::Protocol("truncated IKE payload".into()));
        }
        let result = &self.input[self.offset..end];
        self.offset = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(*self.take(1)?.first().unwrap())
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header {
            initiator_spi: 0x0102_0304_0506_0708,
            responder_spi: 0x1112_1314_1516_1718,
            next_payload: payload::NONE,
            version: VERSION_2_0,
            exchange_type: EXCHANGE_IKE_SA_INIT,
            flags: 0x08,
            message_id: 7,
        }
    }

    #[test]
    fn packet_payload_chain_round_trips() {
        let packet = encode(
            header(),
            &[
                OwnedPayload::new(payload::NONCE, vec![1, 2, 3]),
                OwnedPayload::new(payload::NOTIFY, vec![4, 5]).critical(),
            ],
        )
        .unwrap();
        let decoded = decode(&packet).unwrap();
        assert_eq!(decoded.header.message_id, 7);
        assert_eq!(decoded.payloads.len(), 2);
        assert_eq!(decoded.payloads[0].kind, payload::NONCE);
        assert_eq!(decoded.payloads[0].next, payload::NOTIFY);
        assert_eq!(decoded.payloads[1].body, [4, 5]);
        assert!(decoded.payloads[1].critical);
    }

    #[test]
    fn packet_rejects_trailing_and_reserved_payload_bits() {
        let mut packet = encode(header(), &[OwnedPayload::new(payload::NONCE, vec![1])]).unwrap();
        packet[17] = VERSION_2_0;
        packet[29] = 1;
        assert!(decode(&packet).is_err());
        let mut packet = encode(header(), &[OwnedPayload::new(payload::NONCE, vec![1])]).unwrap();
        packet.push(0);
        assert!(decode(&packet).is_err());
    }

    #[test]
    fn sa_proposals_round_trip_with_compact_and_variable_attributes() {
        let proposals = vec![Proposal {
            number: 1,
            protocol_id: 1,
            spi: Vec::new(),
            transforms: vec![
                Transform {
                    type_id: transform::ENCRYPTION,
                    transform_id: 20,
                    attributes: vec![Attribute {
                        type_id: 14,
                        value: 16u16.to_be_bytes().to_vec(),
                    }],
                },
                Transform {
                    type_id: transform::DIFFIE_HELLMAN,
                    transform_id: 31,
                    attributes: vec![Attribute {
                        type_id: 5,
                        value: vec![0, 1, 2],
                    }],
                },
            ],
        }];
        let encoded = encode_sa(&proposals).unwrap();
        assert_eq!(decode_sa(&encoded).unwrap(), proposals);
    }

    #[test]
    fn sa_rejects_early_proposal_and_transform_chains() {
        let mut encoded = encode_sa(&[Proposal {
            number: 1,
            protocol_id: 1,
            spi: Vec::new(),
            transforms: vec![Transform {
                type_id: transform::ENCRYPTION,
                transform_id: 20,
                attributes: Vec::new(),
            }],
        }])
        .unwrap();
        encoded[0] = 2;
        assert!(decode_sa(&encoded).is_err());
        let mut encoded = encode_sa(&[Proposal {
            number: 1,
            protocol_id: 1,
            spi: Vec::new(),
            transforms: vec![Transform {
                type_id: transform::ENCRYPTION,
                transform_id: 20,
                attributes: Vec::new(),
            }],
        }])
        .unwrap();
        encoded[8] = 1;
        assert!(decode_sa(&encoded).is_err());
    }

    #[test]
    fn prf_plus_is_bounded_and_deterministic() {
        let first = prf_plus_sha256(b"key", b"seed", 65).unwrap();
        let second = prf_plus_sha256(b"key", b"seed", 65).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 65);
        assert!(prf_plus_sha256(b"key", b"seed", MAX_PRF_OUTPUT + 1).is_err());
    }

    #[test]
    fn ike_sa_keys_reject_invalid_nonce_material() {
        assert!(derive_ike_sa_keys(&[0; 15], &[0; 16], &[1], 1, 2).is_err());
        assert!(derive_ike_sa_keys(&[0; 16], &[0; 16], &[], 1, 2).is_err());
        let keys = derive_ike_sa_keys(&[1; 16], &[2; 16], &[3; 32], 1, 2).unwrap();
        assert_ne!(keys.sk_d, [0; 32]);
    }

    #[test]
    fn ike_sa_init_and_auth_payload_helpers_validate_reserved_fields() {
        let key_exchange = KeyExchange {
            group: 31,
            key_exchange: vec![7; 32],
        };
        assert_eq!(
            decode_key_exchange(&encode_key_exchange(&key_exchange).unwrap()).unwrap(),
            key_exchange
        );
        assert!(decode_key_exchange(&[0, 31, 1, 0, 7]).is_err());

        let identification = Identification {
            id_type: 2,
            data: b"client.example".to_vec(),
        };
        assert_eq!(
            decode_identification(&encode_identification(&identification).unwrap()).unwrap(),
            identification
        );

        let authentication = Authentication {
            method: 2,
            data: vec![9; 32],
        };
        assert_eq!(
            decode_authentication(&encode_authentication(&authentication).unwrap()).unwrap(),
            authentication
        );
        assert!(decode_nonce(&[0; 15]).is_err());
    }

    #[test]
    fn aes_gcm_sk_round_trip_authenticates_header_and_padding() {
        let encrypted = vec![OwnedPayload::new(
            payload::IDENTIFICATION_INITIATOR,
            vec![2, 0, 0, 0, 9],
        )];
        let packet = encrypt_sk_aes_gcm(
            header(),
            &[],
            &encrypted,
            &[7; 16],
            [1, 2, 3, 4],
            [5, 6, 7, 8, 9, 10, 11, 12],
        )
        .unwrap();
        let (decoded_header, decoded) =
            decrypt_sk_aes_gcm(&packet, &[7; 16], [1, 2, 3, 4]).unwrap();
        assert_eq!(decoded_header.exchange_type, EXCHANGE_IKE_SA_INIT);
        assert_eq!(decoded, encrypted);

        let mut tampered = packet;
        tampered[20] ^= 1;
        assert!(decrypt_sk_aes_gcm(&tampered, &[7; 16], [1, 2, 3, 4]).is_err());
    }
}
