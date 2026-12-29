//! RFC 8445 connectivity checks. The host owns the sockets, retransmission
//! clock and credentials. Authentication covers the original padded bytes.
use super::stun::{
    Attribute, HEADER_LEN, MAGIC_COOKIE, Message, MessageClass, Method, TransactionId,
};
use crate::crypto::{hash::Sha1, mac::Hmac, util::ct_eq};
use alloc::vec::Vec;
use core::net::SocketAddr;

const USERNAME: u16 = 6;
const PRIORITY: u16 = 0x24;
const USE_CANDIDATE: u16 = 0x25;
const CONTROLLED: u16 = 0x8029;
const CONTROLLING: u16 = 0x802a;

pub(super) fn field(attribute_type: u16, bytes: &[u8]) -> Attribute {
    Attribute::Unknown {
        attribute_type,
        value: bytes.to_vec(),
    }
}

pub(super) fn value(message: &Message, kind: u16) -> Option<&[u8]> {
    match message.find(kind)? {
        Attribute::Unknown { value, .. } => Some(value),
        _ => None,
    }
}

/// Strict datagrams with a single integrity tag followed only by an optional fingerprint.
pub(super) fn authenticated(bytes: &[u8], key: &[u8]) -> bool {
    if bytes.len() < HEADER_LEN + 24
        || bytes.len() > HEADER_LEN + u16::MAX as usize
        || key.is_empty()
        || bytes[4..8] != MAGIC_COOKIE.to_be_bytes()
        || u16::from_be_bytes([bytes[2], bytes[3]]) as usize != bytes.len() - HEADER_LEN
    {
        return false;
    }
    let mut pos = HEADER_LEN;
    while pos + 4 <= bytes.len() {
        let kind = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if kind == 8 {
            if len != 20 || pos + 24 > bytes.len() {
                return false;
            }
            let tail = &bytes[pos + 24..];
            if !tail.is_empty() && !(tail.len() == 8 && tail[..4] == [0x80, 0x28, 0, 4]) {
                return false;
            }
            let mut mac = Hmac::<Sha1>::new(key);
            mac.update(&bytes[..2]);
            mac.update(&((pos + 24 - HEADER_LEN) as u16).to_be_bytes());
            mac.update(&bytes[4..pos]);
            let mut tag = [0; 20];
            mac.finalize_into(&mut tag);
            return ct_eq(&tag, &bytes[pos + 4..pos + 24]);
        }
        pos += 4 + len.next_multiple_of(4);
    }
    false
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Controlling(u64),
    Controlled(u64),
}

pub fn request(
    tx: TransactionId,
    username: &[u8],
    password: &[u8],
    role: Role,
    priority: u32,
    nominate: bool,
) -> Option<Vec<u8>> {
    if username.is_empty() || username.len() > 512 || password.is_empty() || priority == 0 {
        return None;
    }
    let mut m = Message::binding_request(tx);
    m.attributes.push(field(USERNAME, username));
    m.attributes.push(field(PRIORITY, &priority.to_be_bytes()));
    match role {
        Role::Controlling(tie) => m.attributes.push(field(CONTROLLING, &tie.to_be_bytes())),
        Role::Controlled(_) if nominate => return None,
        Role::Controlled(tie) => m.attributes.push(field(CONTROLLED, &tie.to_be_bytes())),
    }
    if nominate {
        m.attributes.push(field(USE_CANDIDATE, &[]));
    }
    Some(m.encode(Some(password)))
}

/// Inspect only for local credential selection, before verifying the request.
pub fn username(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() > 1500
        || bytes.get(..2)? != [0, 1]
        || bytes.get(4..8)? != MAGIC_COOKIE.to_be_bytes()
    {
        return None;
    }
    let mut attrs = bytes.get(HEADER_LEN..)?;
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        if kind == USERNAME {
            return attrs.get(4..4 + len);
        }
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
    }
    None
}

pub struct Check {
    pub transaction: TransactionId,
    pub role: Role,
    pub nominated: bool,
    pub priority: u32,
}

impl Check {
    pub fn verify(bytes: &[u8], expected: &[u8], password: &[u8]) -> Option<Self> {
        if username(bytes)? != expected || !authenticated(bytes, password) {
            return None;
        }
        let m = Message::decode_fields(bytes, &[USERNAME, PRIORITY, USE_CANDIDATE], true).ok()?;
        for k in [USERNAME, PRIORITY, USE_CANDIDATE, CONTROLLING, CONTROLLED] {
            if m.attributes
                .iter()
                .filter(|a| a.attribute_type() == k)
                .count()
                > 1
            {
                return None;
            }
        }
        let role = match (value(&m, CONTROLLING), value(&m, CONTROLLED)) {
            (Some(b), None) => Role::Controlling(u64::from_be_bytes(b.try_into().ok()?)),
            (None, Some(b)) => Role::Controlled(u64::from_be_bytes(b.try_into().ok()?)),
            _ => return None,
        };
        let priority = u32::from_be_bytes(value(&m, PRIORITY)?.try_into().ok()?);
        let nomination = value(&m, USE_CANDIDATE);
        if priority == 0
            || nomination.is_some_and(|v| !v.is_empty() || matches!(role, Role::Controlled(_)))
        {
            return None;
        }
        Some(Self {
            transaction: m.transaction_id,
            role,
            nominated: nomination.is_some(),
            priority,
        })
    }

    pub fn reply(&self, source: SocketAddr, password: &[u8]) -> Vec<u8> {
        let mut m = Message::binding_request(self.transaction);
        m.class = MessageClass::SuccessResponse;
        m.attributes.push(Attribute::XorMappedAddress(source));
        m.encode(Some(password))
    }
}

pub fn response(bytes: &[u8], transaction: TransactionId, password: &[u8]) -> Option<SocketAddr> {
    if bytes.len() > 1500 || !authenticated(bytes, password) {
        return None;
    }
    let m = Message::decode(bytes).ok()?;
    if m.transaction_id != transaction
        || m.method != Method::Binding
        || m.class != MessageClass::SuccessResponse
    {
        return None;
    }
    m.mapped_address()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ice_authenticated_check_rejects_tampering_and_wrong_transaction() {
        let tx = TransactionId([4; 12]);
        let mut req = request(
            tx,
            b"recipient:sender",
            b"credential",
            Role::Controlling(24),
            127,
            true,
        )
        .unwrap();
        let check = Check::verify(&req, b"recipient:sender", b"credential").unwrap();
        assert!(check.nominated);
        let src = "[2001:db8::1]:3478".parse().unwrap();
        let reply = check.reply(src, b"credential");
        assert_eq!(response(&reply, tx, b"credential"), Some(src));
        assert!(response(&reply, TransactionId([3; 12]), b"credential").is_none());
        assert!(response(&reply, tx, b"other").is_none());
        req[8] ^= 1;
        assert!(Check::verify(&req, b"recipient:sender", b"credential").is_none());
    }
}
