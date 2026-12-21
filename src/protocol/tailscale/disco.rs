//! Tailscale encrypted peer-discovery messages.
//!
//! Discovery messages are deliberately kept independent from sockets and
//! clocks. The desktop data driver supplies transport addresses and timers,
//! while this module provides the no_std wire codec used by both desktop and
//! embedded callers.

use super::key;
use super::nacl_box;
use crate::protocol::ProtocolError;
use alloc::vec::Vec;
use core::net::SocketAddr;

pub const MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];
pub const NONCE_LEN: usize = 24;
pub const DISCO_KEY_LEN: usize = 32;
pub const PING_TXID_LEN: usize = 12;

pub const TYPE_PING: u8 = 0x01;
pub const TYPE_PONG: u8 = 0x02;
pub const TYPE_CALL_ME_MAYBE: u8 = 0x03;

const VERSION: u8 = 0;
const WRAPPER_LEN: usize = MAGIC.len() + DISCO_KEY_LEN + NONCE_LEN;
const PONG_PAYLOAD_LEN: usize = PING_TXID_LEN + 16 + 2;
const ENDPOINT_LEN: usize = 18;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Ping {
        txid: [u8; PING_TXID_LEN],
        node_key: Option<[u8; 32]>,
    },
    Pong {
        txid: [u8; PING_TXID_LEN],
        source: SocketAddr,
    },
    CallMeMaybe {
        endpoints: Vec<SocketAddr>,
    },
}

pub fn looks_like(packet: &[u8]) -> bool {
    packet.len() >= WRAPPER_LEN + 16 && packet[..MAGIC.len()] == MAGIC
}

pub fn source(packet: &[u8]) -> Option<[u8; DISCO_KEY_LEN]> {
    if !looks_like(packet) {
        return None;
    }
    packet[MAGIC.len()..MAGIC.len() + DISCO_KEY_LEN]
        .try_into()
        .ok()
}

pub fn seal_ping(
    private: &[u8; 32],
    peer_public: &[u8; 32],
    txid: [u8; PING_TXID_LEN],
    node_public: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    let shared = nacl_box::beforenm(private, peer_public)?;
    seal_ping_precomputed(
        &shared,
        &key::public_from_private(private),
        txid,
        node_public,
    )
}

pub fn seal_ping_precomputed(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    txid: [u8; PING_TXID_LEN],
    node_public: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    let mut nonce = [0u8; NONCE_LEN];
    crate::protocol::random::fill(&mut nonce)?;
    seal_ping_precomputed_with_nonce(shared, sender_public, txid, node_public, nonce)
}

pub fn seal_ping_precomputed_with_nonce(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    txid: [u8; PING_TXID_LEN],
    node_public: &[u8; 32],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, ProtocolError> {
    let mut payload = Vec::with_capacity(2 + PING_TXID_LEN + node_public.len());
    payload.extend_from_slice(&[TYPE_PING, VERSION]);
    payload.extend_from_slice(&txid);
    payload.extend_from_slice(node_public);
    seal_payload_with_nonce(shared, sender_public, &payload, nonce)
}

pub fn seal_pong_precomputed(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    txid: [u8; PING_TXID_LEN],
    source: SocketAddr,
) -> Result<Vec<u8>, ProtocolError> {
    let mut nonce = [0u8; NONCE_LEN];
    crate::protocol::random::fill(&mut nonce)?;
    seal_pong_precomputed_with_nonce(shared, sender_public, txid, source, nonce)
}

pub fn seal_pong_precomputed_with_nonce(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    txid: [u8; PING_TXID_LEN],
    source: SocketAddr,
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, ProtocolError> {
    let mut payload = Vec::with_capacity(2 + PONG_PAYLOAD_LEN);
    payload.extend_from_slice(&[TYPE_PONG, VERSION]);
    payload.extend_from_slice(&txid);
    let address = match source {
        SocketAddr::V4(address) => address.ip().to_ipv6_mapped().octets(),
        SocketAddr::V6(address) => address.ip().octets(),
    };
    payload.extend_from_slice(&address);
    payload.extend_from_slice(&source.port().to_be_bytes());
    seal_payload_with_nonce(shared, sender_public, &payload, nonce)
}

pub fn seal_call_me_maybe_precomputed(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    endpoints: &[SocketAddr],
) -> Result<Vec<u8>, ProtocolError> {
    let mut nonce = [0u8; NONCE_LEN];
    crate::protocol::random::fill(&mut nonce)?;
    seal_call_me_maybe_precomputed_with_nonce(shared, sender_public, endpoints, nonce)
}

pub fn seal_call_me_maybe_precomputed_with_nonce(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    endpoints: &[SocketAddr],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, ProtocolError> {
    if endpoints.is_empty() {
        return Err(ProtocolError::Protocol(
            "Tailscale CallMeMaybe has no endpoints".into(),
        ));
    }
    let mut payload = Vec::with_capacity(2 + endpoints.len() * ENDPOINT_LEN);
    payload.extend_from_slice(&[TYPE_CALL_ME_MAYBE, VERSION]);
    for endpoint in endpoints {
        let address = match endpoint {
            SocketAddr::V4(address) => address.ip().to_ipv6_mapped().octets(),
            SocketAddr::V6(address) => address.ip().octets(),
        };
        payload.extend_from_slice(&address);
        payload.extend_from_slice(&endpoint.port().to_be_bytes());
    }
    seal_payload_with_nonce(shared, sender_public, &payload, nonce)
}

fn seal_payload_with_nonce(
    shared: &[u8; 32],
    sender_public: &[u8; 32],
    payload: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, ProtocolError> {
    let sealed = nacl_box::seal_precomputed(shared, &nonce, payload);
    let mut packet = Vec::with_capacity(WRAPPER_LEN + sealed.len());
    packet.extend_from_slice(&MAGIC);
    packet.extend_from_slice(sender_public);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&sealed);
    Ok(packet)
}

pub fn open(
    private: &[u8; 32],
    packet: &[u8],
) -> Result<Option<([u8; DISCO_KEY_LEN], Message)>, ProtocolError> {
    let Some(sender) = source(packet) else {
        return Ok(None);
    };
    let nonce: [u8; NONCE_LEN] = packet[MAGIC.len() + DISCO_KEY_LEN..WRAPPER_LEN]
        .try_into()
        .expect("validated discovery wrapper length");
    let shared = nacl_box::beforenm(private, &sender)?;
    let Some(plain) = nacl_box::open_precomputed(&shared, &nonce, &packet[WRAPPER_LEN..]) else {
        return Ok(None);
    };
    let Some(message) = parse(&plain) else {
        return Err(ProtocolError::Protocol(
            "invalid Tailscale discovery message".into(),
        ));
    };
    Ok(Some((sender, message)))
}

pub fn open_precomputed(
    shared: &[u8; 32],
    packet: &[u8],
) -> Result<Option<Message>, ProtocolError> {
    if !looks_like(packet) {
        return Ok(None);
    }
    let nonce: [u8; NONCE_LEN] = packet[MAGIC.len() + DISCO_KEY_LEN..WRAPPER_LEN]
        .try_into()
        .expect("validated discovery wrapper length");
    let Some(plain) = nacl_box::open_precomputed(shared, &nonce, &packet[WRAPPER_LEN..]) else {
        return Ok(None);
    };
    parse(&plain)
        .map(Some)
        .ok_or_else(|| ProtocolError::Protocol("invalid Tailscale discovery message".into()))
}

fn parse(payload: &[u8]) -> Option<Message> {
    if payload.len() < 2 || payload[1] != VERSION {
        return None;
    }
    match payload[0] {
        TYPE_PING if payload.len() >= 2 + PING_TXID_LEN => {
            let mut txid = [0u8; PING_TXID_LEN];
            txid.copy_from_slice(&payload[2..2 + PING_TXID_LEN]);
            let node_key = payload[2 + PING_TXID_LEN..]
                .get(..32)
                .filter(|key| key.iter().any(|byte| *byte != 0))
                .and_then(|key| key.try_into().ok());
            Some(Message::Ping { txid, node_key })
        }
        TYPE_PONG if payload.len() >= 2 + PONG_PAYLOAD_LEN => {
            let mut txid = [0u8; PING_TXID_LEN];
            txid.copy_from_slice(&payload[2..2 + PING_TXID_LEN]);
            let address: [u8; 16] = payload[2 + PING_TXID_LEN..].get(..16)?.try_into().ok()?;
            let port = u16::from_be_bytes(
                payload[2 + PING_TXID_LEN + 16..2 + PING_TXID_LEN + 18]
                    .try_into()
                    .ok()?,
            );
            if port == 0 {
                return None;
            }
            let ip = core::net::Ipv6Addr::from(address);
            let ip = ip
                .to_ipv4()
                .map_or(core::net::IpAddr::V6(ip), core::net::IpAddr::V4);
            Some(Message::Pong {
                txid,
                source: SocketAddr::new(ip, port),
            })
        }
        TYPE_CALL_ME_MAYBE => {
            let bytes = &payload[2..];
            if bytes.is_empty() || !bytes.len().is_multiple_of(ENDPOINT_LEN) {
                return None;
            }
            let mut endpoints = Vec::with_capacity(bytes.len() / ENDPOINT_LEN);
            let (chunks, remainder) = bytes.as_chunks::<ENDPOINT_LEN>();
            if !remainder.is_empty() {
                return None;
            }
            for chunk in chunks {
                let address: [u8; 16] = chunk[..16].try_into().ok()?;
                let port = u16::from_be_bytes(chunk[16..].try_into().ok()?);
                if port == 0 {
                    continue;
                }
                let ip = core::net::Ipv6Addr::from(address);
                let ip = ip
                    .to_ipv4()
                    .map_or(core::net::IpAddr::V6(ip), core::net::IpAddr::V4);
                endpoints.push(SocketAddr::new(ip, port));
            }
            (!endpoints.is_empty()).then_some(Message::CallMeMaybe { endpoints })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wireguard::generate_keypair;

    #[test]
    fn ping_and_pong_round_trip() {
        let (alice_private, alice_public) = generate_keypair().unwrap();
        let (bob_private, bob_public) = generate_keypair().unwrap();
        let packet = seal_ping(
            &alice_private,
            &bob_public,
            [7; PING_TXID_LEN],
            &alice_public,
        )
        .unwrap();
        let Some((sender, Message::Ping { txid, node_key })) = open(&bob_private, &packet).unwrap()
        else {
            panic!("invalid ping")
        };
        assert_eq!(sender, alice_public);
        assert_eq!(txid, [7; PING_TXID_LEN]);
        assert_eq!(node_key, Some(alice_public));

        let shared = nacl_box::beforenm(&bob_private, &sender).unwrap();
        let pong = seal_pong_precomputed(
            &shared,
            &bob_public,
            txid,
            "192.0.2.1:41641".parse().unwrap(),
        )
        .unwrap();
        let Some(Message::Pong { txid, source }) = open_precomputed(
            &nacl_box::beforenm(&alice_private, &bob_public).unwrap(),
            &pong,
        )
        .unwrap() else {
            panic!("invalid pong")
        };
        assert_eq!(txid, [7; PING_TXID_LEN]);
        assert_eq!(source, "192.0.2.1:41641".parse().unwrap());
    }
}
