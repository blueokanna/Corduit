//! IPv6 Control Protocol (RFC 5072) for the PPP network phase.

use super::{ControlPacket, PppFrame, Result, code, parse_options, protocol, reject_option};
use alloc::vec::Vec;
use core::net::Ipv6Addr;

const INTERFACE_IDENTIFIER: u8 = 1;
const UNIVERSAL_BIT: u64 = 1 << 57;
pub(super) const MIN_MRU: u16 = 1280;

pub(super) struct Ipv6cp {
    local_id: u64,
    peer_id: Option<u64>,
    last_nak: Option<u64>,
    missing_id: Option<u8>,
    last_request: Option<PppFrame>,
    next_id: u8,
    local_acked: bool,
}

impl Ipv6cp {
    pub(super) fn new(identifier: u64) -> Self {
        Self {
            local_id: identifier,
            peer_id: None,
            last_nak: None,
            missing_id: None,
            last_request: None,
            next_id: 1,
            local_acked: false,
        }
    }

    pub(super) fn pending_request(&self) -> Option<&PppFrame> {
        self.last_request.as_ref().filter(|_| !self.local_acked)
    }

    pub(super) fn link_local(&self) -> Option<Ipv6Addr> {
        (self.local_acked && self.peer_id.is_some())
            .then(|| Ipv6Addr::from((0xfe80u128 << 112) | u128::from(self.local_id)))
    }

    pub(super) fn request(&mut self) -> PppFrame {
        let frame = frame(code::CONFIGURE_REQUEST, self.next_id, option(self.local_id));
        self.next_id = self.next_id.wrapping_add(1);
        self.last_request = Some(frame.clone());
        frame
    }

    // Returns false when the required network protocol closes. The caller
    // discards the link so its IP stack cannot keep using stale addresses.
    pub(super) fn on_frame(
        &mut self,
        payload: &[u8],
        transmit_mru: u16,
        replies: &mut Vec<PppFrame>,
    ) -> Result<bool> {
        let packet = ControlPacket::decode(protocol::IPV6CP, payload)?;
        let max_data = usize::from(transmit_mru).min(super::super::MAX_PACKET_LEN - 8) - 4;
        match packet.code {
            code::CONFIGURE_REQUEST if packet.data.len() <= max_data => {
                return self.on_request(packet, replies);
            }
            code::CONFIGURE_ACK if packet.acknowledges(self.last_request.as_ref()) => {
                self.local_acked = true;
            }
            code::CONFIGURE_NAK
                if self
                    .pending_request()
                    .and_then(|request| request.payload.get(1))
                    == Some(&packet.id) =>
            {
                let mut options = parse_options(&packet.data)?;
                if let Some((INTERFACE_IDENTIFIER, bytes)) = options.next()
                    && let Ok(bytes) = <[u8; 8]>::try_from(bytes)
                    && options.all(|(kind, _)| kind != INTERFACE_IDENTIFIER)
                {
                    let suggested = u64::from_be_bytes(bytes);
                    if suggested != 0 && suggested != self.local_id {
                        self.local_id = if Some(suggested) == self.last_nak
                            || Some(suggested) == self.peer_id
                        {
                            different_identifier(suggested, self.local_id)
                        } else {
                            suggested
                        };
                        replies.push(self.request());
                    }
                }
            }
            code::CONFIGURE_REJECT if !self.local_acked => {
                if packet.rejects(self.last_request.as_ref())? {
                    return Ok(false);
                }
            }
            code::TERMINATE_REQUEST => {
                replies.push(frame(code::TERMINATE_ACK, packet.id, Vec::new()));
                return Ok(false);
            }
            code::CODE_REJECT if matches!(packet.data.as_slice(), [1..=7, _, _, _, ..]) => {
                return Ok(false);
            }
            code::CONFIGURE_REQUEST..=code::CODE_REJECT => {}
            _ => {
                let mut rejected = packet.encode();
                rejected.truncate(max_data);
                replies.push(frame(code::CODE_REJECT, self.next_id, rejected));
                self.next_id = self.next_id.wrapping_add(1);
            }
        }
        Ok(true)
    }

    fn on_request(&mut self, packet: ControlPacket, replies: &mut Vec<PppFrame>) -> Result<bool> {
        let mut peer = None;
        let mut rejected = Vec::new();
        for (kind, value) in parse_options(&packet.data)? {
            if kind == INTERFACE_IDENTIFIER
                && peer.is_none()
                && let Ok(bytes) = <[u8; 8]>::try_from(value)
            {
                peer = Some(u64::from_be_bytes(bytes));
            } else {
                reject_option(&mut rejected, kind, value);
            }
        }
        let accepted = rejected.is_empty() && peer.is_some_and(|id| id != 0 && id != self.local_id);
        if self.link_local().is_some() && (!accepted || peer != self.peer_id) {
            return Ok(false);
        }
        self.peer_id = peer.filter(|_| accepted);
        let (code, data) = if !rejected.is_empty() {
            (code::CONFIGURE_REJECT, rejected)
        } else if accepted {
            (code::CONFIGURE_ACK, packet.data)
        } else {
            if peer.is_none()
                && self
                    .missing_id
                    .replace(packet.id)
                    .is_some_and(|id| id != packet.id)
            {
                return Ok(false);
            }
            let suggestion = different_identifier(self.local_id, self.local_id);
            self.last_nak = Some(suggestion);
            (code::CONFIGURE_NAK, option(suggestion))
        };
        replies.push(frame(code, packet.id, data));
        Ok(true)
    }
}

fn different_identifier(seed: u64, excluded: u64) -> u64 {
    let mut candidate = seed & !UNIVERSAL_BIT;
    loop {
        candidate = candidate.wrapping_add(1) & !UNIVERSAL_BIT;
        if candidate != 0 && candidate != excluded {
            return candidate;
        }
    }
}

fn option(identifier: u64) -> Vec<u8> {
    let mut option = Vec::with_capacity(10);
    option.extend_from_slice(&[INTERFACE_IDENTIFIER, 10]);
    option.extend_from_slice(&identifier.to_be_bytes());
    option
}

fn frame(code: u8, id: u8, data: Vec<u8>) -> PppFrame {
    PppFrame::new(protocol::IPV6CP, ControlPacket { code, id, data }.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_after_two_distinct_identifiers_are_acknowledged() {
        let mut client = Ipv6cp::new(10);
        let request = client.request();
        let id = request.payload[1];
        let mut replies = Vec::new();
        let mut receive = |client: &mut Ipv6cp, code, id, data| {
            replies.clear();
            let open = client
                .on_frame(&frame(code, id, data).payload, MIN_MRU, &mut replies)
                .unwrap();
            (open, replies.first().cloned())
        };
        let (_, nak) = receive(&mut client, code::CONFIGURE_REQUEST, 9, option(10));
        assert_eq!(nak.unwrap(), frame(code::CONFIGURE_NAK, 9, option(11)));
        let (_, offer) = receive(&mut client, code::CONFIGURE_NAK, id, option(11));
        let offer = offer.unwrap();
        assert_eq!(offer, frame(code::CONFIGURE_REQUEST, id + 1, option(12)));
        assert_eq!(client.pending_request(), Some(&offer));

        receive(&mut client, code::CONFIGURE_ACK, id, option(12));
        receive(&mut client, code::CONFIGURE_ACK, id + 1, option(11));
        assert_eq!(client.pending_request(), Some(&offer));
        let (_, ack) = receive(&mut client, code::CONFIGURE_REQUEST, 10, option(11));
        assert_eq!(ack, Some(frame(code::CONFIGURE_ACK, 10, option(11))));
        assert!(client.link_local().is_none());
        receive(&mut client, code::CONFIGURE_ACK, id + 1, option(12));
        assert_eq!(client.link_local(), Some("fe80::c".parse().unwrap()));
        assert_eq!(
            receive(&mut client, code::CONFIGURE_REQUEST, 10, option(11)),
            (true, ack)
        );
        assert_eq!(
            receive(&mut client, code::CONFIGURE_REQUEST, 11, option(13)),
            (false, None)
        );
    }
}
