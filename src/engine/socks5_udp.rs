//! RFC 1928 section 7, shared by both sides of a SOCKS5 association.

use super::error::{Error, Result};
use super::target::TargetAddr;
use crate::common::datagram;
use crate::protocol::address::AddressRef;
use std::net::{SocketAddr, UdpSocket};

const MAX_HEADER: usize = 7 + u8::MAX as usize;

pub(super) struct Packet<'a> {
    header: [u8; MAX_HEADER],
    len: usize,
    payload: &'a [u8],
}

impl<'a> Packet<'a> {
    pub(super) fn new(target: &TargetAddr, payload: &'a [u8]) -> Result<Self> {
        if !target.valid_udp_destination() {
            return Err(Error::protocol("Invalid SOCKS5 UDP destination"));
        }
        let mut header = [0; MAX_HEADER];
        let len = 3 + AddressRef::from(target)
            .write_to_slice(&mut header[3..])
            .map_err(|_| Error::protocol("Invalid SOCKS5 UDP address"))?;
        if payload.len() > datagram::MAX_PAYLOAD - len || payload.len() > target.udp_payload_limit()
        {
            return Err(Error::protocol("SOCKS5 UDP packet too large"));
        }
        Ok(Self {
            header,
            len,
            payload,
        })
    }

    pub(super) fn send(&self, socket: &UdpSocket, peer: Option<SocketAddr>) -> Result<()> {
        datagram::send_prefixed(socket, peer, &self.header[..self.len], self.payload)
    }

    #[cfg(test)]
    pub(super) fn wire(&self) -> Vec<u8> {
        [&self.header[..self.len], self.payload].concat()
    }
}

/// Return the payload offset so callers can move the original receive buffer.
pub(super) fn decode(packet: &[u8]) -> Option<(TargetAddr, usize)> {
    let [0, 0, 0, bytes @ ..] = packet else {
        return None;
    };
    let (address, size) = AddressRef::parse(bytes).ok()?;
    let target = TargetAddr::from(address.to_owned());
    if !target.valid_udp_destination() || bytes.len() - size > target.udp_payload_limit() {
        return None;
    }
    Some((target, 3 + size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn connected_and_addressed_writes_preserve_one_borrowed_payload() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(host).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let peer = receiver.local_addr().unwrap();
            for connected in [false, true] {
                let sender = UdpSocket::bind(host).unwrap();
                if connected {
                    sender.connect(peer).unwrap();
                }
                for target in [
                    TargetAddr::Ip(peer),
                    TargetAddr::Domain("x".repeat(255), 53),
                ] {
                    for data in [&[][..], &[7; 1_500][..]] {
                        let packet = Packet::new(&target, data).unwrap();
                        assert_eq!(packet.payload.as_ptr(), data.as_ptr());
                        packet.send(&sender, (!connected).then_some(peer)).unwrap();
                        let mut buf = [0; 2048];
                        let (n, src) = receiver.recv_from(&mut buf).unwrap();
                        assert_eq!(src, sender.local_addr().unwrap());
                        let (decoded, offset) = decode(&buf[..n]).unwrap();
                        assert_eq!(decoded, target);
                        assert_eq!(&buf[offset..n], data);
                        for i in 0..offset {
                            assert!(decode(&buf[..i]).is_none());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn malformed_destinations_never_get_truncated_or_forwarded() {
        for host in [
            String::new(),
            "a".repeat(256),
            "one\ntwo".into(),
            "bad name".into(),
        ] {
            assert!(Packet::new(&TargetAddr::Domain(host, 53), &[]).is_err());
        }
        for bad in [
            &[0, 0, 1, 1, 127, 0, 0, 1, 0, 53][..],
            &[0, 1, 0, 1, 127, 0, 0, 1, 0, 53],
            &[0, 0, 0, 3, 1, 255, 0, 53],
            &[0, 0, 0, 3, 1, b'\r', 0, 53],
            &[0, 0, 0, 3, 0, 0, 53],
            &[0, 0, 0, 1, 127, 0, 0, 1, 0, 0],
        ] {
            assert!(decode(bad).is_none());
        }
    }
}
