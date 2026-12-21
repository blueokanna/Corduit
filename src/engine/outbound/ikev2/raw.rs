//! Raw IP protocol 50 (ESP) transport for IKEv2 without NAT-T.
//!
//! NAT-T is used whenever a NAT is detected, but IKEv2 on port 500 without
//! NAT-T carries ESP directly in IP packets (protocol 50, RFC 4303). This
//! wrapper owns one non-blocking raw socket bound to the selected local
//! address and validates the outer IPv4/IPv6 header before returning the ESP
//! payload to the IKEv2 driver.

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::protocol::ikev2::esp::IP_PROTO_ESP;

pub(in crate::engine::outbound) struct RawEspSocket {
    socket: Socket,
    local: IpAddr,
    remote: IpAddr,
}

impl RawEspSocket {
    pub(super) fn open(local: IpAddr, remote: IpAddr) -> io::Result<Self> {
        if local.is_ipv4() != remote.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IKEv2 local and remote address families differ",
            ));
        }
        let domain = if local.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(
            domain,
            Type::RAW,
            Some(Protocol::from(i32::from(IP_PROTO_ESP))),
        )?;
        socket.set_nonblocking(true)?;
        let _ = socket.set_recv_buffer_size(1 << 20);
        let _ = socket.set_send_buffer_size(1 << 20);
        socket.bind(&SocketAddr::new(local, 0).into())?;
        Ok(Self {
            socket,
            local,
            remote,
        })
    }

    pub(super) fn socket(&self) -> &Socket {
        &self.socket
    }

    pub(super) fn send(&self, packet: &[u8]) -> io::Result<()> {
        let written = self
            .socket
            .send_to(packet, &SockAddr::from(SocketAddr::new(self.remote, 0)))?;
        if written != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short raw ESP write",
            ));
        }
        Ok(())
    }

    /// Receive one ESP payload from the configured peer. Returns `Ok(None)`
    /// when no complete protocol-50 packet is queued.
    pub(super) fn recv(&self, buffer: &mut [MaybeUninit<u8>]) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.socket.recv_from(buffer) {
                Ok((len, _)) => {
                    // SAFETY: socket2's recv_from initializes exactly `len`
                    // bytes of the supplied buffer on success.
                    #[allow(unsafe_code)]
                    let bytes =
                        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), len) };
                    if let Some(payload) = strip_ip_header(bytes, self.local, self.remote) {
                        return Ok(Some(payload.to_vec()));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Strip and validate the outer IPv4/IPv6 header of a raw protocol-50 packet.
fn strip_ip_header(packet: &[u8], local: IpAddr, remote: IpAddr) -> Option<&[u8]> {
    match (local, remote) {
        (IpAddr::V4(local), IpAddr::V4(remote)) => {
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len {
                return None;
            }
            if packet[9] != IP_PROTO_ESP {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < header_len || total_len > packet.len() {
                return None;
            }
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if fragment & 0x3fff != 0 {
                return None;
            }
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if source != remote || destination != local {
                return None;
            }
            Some(&packet[header_len..total_len])
        }
        (IpAddr::V6(local), IpAddr::V6(remote)) => {
            if packet.len() < 40 || packet[0] >> 4 != 6 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = 40usize.checked_add(payload_len)?;
            if payload_len == 0 || total_len > packet.len() {
                return None;
            }
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            if source != remote || destination != local {
                return None;
            }
            let mut next = packet[6];
            let mut offset = 40usize;
            for _ in 0..4 {
                match next {
                    IP_PROTO_ESP => return Some(&packet[offset..total_len]),
                    0 | 43 | 60 => {
                        // Hop-by-Hop, Routing or Destination Options extension.
                        if offset + 2 > total_len {
                            return None;
                        }
                        let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                        if header_len < 8 || offset + header_len > total_len {
                            return None;
                        }
                        next = packet[offset];
                        offset += header_len;
                    }
                    44 => {
                        // Fragment header: only accept an atomic, first fragment.
                        if offset + 8 > total_len {
                            return None;
                        }
                        let fragment = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                        if fragment & 0xfff9 != 0 {
                            return None;
                        }
                        next = packet[offset];
                        offset += 8;
                    }
                    _ => return None,
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(payload: &[u8], source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = IP_PROTO_ESP;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet.extend_from_slice(payload);
        packet
    }

    fn ipv6_packet(
        next_header: u8,
        prefix: &[u8],
        payload: &[u8],
        source: Ipv6Addr,
        destination: Ipv6Addr,
    ) -> Vec<u8> {
        let mut body = prefix.to_vec();
        body.extend_from_slice(payload);
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        packet[6] = next_header;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet.extend_from_slice(&body);
        packet
    }

    #[test]
    fn validates_and_strips_ipv4_and_ipv6_esp_headers() {
        let local4 = Ipv4Addr::new(192, 0, 2, 2);
        let remote4 = Ipv4Addr::new(198, 51, 100, 1);
        let packet = ipv4_packet(&[1, 2, 3, 4], remote4, local4);
        assert_eq!(
            strip_ip_header(&packet, local4.into(), remote4.into()),
            Some(&[1, 2, 3, 4][..])
        );
        assert!(
            strip_ip_header(
                &packet,
                IpAddr::V4(local4),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))
            )
            .is_none()
        );
        let mut wrong_protocol = packet.clone();
        wrong_protocol[9] = 17;
        assert!(strip_ip_header(&wrong_protocol, local4.into(), remote4.into()).is_none());
        let mut fragmented = packet;
        fragmented[6] = 0x20;
        assert!(strip_ip_header(&fragmented, local4.into(), remote4.into()).is_none());

        let local6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let remote6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let direct = ipv6_packet(IP_PROTO_ESP, &[], &[5, 6, 7], remote6, local6);
        assert_eq!(
            strip_ip_header(&direct, IpAddr::V6(local6), IpAddr::V6(remote6)),
            Some(&[5, 6, 7][..])
        );
        // Hop-by-Hop (next=ESP, len=0 => 8 bytes) followed by ESP.
        let mut hop = vec![0u8; 8];
        hop[0] = IP_PROTO_ESP;
        hop[1] = 0;
        let extended = ipv6_packet(0, &hop, &[9, 10], remote6, local6);
        assert_eq!(
            strip_ip_header(&extended, IpAddr::V6(local6), IpAddr::V6(remote6)),
            Some(&[9, 10][..])
        );
        assert!(
            strip_ip_header(
                &direct,
                IpAddr::V6(local6),
                IpAddr::V6("2001:db8::9".parse().unwrap())
            )
            .is_none()
        );
    }
}
