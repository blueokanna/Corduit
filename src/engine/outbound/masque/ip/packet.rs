//! RFC 9484 §4.8 matches the first non-extension protocol. This endpoint
//! consumes only complete TCP segments and UDP datagrams, never forwards IP.
use super::{IpAddr, MTU, Session, TCP, UDP, unicast};
use smoltcp::wire::{Ipv4Packet, Ipv6Packet};

const IPV6_HEADER: usize = 40;

fn skippable_options(mut options: &[u8]) -> Option<()> {
    while let Some((&kind, rest)) = options.split_first() {
        if kind == 0 {
            options = rest; // Pad1
            continue;
        }
        // RFC 8200 §4.2. Never ignore an option requiring discard or ICMP.
        if kind & 0xc0 != 0 {
            return None;
        }
        let (&len, rest) = rest.split_first()?;
        options = rest.get(usize::from(len)..)?;
    }
    Some(())
}

fn ipv6_transport(mut next: u8, mut payload: &[u8]) -> Option<(u8, usize)> {
    let mut skip = 0;
    let mut fragment = false;
    // Each accepted extension consumes at least eight bytes within the MTU.
    while !matches!(next, TCP | UDP) {
        let header = payload.first_chunk::<8>()?;
        let len = match next {
            0 | 60 | 43 => (usize::from(header[1]) + 1) * 8,
            44 => 8,
            _ => return None,
        };
        let (ext, tail) = payload.split_at_checked(len)?;
        match next {
            0 if skip != 0 => return None, // Hop-by-Hop must be first.
            0 | 60 => skippable_options(&ext[2..])?,
            // Only a completed routing header can be skipped at an endpoint.
            // Type 0 was deprecated by RFC 5095.
            43 if ext[2] != 0 && ext[3] == 0 => (),
            // Atomic fragment only. No reassembly or fragment state.
            44 if !fragment && u16::from_be_bytes([ext[2], ext[3]]) & 0xfff9 == 0 => {
                fragment = true;
            }
            _ => return None,
        }
        next = ext[0];
        skip += len;
        payload = tail;
    }
    Some((next, skip))
}

impl Session {
    fn transport(&self, packet: &[u8], outbound: bool) -> Option<(u8, usize)> {
        if packet.len() > MTU {
            return None;
        }
        let (src, dst, proto, skip): (IpAddr, IpAddr, u8, usize) = match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                if ip.total_len() as usize != packet.len()
                    || ip.hop_limit() == 0
                    || ip.more_frags()
                    || ip.frag_offset() != 0
                {
                    return None;
                }
                (
                    ip.src_addr().into(),
                    ip.dst_addr().into(),
                    ip.next_header().into(),
                    0,
                )
            }
            6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                if ip.payload_len() as usize + IPV6_HEADER != packet.len() || ip.hop_limit() == 0 {
                    return None;
                }
                let (proto, skip) = ipv6_transport(ip.next_header().into(), ip.payload())?;
                (ip.src_addr().into(), ip.dst_addr().into(), proto, skip)
            }
            _ => return None,
        };
        let (local, remote) = if outbound { (src, dst) } else { (dst, src) };
        (matches!(proto, TCP | UDP)
            && local == self.local
            && remote != local
            && unicast(remote)
            && self.routes.read().allows(remote, proto))
        .then_some((proto, skip))
    }

    pub(super) fn permits(&self, packet: &[u8], outbound: bool) -> bool {
        self.transport(packet, outbound).is_some()
    }

    pub(super) fn incoming(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let (proto, skip) = self.transport(packet, false)?;
        if skip == 0 {
            return Some(packet.to_vec());
        }
        // Remove consumed headers in the one copy into the user-mode stack.
        // TCP/UDP checksums already cover the final protocol and upper-layer
        // length only. smoltcp still validates the checksum and socket tuple.
        let payload = &packet[IPV6_HEADER + skip..];
        let mut ordinary = Vec::with_capacity(IPV6_HEADER + payload.len());
        ordinary.extend_from_slice(&packet[..IPV6_HEADER]);
        ordinary[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        ordinary[6] = proto;
        ordinary.extend_from_slice(payload);
        Some(ordinary)
    }
}
