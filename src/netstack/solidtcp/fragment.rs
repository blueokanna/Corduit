//! Bounded IPv4 and IPv6 reassembly for packets entering SolidTCP.

use super::error::{Result, SolidTcpError};
use super::packet::{ipv4_packet, ipv6_headers, ipv6_packet};
use smoltcp::wire::Ipv4Packet;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

const MAX_DATAGRAMS: usize = 64;
const LIFETIME: Duration = Duration::from_secs(60);
const MAX_IP_LENGTH: usize = u16::MAX as usize;
// Wire offsets are in units of eight bytes. One word covers 512 payload bytes.
const COVERAGE_WORDS: usize = MAX_IP_LENGTH.div_ceil(512);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key {
    V4(Ipv4Addr, Ipv4Addr, u8, u16),
    V6(Ipv6Addr, Ipv6Addr, u32),
}

pub(super) struct Fragment<'a> {
    key: Key,
    header: &'a [u8],
    payload: &'a [u8],
    offset: usize,
    more: bool,
    ecn: u8,
    next: u8,
    next_field: usize,
}

impl<'a> Fragment<'a> {
    pub(super) fn parse(data: &'a [u8]) -> Option<Self> {
        match data.first()? >> 4 {
            4 => {
                let packet = ipv4_packet(data).ok()?;
                let offset = usize::from(packet.frag_offset());
                let more = packet.more_frags();
                if (!more && offset == 0) || packet.dont_frag() {
                    return None;
                }
                let next = u8::from(packet.next_header());
                Some(Self {
                    key: Key::V4(packet.src_addr(), packet.dst_addr(), next, packet.ident()),
                    header: &data[..usize::from(packet.header_len())],
                    payload: packet.payload(),
                    offset,
                    more,
                    ecn: packet.ecn(),
                    next,
                    next_field: 0,
                })
            }
            6 => {
                let packet = ipv6_packet(data).ok()?;
                let headers = ipv6_headers(packet.next_header().into(), packet.payload()).ok()?;
                if headers.next != 44 {
                    return None;
                }
                let fields = &packet.payload()[headers.offset - 40..];
                let flags = u16::from_be_bytes([fields[2], fields[3]]);
                Some(Self {
                    key: Key::V6(
                        packet.src_addr(),
                        packet.dst_addr(),
                        u32::from_be_bytes(fields[4..8].try_into().unwrap()),
                    ),
                    header: &data[..headers.offset],
                    payload: &fields[8..],
                    offset: usize::from(flags & 0xfff8),
                    more: flags & 1 != 0,
                    ecn: (data[1] >> 4) & 3,
                    next: fields[0],
                    next_field: headers.next_field,
                })
            }
            _ => None,
        }
    }

    fn header_length(&self) -> usize {
        match self.key {
            Key::V4(..) => self.header.len(),
            Key::V6(..) => self.header.len() - 40,
        }
    }

    // RFC 8200 §4.5 requires the entire header chain in the first fragment.
    // Destination Options can appear after the Fragment header. Hop-by-Hop,
    // Routing and another Fragment header cannot occupy that position here.
    fn complete_ipv6_header(&self) -> bool {
        let mut next = self.next;
        let mut payload = self.payload;
        while next == 60 {
            let Some(&length) = payload.get(1) else {
                return false;
            };
            next = payload[0];
            let Some(rest) = payload.get((usize::from(length) + 1) * 8..) else {
                return false;
            };
            payload = rest;
        }
        match next {
            0 | 43 | 44 => false,
            6 => payload.get(12).is_some_and(|field| {
                let len = usize::from(field >> 4) * 4;
                len >= 20 && payload.len() >= len
            }),
            17 | 58 => payload.len() >= 8,
            _ => true,
        }
    }
}

#[derive(Default)]
pub(super) struct Reassembly(HashMap<Key, Entry>);

struct Entry {
    expires: Instant,
    // Retain the key of an overlapping datagram until its original deadline.
    // A later fragment cannot recreate that datagram with a different payload.
    datagram: Option<Box<Datagram>>,
}

impl Reassembly {
    pub(super) fn expire(&mut self, now: Instant) {
        self.0.retain(|_, entry| entry.expires > now);
    }

    pub(super) fn insert(
        &mut self,
        fragment: Fragment<'_>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        self.expire(now);
        let key = fragment.key;
        let full = self.0.len() >= MAX_DATAGRAMS;
        let entry = match self.0.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(_) if full => {
                return Err(SolidTcpError::InvalidPacket(
                    "IP fragment queue full".into(),
                ));
            }
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(Entry {
                expires: now + LIFETIME,
                datagram: Some(Box::new(Datagram::new(fragment.next))),
            }),
        };
        let Some(datagram) = entry.datagram.as_deref_mut() else {
            return Ok(None);
        };
        match datagram.insert(fragment) {
            Ok(false) => Ok(None),
            Ok(true) => Ok(Some(
                self.0.remove(&key).unwrap().datagram.unwrap().assemble(key),
            )),
            Err(error) => {
                entry.datagram = None;
                Err(error)
            }
        }
    }
}

struct Datagram {
    header: Option<(Vec<u8>, usize)>,
    payload: Vec<u8>,
    received: [u64; COVERAGE_WORDS],
    bytes_received: usize,
    end: Option<usize>,
    next: u8,
    ecn: u8,
}

impl Datagram {
    fn new(next: u8) -> Self {
        Self {
            header: None,
            payload: Vec::new(),
            received: [0; COVERAGE_WORDS],
            bytes_received: 0,
            end: None,
            next,
            ecn: 0,
        }
    }

    fn insert(&mut self, fragment: Fragment<'_>) -> Result<bool> {
        let invalid = || SolidTcpError::InvalidPacket("Inconsistent IP fragments".into());
        let is_ipv6 = matches!(fragment.key, Key::V6(..));
        let length = fragment.payload.len();
        let end = fragment.offset + length;
        let header_length = self
            .header
            .as_ref()
            .map_or(fragment.header_length(), |(h, _)| {
                h.len() - if is_ipv6 { 40 } else { 0 }
            });
        let limit = MAX_IP_LENGTH - header_length;
        if length == 0
            || end.max(self.payload.len()) > limit
            || fragment.next != self.next
            || (fragment.more && !length.is_multiple_of(8))
            || self
                .end
                .is_some_and(|last| end > last || (fragment.more && end == last))
            || (!fragment.more && (self.end.is_some() || end <= self.payload.len()))
            || (fragment.offset == 0 && is_ipv6 && !fragment.complete_ipv6_header())
        {
            return Err(invalid());
        }

        let ecn = self.ecn | (1 << fragment.ecn);
        if ecn & 1 != 0 && ecn != 1 {
            return Err(invalid());
        }
        let blocks = fragment.offset / 8..end.div_ceil(8);
        for block in blocks {
            let mask = 1 << (block % 64);
            let word = &mut self.received[block / 64];
            if *word & mask != 0 {
                return Err(SolidTcpError::InvalidPacket(
                    "Overlapping IP fragments".into(),
                ));
            }
            *word |= mask;
        }

        if end > self.payload.capacity() {
            let capacity = end.next_multiple_of(4096).min(limit);
            self.payload.reserve_exact(capacity - self.payload.len());
        }
        if end > self.payload.len() {
            self.payload.resize(end, 0);
        }
        self.payload[fragment.offset..end].copy_from_slice(fragment.payload);
        self.bytes_received += length;
        self.ecn = ecn;
        if fragment.offset == 0 {
            self.header = Some((fragment.header.to_vec(), fragment.next_field));
        }
        if !fragment.more {
            self.end = Some(end);
        }
        Ok(self.header.is_some() && self.end == Some(self.bytes_received))
    }

    fn assemble(self, key: Key) -> Vec<u8> {
        let (mut bytes, next_field) = self.header.unwrap();
        bytes.extend_from_slice(&self.payload);
        // Prefer CE over ECT, and ECT(0) over ECT(1) for mixed ECT fragments.
        let ecn = 7 - self.ecn.leading_zeros() as u8;
        match key {
            Key::V4(..) => {
                let len = bytes.len() as u16;
                let mut packet = Ipv4Packet::new_unchecked(&mut bytes);
                packet.set_ecn(ecn);
                packet.set_total_len(len);
                packet.set_more_frags(false);
                packet.set_frag_offset(0);
                packet.fill_checksum();
            }
            Key::V6(..) => {
                let len = (bytes.len() - 40) as u16;
                bytes[1] = (bytes[1] & !0x30) | (ecn << 4);
                bytes[4..6].copy_from_slice(&len.to_be_bytes());
                bytes[next_field] = self.next;
            }
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::solidtcp::packet::{build_ipv4_udp, build_ipv6_udp, parse_packet};

    fn v4_piece(packet: &[u8], id: u16, start: usize, end: usize, more: bool) -> Vec<u8> {
        let mut bytes = packet[..20].to_vec();
        bytes.extend_from_slice(&packet[20 + start..20 + end]);
        let len = bytes.len() as u16;
        let mut header = Ipv4Packet::new_unchecked(bytes);
        header.set_ident(id);
        header.set_dont_frag(false);
        header.set_more_frags(more);
        header.set_frag_offset(start as u16);
        header.set_total_len(len);
        header.fill_checksum();
        header.into_inner()
    }

    fn v6_piece(packet: &[u8], start: usize, end: usize, more: bool) -> Vec<u8> {
        let mut bytes = packet[..40].to_vec();
        // The previous Next Header field is inside a Hop-by-Hop header.
        bytes[6] = 0;
        bytes.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
        let flags = (start as u16 | u16::from(more)).to_be_bytes();
        bytes.extend_from_slice(&[packet[6], 0, flags[0], flags[1], 0, 0, 0, 1]);
        bytes.extend_from_slice(&packet[40 + start..40 + end]);
        let len = (bytes.len() - 40) as u16;
        bytes[4..6].copy_from_slice(&len.to_be_bytes());
        bytes
    }

    #[test]
    fn out_of_order_packets_recover_headers_and_validate_udp_checksums() {
        let data = [42; 101];
        let mut v4 = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 9, 53, &data);
        let mut header = Ipv4Packet::new_unchecked(&mut v4);
        header.set_ecn(2);
        header.fill_checksum();
        let mut v6 = build_ipv6_udp(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, 9, 53, &data);
        v6[1] |= 0x20;
        let len = data.len() + 8;
        let mut last_v4 = v4_piece(&v4, 1, 80, len, false);
        let mut header = Ipv4Packet::new_unchecked(&mut last_v4);
        header.set_ecn(3);
        header.fill_checksum();
        let mut last_v6 = v6_piece(&v6, 80, len, false);
        last_v6[1] |= 0x30;
        let now = Instant::now();
        for (pieces, header_len) in [
            (
                [
                    last_v4,
                    v4_piece(&v4, 1, 0, 24, true),
                    v4_piece(&v4, 1, 24, 80, true),
                ],
                20,
            ),
            (
                [
                    last_v6,
                    v6_piece(&v6, 0, 24, true),
                    v6_piece(&v6, 24, 80, true),
                ],
                48,
            ),
        ] {
            let mut queue = Reassembly::default();
            for piece in &pieces[..2] {
                assert!(
                    queue
                        .insert(Fragment::parse(piece).unwrap(), now)
                        .unwrap()
                        .is_none()
                );
            }
            let packet = queue
                .insert(Fragment::parse(&pieces[2]).unwrap(), now)
                .unwrap()
                .unwrap();
            let parsed = parse_packet(&packet).unwrap();
            assert_eq!(parsed.payload_offset, header_len);
            assert_eq!(&packet[header_len + 8..], &data);
            assert_eq!(parsed.dst_socket().unwrap().port(), 53);
            assert_eq!(
                if header_len == 20 {
                    packet[1] & 3
                } else {
                    (packet[1] >> 4) & 3
                },
                3
            );
            assert!(queue.0.is_empty());
        }
    }

    #[test]
    fn overlap_remains_rejected_until_expiry() {
        let packet = build_ipv6_udp(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, 9, 53, &[42; 40]);
        let first = v6_piece(&packet, 0, 24, true);
        let overlap = v6_piece(&packet, 16, 48, false);
        let last = v6_piece(&packet, 24, 48, false);
        let now = Instant::now();
        let mut queue = Reassembly::default();
        assert!(
            queue
                .insert(Fragment::parse(&first).unwrap(), now)
                .unwrap()
                .is_none()
        );
        assert!(
            queue
                .insert(Fragment::parse(&overlap).unwrap(), now)
                .is_err()
        );
        for piece in [&last, &first] {
            assert!(
                queue
                    .insert(Fragment::parse(piece).unwrap(), now)
                    .unwrap()
                    .is_none()
            );
        }
        let later = now + LIFETIME;
        assert!(
            queue
                .insert(Fragment::parse(&last).unwrap(), later)
                .unwrap()
                .is_none()
        );
        assert!(
            queue
                .insert(Fragment::parse(&first).unwrap(), later)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn queue_bounds_and_header_limits_apply_before_delivery() {
        let packet = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 9, 53, &[42; 40]);
        let mut queue = Reassembly::default();
        let now = Instant::now();
        for id in 0..=MAX_DATAGRAMS {
            let piece = v4_piece(&packet, id as u16, 0, 16, true);
            assert_eq!(
                queue.insert(Fragment::parse(&piece).unwrap(), now).is_ok(),
                id < MAX_DATAGRAMS,
            );
        }
        queue.expire(now + LIFETIME);
        assert!(queue.0.is_empty());

        let v6 = build_ipv6_udp(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, 9, 53, &[42; 40]);
        let mut incomplete = v6_piece(&v6, 0, 8, true);
        incomplete[48] = 60;
        incomplete[57] = 1;
        assert!(
            queue
                .insert(Fragment::parse(&incomplete).unwrap(), now)
                .is_err()
        );

        let mut too_long = v4_piece(&packet, 1, 16, 48, false);
        let mut header = Ipv4Packet::new_unchecked(&mut too_long);
        header.set_frag_offset(65512);
        header.fill_checksum();
        assert!(
            queue
                .insert(Fragment::parse(&too_long).unwrap(), now)
                .is_err()
        );
    }

    #[test]
    fn full_size_datagrams_cover_the_last_bitmap_word() {
        let v4_data = vec![0x39; MAX_IP_LENGTH - 20 - 8];
        let v6_data = vec![0x74; MAX_IP_LENGTH - 8 - 8];
        let v4 = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 9, 53, &v4_data);
        let v6 = build_ipv6_udp(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, 9, 53, &v6_data);
        let now = Instant::now();
        for (packet, ipv6, expected) in [(&v4, false, &v4_data), (&v6, true, &v6_data)] {
            let mut queue = Reassembly::default();
            let length = expected.len() + 8;
            let mut complete = None;
            for start in (0..length).step_by(1200).rev() {
                let end = (start + 1200).min(length);
                let piece = if ipv6 {
                    v6_piece(packet, start, end, end < length)
                } else {
                    v4_piece(packet, 1, start, end, end < length)
                };
                complete = queue.insert(Fragment::parse(&piece).unwrap(), now).unwrap();
                assert_eq!(complete.is_some(), start == 0);
            }
            let complete = complete.unwrap();
            let parsed = parse_packet(&complete).unwrap();
            assert_eq!(&complete[parsed.payload_offset + 8..], expected);
        }
    }
}
