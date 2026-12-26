//! RFC 9001 §5.2 and RFC 9369 §3. Client Initial packets use public
//! version-specific parameters. No session secrets or application data.
use super::{MAX_PREFIX, client_hello, is_local_hostname, vector};
use crate::crypto::{
    aead::{Aead, Aes128Gcm},
    hash::Sha256,
    mac::Hmac,
    stream::Aes,
};

const V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

fn label<const N: usize>(secret: &[u8], name: &[u8]) -> [u8; N] {
    let mut mac = Hmac::<Sha256>::new(secret);
    mac.update(&[0, N as u8, (6 + name.len()) as u8]);
    mac.update(b"tls13 ");
    mac.update(name);
    mac.update(&[0, 1]);
    let mut buf = [0; 32];
    mac.finalize_into(&mut buf);
    buf[..N].try_into().unwrap()
}

pub(crate) fn varint(bytes: &mut &[u8]) -> Option<usize> {
    let width = 1 << (bytes.first()? >> 6);
    let field = bytes.split_off(..width)?;
    let mut n = u64::from(field[0] & 63);
    for &b in &field[1..] {
        n = (n << 8) | u64::from(b);
    }
    n.try_into().ok()
}

pub(crate) fn is_initial(packet: &[u8]) -> bool {
    matches!(packet,[first,0,0,0,1,..] if first&0xf0==0xc0)
        || matches!(packet,[first,0x6b,0x33,0x43,0xcf,..] if first&0xf0==0xd0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header<'a> {
    pub v2: bool,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
}

pub(crate) fn header(packet: &[u8]) -> Option<Header<'_>> {
    let v2 = match packet.get(1..5)? {
        [0, 0, 0, 1] => false,
        [0x6b, 0x33, 0x43, 0xcf] => true,
        _ => return None,
    };
    let mut rest = &packet[5..];
    let dcid = vector(&mut rest, 1)?;
    let scid = vector(&mut rest, 1)?;
    (packet[0] & 0xc0 == 0xc0 && dcid.len() <= 20 && scid.len() <= 20).then_some(Header {
        v2,
        dcid,
        scid,
    })
}

// RFC 9001 §5.2. Both directions retain the client's first destination ID
// after the server supplies its own source ID. Retry starts a new context.
fn payload(packet: &[u8], original: &[u8], server: bool) -> Option<Vec<u8>> {
    if (!server && packet.len() < 1200) || !is_initial(packet) {
        return None;
    }
    let Header { v2, dcid, scid } = header(packet)?;
    if !(8..=20).contains(&original.len()) {
        return None;
    }
    let mut rest = &packet[7 + dcid.len() + scid.len()..];
    let token = varint(&mut rest)?;
    rest = rest.get(token..)?;
    let len = varint(&mut rest)?;
    let start = packet.len() - rest.len();
    if start > MAX_PREFIX || !(20..=MAX_PREFIX + 64).contains(&len) {
        return None;
    }
    let body = rest.get(..len)?;
    let mut initial = [0; 32];
    Hmac::<Sha256>::mac_into(if v2 { &V2 } else { &V1 }, original, &mut initial);
    let secret = label::<32>(&initial, if server { b"server in" } else { b"client in" });
    let hp = label::<16>(&secret, if v2 { b"quicv2 hp" } else { b"quic hp" });
    let mut mask: [u8; 16] = body[4..20].try_into().ok()?;
    Aes::new(&hp).ok()?.encrypt_block(&mut mask);
    let first = packet[0] ^ (mask[0] & 15);
    if first & 12 != 0 {
        return None;
    }
    let n = usize::from(first & 3) + 1;
    let mut header = packet[..start + n].to_vec();
    header[0] = first;
    let mut iv = label::<12>(&secret, if v2 { b"quicv2 iv" } else { b"quic iv" });
    for i in 0..n {
        header[start + i] ^= mask[1 + i];
        iv[12 - n + i] ^= header[start + i];
    }
    let key = label::<16>(&secret, if v2 { b"quicv2 key" } else { b"quic key" });
    Aes128Gcm::new(&key).decrypt(&iv, &body[n..], &header).ok()
}

pub(crate) fn server_initial(packet: &[u8], original: &[u8]) -> bool {
    payload(packet, original, true).is_some()
}

/// An incomplete CRYPTO stream contains only authenticated bytes. Holes in
/// `bytes` are never read as input to the TLS parser.
#[derive(Default)]
pub(crate) struct Message {
    bytes: Vec<u8>,
    ranges: Vec<std::ops::Range<usize>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    Control,
    Incomplete,
    Complete(Option<String>),
}

impl Message {
    #[cfg(test)]
    fn push(&mut self, packet: &[u8]) -> Option<Progress> {
        self.push_client(packet, header(packet)?.dcid)
    }

    pub(crate) fn push_client(&mut self, packet: &[u8], original: &[u8]) -> Option<Progress> {
        self.frames(&payload(packet, original, false)?)
    }

    fn insert(&mut self, offset: usize, bytes: &[u8]) -> Option<()> {
        let end = offset.checked_add(bytes.len())?;
        if bytes.is_empty() || end > MAX_PREFIX {
            return None;
        }
        let first = self.ranges.partition_point(|r| r.end < offset);
        let last = self.ranges.partition_point(|r| r.start <= end);
        let mut merged = offset..end;
        for range in &self.ranges[first..last] {
            let lo = offset.max(range.start);
            let hi = end.min(range.end);
            if self.bytes[lo..hi] != bytes[lo - offset..hi - offset] {
                return None;
            }
            merged.start = merged.start.min(range.start);
            merged.end = merged.end.max(range.end);
        }
        if first == last && self.ranges.len() >= 64 {
            return None;
        }
        self.ranges.splice(first..last, [merged]);
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        self.bytes[offset..end].copy_from_slice(bytes);
        Some(())
    }

    fn frames(&mut self, mut data: &[u8]) -> Option<Progress> {
        let mut parts = 0;
        while !data.is_empty() {
            match varint(&mut data)? {
                0 | 1 => (),
                ty @ (2 | 3) => {
                    varint(&mut data)?;
                    varint(&mut data)?;
                    let ranges = varint(&mut data)?;
                    if ranges > 64 {
                        return None;
                    }
                    for _ in 0..1 + ranges * 2 + if ty == 3 { 3 } else { 0 } {
                        varint(&mut data)?;
                    }
                }
                6 => {
                    let offset = varint(&mut data)?;
                    let len = varint(&mut data)?;
                    parts += 1;
                    if parts > 64 {
                        return None;
                    }
                    self.insert(offset, data.split_off(..len)?)?;
                }
                _ => return None,
            }
        }
        if parts == 0 {
            return Some(Progress::Control);
        }
        let prefix = self.ranges.first()?;
        if prefix.start != 0 || prefix.end < 4 {
            return Some(Progress::Incomplete);
        }
        let size =
            4 + u32::from_be_bytes([0, self.bytes[1], self.bytes[2], self.bytes[3]]) as usize;
        if self.bytes[0] != 1 || size > MAX_PREFIX || self.bytes.len() > size {
            return None;
        }
        if prefix.end < size {
            return Some(Progress::Incomplete);
        }
        Some(Progress::Complete(
            client_hello(&self.bytes[4..size])?
                .0
                .filter(|s| !is_local_hostname(s)),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn fragment(
        v2: bool,
        dcid: u8,
        scid: u8,
        pn: u8,
        start: u16,
        bytes: &[u8],
    ) -> Vec<u8> {
        let mut data = vec![6];
        data.extend((0x4000 | start).to_be_bytes());
        data.extend((0x4000 | bytes.len() as u16).to_be_bytes());
        data.extend(bytes);
        packet(v2, &[dcid; 8], &[scid; 8], &[dcid; 8], false, pn, data)
    }

    pub(crate) fn packet(
        v2: bool,
        dcid: &[u8],
        scid: &[u8],
        original: &[u8],
        server: bool,
        pn: u8,
        mut data: Vec<u8>,
    ) -> Vec<u8> {
        let mut header = if v2 {
            vec![0xd0, 0x6b, 0x33, 0x43, 0xcf]
        } else {
            vec![0xc0, 0, 0, 0, 1]
        };
        header.push(dcid.len() as u8);
        header.extend(dcid);
        header.push(scid.len() as u8);
        header.extend(scid);
        header.push(0);
        let len = (if server { 128 } else { 1200 } - header.len() - 2) as u16;
        header.extend((0x4000 | len).to_be_bytes());
        header.push(pn);
        data.resize(len as usize - 17, 0);
        let mut initial = [0; 32];
        Hmac::<Sha256>::mac_into(if v2 { &V2 } else { &V1 }, original, &mut initial);
        let client = label::<32>(&initial, if server { b"server in" } else { b"client in" });
        let hp = label::<16>(&client, if v2 { b"quicv2 hp" } else { b"quic hp" });
        let key = label::<16>(&client, if v2 { b"quicv2 key" } else { b"quic key" });
        let mut iv = label::<12>(&client, if v2 { b"quicv2 iv" } else { b"quic iv" });
        iv[11] ^= pn;
        let encrypted = Aes128Gcm::new(&key).encrypt(&iv, &data, &header).unwrap();
        let mut mask = encrypted[3..19].try_into().unwrap();
        Aes::new(&hp).unwrap().encrypt_block(&mut mask);
        header[0] ^= mask[0] & 15;
        *header.last_mut().unwrap() ^= mask[1];
        header.extend(encrypted);
        header
    }

    #[test]
    fn quic_initial_reordering_overlap_and_bounds() {
        let hello = crate::flow::sniff::tests::client_hello(b"edge.example");
        for v2 in [false, true] {
            let mut m = Message::default();
            for (pn, start, end) in [(0, 35, hello.len()), (1, 0, 32), (2, 0, 32)] {
                assert_eq!(
                    m.push(&fragment(v2, 1, 2, pn, start as u16, &hello[start..end])),
                    Some(Progress::Incomplete)
                );
            }
            assert_eq!(
                m.push(&fragment(v2, 1, 2, 3, 30, &hello[30..40])),
                Some(Progress::Complete(Some("edge.example".into())))
            );
            assert_eq!(m.push(&fragment(v2, 1, 2, 4, 1, &[0xff])), None);
        }
        let mut m = Message::default();
        assert!(m.insert(usize::MAX, &[1]).is_none());
        assert!(m.insert(MAX_PREFIX - 1, &[1, 2]).is_none());
        assert!(m.frames(&[6, 0, 4, 1, 0, 0x40, 0]).is_none());
        assert!(Message::default().frames(&[6, 0, 4, 1, 2]).is_none());
        assert!(Message::default().frames(&[0x1f]).is_none());
        assert!(
            Message::default()
                .frames(&[6, 0, 1, 1].repeat(65))
                .is_none()
        );
        assert_eq!(
            Message::default().frames(&[2, 1, 0, 0, 0, 1, 0]),
            Some(Progress::Control)
        );
    }
    fn name(packet: &[u8]) -> Option<String> {
        match Message::default().push(packet)? {
            Progress::Complete(name) => name,
            _ => None,
        }
    }
    #[test]
    fn quic_initial_rfc_9001_and_9369() {
        for packet in [
            include_bytes!("../../../tests/rfc9001-client-initial.bin"),
            include_bytes!("../../../tests/rfc9369-client-initial.bin"),
        ] {
            assert_eq!(name(packet).as_deref(), Some("example.com"));
            for n in 0..packet.len() {
                assert_eq!(name(&packet[..n]), None);
            }
            for i in [0, 4, 5, 9, 16, 20, 400, 1199] {
                let mut bad = *packet;
                bad[i] ^= 1;
                assert_eq!(name(&bad), None);
            }
        }
    }
}
