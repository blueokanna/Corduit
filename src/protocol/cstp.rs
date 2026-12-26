//! Cisco SSL Tunnel Protocol v1. Decoding borrows the input and only returns
//! a complete record. The TLS transport owns buffering and retransmission.
use core::net::IpAddr;

pub const HEADER: usize = 8;
/// One complete CSTP frame must fit in one TLS plaintext record.
pub const MAX_MTU: usize = 16_384 - HEADER;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Data = 0,
    Probe = 3,
    Response = 4,
    Disconnect = 5,
    KeepAlive = 7,
    Terminate = 9,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header,
    Unsupported,
    Length,
    Packet,
}

impl Kind {
    pub fn header(self, size: usize, mtu: usize) -> Result<[u8; HEADER], Error> {
        let valid = match self {
            Self::Data => (20..=mtu.min(MAX_MTU)).contains(&size),
            Self::Disconnect | Self::Terminate => size <= 4096,
            Self::KeepAlive | Self::Probe | Self::Response => size == 0,
        };
        if !valid {
            return Err(Error::Length);
        }
        let [hi, lo] = (size as u16).to_be_bytes();
        Ok([b'S', b'T', b'F', 1, hi, lo, self as u8, 0])
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Record<'a> {
    pub kind: Kind,
    pub payload: &'a [u8],
}

/// `Ok(None)` requests more bytes. An invalid header fails before the caller
/// allocates or waits for the advertised length. Compression is never offered.
pub fn decode(input: &[u8], mtu: usize) -> Result<Option<Record<'_>>, Error> {
    let Some(head) = input.first_chunk::<HEADER>() else {
        return Ok(None);
    };
    if head[..4] != *b"STF\x01" || head[7] != 0 {
        return Err(Error::Header);
    }
    let kind = match head[6] {
        0 => Kind::Data,
        3 => Kind::Probe,
        4 => Kind::Response,
        5 => Kind::Disconnect,
        7 => Kind::KeepAlive,
        9 => Kind::Terminate,
        _ => return Err(Error::Unsupported),
    };
    let size = u16::from_be_bytes([head[4], head[5]]) as usize;
    kind.header(size, mtu)?;
    Ok(input
        .get(HEADER..HEADER + size)
        .map(|payload| Record { kind, payload }))
}

/// Require one entire IP packet. Validate its destination before the stack
/// can generate any reply on the tunnel. Transport checksums belong to IP I/O.
pub fn destination(packet: &[u8]) -> Result<IpAddr, Error> {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let len = usize::from(packet[0] & 15) * 4;
            if !(20..=packet.len()).contains(&len)
                || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
            {
                return Err(Error::Packet);
            }
            Ok(IpAddr::from(*packet[16..].first_chunk::<4>().unwrap()))
        }
        Some(6) if packet.len() >= 40 => {
            if 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len() {
                return Err(Error::Packet);
            }
            Ok(IpAddr::from(*packet[24..].first_chunk::<16>().unwrap()))
        }
        _ => Err(Error::Packet),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_and_coalesced_records_preserve_boundaries() {
        let input =
            b"STF\x01\0\x14\0\0\x45\0\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\x0a\0\0\x02STF\x01\0\0\x03\0";
        for n in 0..28 {
            assert_eq!(decode(&input[..n], 1400), Ok(None));
        }
        let first = decode(input, 1400).unwrap().unwrap();
        assert_eq!(first.kind, Kind::Data);
        assert_eq!(destination(first.payload), Ok([10, 0, 0, 2].into()));
        assert_eq!(
            decode(&input[28..], 1400).unwrap().unwrap().kind,
            Kind::Probe
        );
        assert_eq!(
            Kind::Response.header(0, 1400).unwrap(),
            *b"STF\x01\0\0\x04\0"
        );
    }

    #[test]
    fn rejects_invalid_lengths_types_reserved_bits_and_ip_frames() {
        for head in [
            b"STF\x01\xff\xff\0\0",
            b"STF\x01\0\x01\x07\0",
            b"STF\x01\0\0\x08\0",
            b"STF\x01\0\0\x04\x01",
            b"STF\x02\0\0\x03\0",
            b"STF\x01\0\0\x0a\0",
        ] {
            assert!(decode(head, 1400).is_err());
        }
        assert_eq!(Kind::Data.header(1401, 1400), Err(Error::Length));
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        assert_eq!(destination(&packet), Ok([0u8; 16].into()));
        packet[5] = 1;
        assert_eq!(destination(&packet), Err(Error::Packet));
        packet[0] = 0x4f;
        packet[3] = 40;
        assert_eq!(destination(&packet), Err(Error::Packet));
    }
}
