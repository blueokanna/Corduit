//! GlobalProtect SSL tunnel records. The EtherType and length are big endian,
//! the data flag is little endian. Keepalives contain only the magic number.

pub const HEADER: usize = 16;
pub const MAX_MTU: usize = 16_384 - HEADER;
pub const KEEPALIVE: [u8; HEADER] = [0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    Header,
    Length,
    Family,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Record<'a> {
    Keepalive,
    Data(&'a [u8]),
}

fn family(ether_type: u16, len: usize, mtu: usize) -> Result<u8, Error> {
    let (version, min) = match ether_type {
        0x0800 => (4, 20),
        0x86dd => (6, 40),
        _ => return Err(Error::Family),
    };
    if !(min..=mtu.min(MAX_MTU)).contains(&len) {
        return Err(Error::Length);
    }
    Ok(version)
}

pub fn data_header(packet: &[u8], mtu: usize) -> Result<[u8; HEADER], Error> {
    let ether_type = match packet.first().map(|b| b >> 4) {
        Some(4) => 0x0800,
        Some(6) => 0x86dd,
        _ => return Err(Error::Family),
    };
    family(ether_type, packet.len(), mtu)?;
    let mut out = KEEPALIVE;
    out[4..6].copy_from_slice(&ether_type.to_be_bytes());
    out[6..8].copy_from_slice(&(packet.len() as u16).to_be_bytes());
    out[8] = 1;
    Ok(out)
}

/// Returns one complete frame. The caller advances by HEADER plus the
/// payload size and validates the inner IP length and destination.
pub fn decode(input: &[u8], mtu: usize) -> Result<Option<Record<'_>>, Error> {
    let Some(header) = input.first_chunk::<HEADER>() else {
        return Ok(None);
    };
    if header == &KEEPALIVE {
        return Ok(Some(Record::Keepalive));
    }
    if header[..4] != KEEPALIVE[..4] || header[8..] != 1u64.to_le_bytes() {
        return Err(Error::Header);
    }
    let size = usize::from(u16::from_be_bytes([header[6], header[7]]));
    let version = family(u16::from_be_bytes([header[4], header[5]]), size, mtu)?;
    let Some(packet) = input.get(HEADER..HEADER + size) else {
        return Ok(None);
    };
    if packet[0] >> 4 != version {
        return Err(Error::Family);
    }
    Ok(Some(Record::Data(packet)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_stack_frames_keepalive_and_partial_records() {
        let mut wire = [0; HEADER + 40 + HEADER];
        wire[HEADER + 40..].copy_from_slice(&KEEPALIVE);
        for (ip, kind) in [(0x45, [8, 0]), (0x60, [0x86, 0xdd])] {
            wire[HEADER] = ip;
            let head = data_header(&wire[HEADER..HEADER + 40], 1280).unwrap();
            assert_eq!(head[4..8], [kind[0], kind[1], 0, 40]);
            wire[..HEADER].copy_from_slice(&head);
            for end in 0..HEADER + 40 {
                assert_eq!(decode(&wire[..end], 1280), Ok(None));
            }
            assert_eq!(
                decode(&wire, 1280),
                Ok(Some(Record::Data(&wire[HEADER..HEADER + 40])))
            );
            assert_eq!(
                decode(&wire[HEADER + 40..], 1280),
                Ok(Some(Record::Keepalive))
            );
            wire[HEADER] = 0;
            assert_eq!(decode(&wire, 1280), Err(Error::Family));
        }
        for i in [0, 4, 5, 6, 7, 8, 15] {
            let mut invalid = KEEPALIVE;
            invalid[i] ^= 1;
            assert!(decode(&invalid, 1280).is_err());
        }
        for len in [0, 39, 1281, 65535u16] {
            wire[6..8].copy_from_slice(&len.to_be_bytes());
            assert_eq!(decode(&wire[..HEADER], 1280), Err(Error::Length));
        }
    }
}
