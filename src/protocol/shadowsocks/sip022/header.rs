//! Borrowed views over authenticated SIP022 plaintext. No wire address or
//! padding may extend into the next record.
use crate::protocol::address::AddressRef;

pub(super) fn valid(header: &[u8], expected: u8, time: u64) -> bool {
    header
        .first_chunk::<9>()
        .is_some_and(|[kind, timestamp @ ..]| {
            *kind == expected && time.abs_diff(u64::from_be_bytes(*timestamp)) <= 30
        })
}

fn unpad(data: &[u8]) -> Option<&[u8]> {
    let (length, rest) = data.split_first_chunk::<2>()?;
    rest.get(usize::from(u16::from_be_bytes(*length))..)
}

pub(super) fn variable(data: &[u8]) -> Option<(AddressRef<'_>, &[u8])> {
    let (address, offset) = AddressRef::parse(data).ok()?;
    let rest = &data[offset..];
    // At least one byte of padding or payload must follow the length.
    if rest.len() <= 2 {
        return None;
    }
    Some((address, unpad(rest)?))
}

pub(super) fn datagram(
    data: &[u8],
    client: Option<[u8; 8]>,
    time: u64,
) -> Option<(AddressRef<'_>, &[u8])> {
    let (header, rest) = data.split_first_chunk::<9>()?;
    if !valid(header, u8::from(client.is_some()), time) {
        return None;
    }
    let rest = match client {
        Some(id) => rest.strip_prefix(&id)?,
        None => rest,
    };
    let body = unpad(rest)?;
    let (address, offset) = AddressRef::parse(body).ok()?;
    Some((address, &body[offset..]))
}
