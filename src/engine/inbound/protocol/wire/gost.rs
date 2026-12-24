//! GOST Relay v1 CONNECT over TLS. Only connected TCP and UDP are admitted.
use super::{Address, Error, Framing, Read, Request, Result, TlsAuth, destination, read};
use crate::crypto::hash::Sha256;

pub(super) fn request(auth: &TlsAuth, input: &mut impl Read) -> Result<Request> {
    let [version, command, hi, lo] = read(input)?;
    let length = usize::from(u16::from_be_bytes([hi, lo]));
    if version != 1 || !matches!(command, 1 | 0x81) || !(1..=8192).contains(&length) {
        return Err(Error::protocol("Invalid GOST Relay CONNECT header"));
    }
    let mut features = vec![0; length];
    input.read_exact(&mut features)?;
    let mut rest = features.as_slice();
    let (mut key, mut addr, mut network) = (None, None, None);
    while !rest.is_empty() {
        let [kind, hi, lo] = read(&mut rest)?;
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let (field, tail) = rest
            .split_at_checked(len)
            .ok_or_else(|| Error::protocol("Truncated GOST Relay feature"))?;
        rest = tail;
        match kind {
            // The configured digest includes both length octets. Only a complete,
            // canonical UserAuth feature can match a configured credential pair.
            1 if key.is_none() && (4..=385).contains(&len) => key = Some(Sha256::digest(field)),
            2 if addr.is_none() => addr = Some(field),
            4 if network.is_none() && matches!(field, [0, 0 | 1]) => network = Some(field[1]),
            _ => return Err(Error::protocol("Invalid or repeated GOST Relay feature")),
        }
    }
    let key = key.ok_or_else(|| Error::protocol("Missing GOST Relay authentication"))?;
    let user = auth.authenticate(&key)?;
    let legacy_udp = command == 0x81;
    let udp = legacy_udp || network == Some(1);
    if (legacy_udp && network == Some(0)) || (udp && !auth.udp) {
        return Err(Error::protocol(
            "Conflicting or disabled GOST Relay network",
        ));
    }
    let addr = addr.ok_or_else(|| Error::protocol("Missing GOST Relay destination"))?;
    let (address, consumed) =
        Address::read_from(addr).map_err(|_| Error::protocol("Invalid GOST Relay destination"))?;
    if consumed != addr.len() {
        return Err(Error::protocol("Trailing GOST Relay address bytes"));
    }
    Ok(Request {
        user,
        target: destination(address, false)?,
        udp: udp.then_some(Framing::LengthPrefixed),
    })
}
