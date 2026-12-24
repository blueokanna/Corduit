//! VLESS addresses, Vision framing and XUDP shared by both directions.
pub(crate) mod vision;

pub(crate) const VISION_ADDONS: &[u8; 19] = b"\x12\x0a\x10xtls-rprx-vision";
use super::address::AddressRef;
use super::{ProtocolError, Result};
use alloc::vec::Vec;

pub(crate) const NEW: u8 = 1;
pub(crate) const KEEP: u8 = 2;
pub(crate) const END: u8 = 3;
pub(crate) const KEEP_ALIVE: u8 = 4;
pub(crate) const DATA: u8 = 1;
pub(crate) const ERROR: u8 = 2;
pub(crate) const UDP: u8 = 2;
pub(crate) const METADATA_SIZE: core::ops::RangeInclusive<usize> = 4..=512;

#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum VlessAddressType {
    Ipv4 = 1,
    Domain = 2,
    Ipv6 = 3,
}

pub(crate) fn write_address(out: &mut Vec<u8>, addr: AddressRef<'_>) -> Result<()> {
    match addr {
        AddressRef::Domain(name, _) => {
            if name.is_empty() || name.len() > 255 || name.bytes().any(|b| b <= b' ' || b == 127) {
                return Err(ProtocolError::AddressParse(
                    "Invalid VLESS destination".into(),
                ));
            }
            out.extend_from_slice(&[VlessAddressType::Domain as u8, name.len() as u8]);
            out.extend_from_slice(name.as_bytes());
        }
        AddressRef::Ipv4(ip, _) => {
            out.push(VlessAddressType::Ipv4 as u8);
            out.extend_from_slice(&ip.octets());
        }
        AddressRef::Ipv6(ip, _) => {
            out.push(VlessAddressType::Ipv6 as u8);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(())
}

pub(crate) fn xudp_header(
    out: &mut Vec<u8>,
    id: u16,
    addr: AddressRef<'_>,
    first: bool,
) -> Result<()> {
    if addr.port() == 0 {
        return Err(ProtocolError::AddressParse(
            "Invalid XUDP destination port".into(),
        ));
    }
    let offset = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[if first { NEW } else { KEEP }, DATA, UDP]);
    out.extend_from_slice(&addr.port().to_be_bytes());
    write_address(out, addr)?;
    let length = (out.len() - offset - 2) as u16;
    out[offset..offset + 2].copy_from_slice(&length.to_be_bytes());
    Ok(())
}
