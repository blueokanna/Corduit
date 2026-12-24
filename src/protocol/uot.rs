//! Address codec for [UDP over TCP](https://sing-box.sagernet.org/en/docs/configuration/shared/udp-over-tcp/).
//!
//! UoT v1 and unconnected v2 share the datagram address tags. The initial
//! v2 request instead uses standard SOCKS tags and the mode byte.

use super::address::{AddressRef, AddressType};
use super::error::{ProtocolError, Result};
use alloc::vec::Vec;

pub const V1_HOST: &str = "sp.udp-over-tcp.arpa";
pub const V2_HOST: &str = "sp.v2.udp-over-tcp.arpa";

fn decode_type(tag: u8) -> Result<AddressType> {
    match tag {
        0 => Ok(AddressType::IPv4),
        1 => Ok(AddressType::IPv6),
        2 => Ok(AddressType::Domain),
        _ => Err(ProtocolError::UnsupportedAddressType(tag)),
    }
}

/// Read a datagram address without allocating or modifying the input.
pub fn parse_address(input: &[u8]) -> Result<(AddressRef<'_>, usize)> {
    AddressRef::parse_with_address_type(input, decode_type)
}

/// Read exactly one datagram address from a stream.
#[cfg(feature = "std")]
pub fn read_address(input: &mut impl std::io::Read) -> Result<super::Address> {
    super::Address::read_with_address_type(input, decode_type)
}

/// Append a datagram address with UoT tags.
pub fn write_address(address: AddressRef<'_>, output: &mut Vec<u8>) -> Result<()> {
    let start = output.len();
    address.write_to_vec(output)?;
    output[start] = match address.address_type() {
        AddressType::IPv4 => 0,
        AddressType::IPv6 => 1,
        AddressType::Domain => 2,
    };
    Ok(())
}
