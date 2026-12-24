//! V2Fly PacketAddr. The outer transport supplies the datagram boundary.
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};

pub(crate) const HOST: &str = "sp.packet-addr.v2fly.arpa";

pub(crate) fn header_len(ip: IpAddr) -> usize {
    if ip.to_canonical().is_ipv4() { 7 } else { 19 }
}

pub(crate) fn write(out: &mut Vec<u8>, address: SocketAddr) {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(2);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}

pub(crate) fn read(input: &mut impl Read) -> io::Result<SocketAddr> {
    let mut family = [0];
    input.read_exact(&mut family)?;
    let ip = match family[0] {
        1 => {
            let mut bytes = [0; 4];
            input.read_exact(&mut bytes)?;
            IpAddr::from(bytes)
        }
        2 => {
            let mut bytes = [0; 16];
            input.read_exact(&mut bytes)?;
            IpAddr::from(bytes).to_canonical()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unknown PacketAddr family",
            ));
        }
    };
    let mut port = [0; 2];
    input.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid PacketAddr port",
        ));
    }
    Ok(SocketAddr::new(ip, port))
}
