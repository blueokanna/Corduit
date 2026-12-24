//! One mux session (ID 0) per client and destination. A KEEP may carry
//! the actual UDP reply source, or omit it to reuse the original target.
use super::{Error, Result, TargetAddr};
pub(super) use crate::protocol::vless::METADATA_SIZE;
use crate::protocol::vless::{DATA, END, ERROR, KEEP, KEEP_ALIVE, UDP, xudp_header};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};

pub(super) fn header(out: &mut Vec<u8>, target: &TargetAddr, first: bool) -> Result<()> {
    xudp_header(out, 0, target.into(), first).map_err(|e| Error::protocol(e.to_string()))
}

pub(super) struct Reply {
    pub source: Option<TargetAddr>,
    pub has_data: bool,
    pub discard: bool,
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "Invalid XUDP metadata")
}

pub(super) fn parse(bytes: &[u8]) -> io::Result<Reply> {
    let [0, 0, status, flags, extra @ ..] = bytes else {
        return Err(invalid());
    };
    if !matches!(*status, KEEP | END | KEEP_ALIVE) || flags & !(DATA | ERROR) != 0 {
        return Err(invalid());
    }
    if flags & ERROR != 0 {
        return Err(io::Error::new(
            ErrorKind::ConnectionReset,
            "XUDP session error",
        ));
    }
    if *status == END {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "XUDP session ended",
        ));
    }
    let source = if *status == KEEP && !extra.is_empty() {
        let [UDP, hi, lo, kind, addr @ ..] = extra else {
            return Err(invalid());
        };
        let port = u16::from_be_bytes([*hi, *lo]);
        if port == 0 {
            return Err(invalid());
        }
        let ip = |ip| TargetAddr::Ip(SocketAddr::new(ip, port));
        Some(match *kind {
            1 => ip(IpAddr::from(
                <[u8; 4]>::try_from(addr).map_err(|_| invalid())?,
            )),
            3 => ip(IpAddr::from(
                <[u8; 16]>::try_from(addr).map_err(|_| invalid())?,
            )),
            2 => {
                let (&len, name) = addr.split_first().ok_or_else(invalid)?;
                if len == 0
                    || len as usize != name.len()
                    || name.iter().any(|&b| b <= b' ' || b == 127)
                {
                    return Err(invalid());
                }
                TargetAddr::Domain(
                    std::str::from_utf8(name).map_err(|_| invalid())?.to_owned(),
                    port,
                )
            }
            _ => return Err(invalid()),
        })
    } else {
        None
    };
    Ok(Reply {
        source,
        has_data: flags & DATA != 0,
        discard: *status == KEEP_ALIVE,
    })
}
