//! Snell over TCP. A listener has one PSK and one configured routing identity.
use super::wire::{Framing, Request, destination, read};
use crate::common::error::{Error, Result};
use crate::common::stream::{BoxStream, SyncStream};
use crate::crypto::util::{ct_eq, zeroize};
use crate::engine::config::listener_options::SnellOptions;
use crate::engine::outbound::TargetAddr;
use crate::protocol::Address;
use crate::protocol::salts::SaltHistory;
use crate::protocol::snell::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, COMMAND_PING, COMMAND_UDP, MAX_PAYLOAD_LEN, REPLY_ERROR,
    REPLY_TUNNEL, REQUEST_VERSION, SnellStream, V6Codec,
};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;

pub(super) struct Service {
    key: Vec<u8>,
    version: u8,
    v6: Option<V6Codec>,
    client_id: Option<Vec<u8>>,
    user: Option<String>,
    udp: bool,
    salts: Arc<SaltHistory>,
}

impl Drop for Service {
    fn drop(&mut self) {
        zeroize(&mut self.key);
    }
}

impl Service {
    pub(super) fn new(options: SnellOptions<'_>, salts: Arc<SaltHistory>) -> Self {
        Self {
            key: options.auth.secret.as_bytes().to_vec(),
            version: options.version,
            v6: options
                .v6_mode
                .map(|mode| V6Codec::new(mode, options.auth.secret.as_bytes())),
            client_id: options.client_id.map(<[u8]>::to_vec),
            user: options.auth.user.map(str::to_owned),
            udp: options.auth.udp,
            salts,
        }
    }

    pub(super) fn accept(&self, socket: &TcpStream) -> Result<Option<(BoxStream, Request)>> {
        let socket = Box::new(socket.try_clone()?);
        let mut stream = if let Some(codec) = &self.v6 {
            SnellStream::new_v6(socket, &self.key, self.salts.clone(), codec.clone())
        } else {
            SnellStream::new(socket, &self.key, self.version, self.salts.clone())
        };
        let [version, command, len] = read(&mut stream)?;
        let mut id = [0; 255];
        let id = &mut id[..usize::from(len)];
        stream.read_exact(id)?;
        if version != REQUEST_VERSION
            || (self.version == 3 && len != 0)
            || self
                .client_id
                .as_ref()
                .is_some_and(|expected| !ct_eq(expected, id))
        {
            return Err(Error::protocol("Invalid Snell request or client identity"));
        }
        let connect = if self.version == 3 {
            COMMAND_CONNECT
        } else {
            COMMAND_CONNECT_V2
        };
        let (target, udp) = match command {
            COMMAND_PING => {
                stream.write_all(&[1])?;
                stream.flush()?;
                return Ok(None);
            }
            COMMAND_UDP if self.udp => {
                stream.use_datagram_records();
                stream.write_all(&[REPLY_TUNNEL])?;
                stream.flush()?;
                // Every forward record carries its own destination.
                let framing = if self.version == 6 {
                    Framing::SnellV6
                } else {
                    Framing::Snell
                };
                (TargetAddr::Ip(([0; 4], 0).into()), Some(framing))
            }
            cmd if cmd == connect || (self.version == 6 && cmd == COMMAND_CONNECT) => {
                let target = address(&mut stream, false)?;
                stream.defer_ack();
                (target, None)
            }
            _ => {
                stream.write_all(&[REPLY_ERROR, 1, 0])?;
                stream.flush()?;
                return Err(Error::protocol("Unsupported or disabled Snell command"));
            }
        };
        stream.set_read_timeout(None)?;
        Ok(Some((
            Box::new(stream),
            Request {
                user: self.user.clone(),
                target,
                udp,
            },
        )))
    }
}

fn address(input: &mut impl Read, udp: bool) -> Result<TargetAddr> {
    let [len] = read(input)?;
    if len == 0 && udp {
        let ip = match read(input)? {
            [4] => IpAddr::from(read::<4>(input)?),
            [6] => IpAddr::from(read::<16>(input)?),
            _ => return Err(Error::protocol("Invalid Snell UDP address family")),
        };
        let port = u16::from_be_bytes(read(input)?);
        return destination(
            Address::from_socket_addr((ip.to_canonical(), port).into()),
            false,
        );
    }
    let mut host = vec![0; usize::from(len)];
    input.read_exact(&mut host)?;
    let host = String::from_utf8(host).map_err(|_| Error::protocol("Invalid Snell hostname"))?;
    destination(
        Address::Domain(host, u16::from_be_bytes(read(input)?)),
        false,
    )
}

pub(super) fn datagram(mut record: &[u8]) -> Result<(TargetAddr, Vec<u8>)> {
    if read::<1>(&mut record)? != [1] {
        return Err(Error::protocol("Invalid Snell UDP forward record"));
    }
    let target = address(&mut record, true)?;
    Ok((target, record.to_vec()))
}

pub(super) fn reply(
    source: &TargetAddr,
    data: &[u8],
    mut frame: Vec<u8>,
    v6: bool,
) -> Option<Vec<u8>> {
    let TargetAddr::Ip(addr) = source else {
        return None;
    };
    let ip = addr.ip().to_canonical();
    let header = if ip.is_ipv4() { 7 } else { 19 };
    let limit = if v6 {
        crate::protocol::snell_v6::MAX_PAYLOAD
    } else {
        MAX_PAYLOAD_LEN
    };
    if addr.port() == 0 || data.len() > limit - header {
        return None;
    }
    match ip {
        IpAddr::V4(ip) => {
            frame.push(4);
            frame.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            frame.push(6);
            frame.extend_from_slice(&ip.octets());
        }
    }
    frame.extend_from_slice(&addr.port().to_be_bytes());
    frame.extend_from_slice(data);
    Some(frame)
}
