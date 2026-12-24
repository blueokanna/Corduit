//! Shadowsocks AEAD listeners share replay state within one engine instance.
mod native;
pub(super) use native::Datagrams;

use super::HANDSHAKE;
use super::psk::{Modern, Replay};
use super::wire::{Framing, Request, destination};
use crate::common::error::{Error, Result};
use crate::common::stream::{BoxStream, SyncStream};
use crate::engine::config::listener_options::ShadowsocksOptions;
use crate::engine::config::shadowsocks_options::Credentials;
use crate::protocol::Address;
use crate::protocol::salts::SaltHistory;
use crate::protocol::shadowsocks::{CipherSpec, ShadowsocksStream, sip022::Keys};
use std::io::Read;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

const V1: &str = "sp.udp-over-tcp.arpa";
const V2: &str = "sp.v2.udp-over-tcp.arpa";

enum Method {
    Legacy {
        spec: CipherSpec,
        password: String,
        salts: Arc<SaltHistory>,
    },
    Sip022 {
        keys: Arc<Keys>,
        replay: Arc<Modern>,
    },
}

pub(super) struct Service {
    method: Method,
    user: Option<String>,
    pub(super) udp: bool,
}

impl Service {
    pub(super) fn new(options: ShadowsocksOptions<'_>, replay: &Replay) -> Result<Self> {
        let method = match (options.credentials, replay) {
            (Credentials::Aead2017(spec, password), Replay::Legacy(salts)) => Method::Legacy {
                spec,
                password: password.into(),
                salts: salts.clone(),
            },
            (Credentials::Aead2022(keys), Replay::Sip022(state)) => Method::Sip022 {
                keys,
                replay: state.clone(),
            },
            _ => return Err(Error::config("Inconsistent Shadowsocks replay state")),
        };
        Ok(Self {
            method,
            user: options.user.map(str::to_owned),
            udp: options.udp,
        })
    }

    pub(super) fn accept(&self, socket: &TcpStream) -> Result<(BoxStream, Request)> {
        let inner = Box::new(socket.try_clone()?);
        let end = Instant::now() + HANDSHAKE;
        let (mut stream, addr) = match &self.method {
            Method::Legacy {
                spec,
                password,
                salts,
            } => {
                let (mut stream, incoming, response) =
                    ShadowsocksStream::accept(inner, *spec, password, end)?;
                let addr = read_address(&mut stream)?;
                salts.remember(&incoming)?;
                salts.remember(&response)?;
                (stream, addr)
            }
            Method::Sip022 { keys, replay } => {
                keys.accept(inner, &replay.tcp, end).inspect_err(|_| {
                    // Drain until EOF or the listener's absolute handshake deadline,
                    // without disclosing how much of a rejected header was read.
                    let _ = std::io::copy(&mut &*socket, &mut std::io::sink());
                })?
            }
        };
        let (target, udp) = match &addr {
            Address::Domain(name, 0) if self.udp && name.eq_ignore_ascii_case(V1) => {
                (destination(addr, true)?, Some(Framing::Uot))
            }
            Address::Domain(name, 0) if self.udp && name.eq_ignore_ascii_case(V2) => {
                let mut mode = [0];
                stream.read_exact(&mut mode)?;
                let address = read_address(&mut stream)?;
                match mode {
                    [1] => (destination(address, false)?, Some(Framing::LengthPrefixed)),
                    [0] => (destination(addr, true)?, Some(Framing::Uot)),
                    _ => return Err(Error::protocol("Unknown UoT v2 mode")),
                }
            }
            _ => (destination(addr, false)?, None),
        };
        stream.set_read_timeout(None)?;
        Ok((
            Box::new(stream),
            Request {
                user: self.user.clone(),
                target,
                udp,
            },
        ))
    }
}

fn read_address(reader: &mut impl Read) -> Result<Address> {
    Address::read_from_reader(reader).map_err(|_| Error::protocol("Invalid Shadowsocks address"))
}
