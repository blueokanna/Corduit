//! Datagram envelopes shared by VMess and VLESS. VMess supplies its own
//! chunk boundary except in mux mode, which is a continuous byte stream.
mod xudp;

use super::TargetAddr;
use super::udp_sessions::matches_source;
use crate::engine::error::{Error, Result};
use crate::protocol::packetaddr;
use std::io::{self, Read};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Encoding {
    Plain,
    PacketAddr,
    Xudp,
}

impl Encoding {
    pub(super) fn accepts_domain(self, require_ip_reply: bool) -> bool {
        match self {
            Self::Plain => !require_ip_reply,
            Self::PacketAddr => false,
            Self::Xudp => true,
        }
    }

    pub(super) fn parse(
        config: &crate::engine::config::OutboundConfig,
        vision: bool,
    ) -> Result<Self> {
        for unsupported in ["packet_encoding", "xudp", "mux", "smux", "multiplex"] {
            if config.options.contains_key(unsupported) {
                return Err(Error::config(format!(
                    "Unsupported option {unsupported}, use packet-encoding"
                )));
            }
        }
        let value = config.options.get("packet-encoding");
        let encoding = match value.map(|v| v.as_str()) {
            None if vision => Self::Xudp,
            None | Some(Some("" | "none" | "plain")) => Self::Plain,
            Some(Some("packetaddr")) => Self::PacketAddr,
            Some(Some("xudp")) => Self::Xudp,
            _ => return Err(Error::config("Unsupported UDP packet-encoding")),
        };
        if vision && encoding != Self::Xudp {
            return Err(Error::config("VLESS Vision requires XUDP for UDP"));
        }
        Ok(encoding)
    }

    pub(super) fn destination(self, target: &TargetAddr) -> std::borrow::Cow<'_, TargetAddr> {
        if self == Self::PacketAddr {
            std::borrow::Cow::Owned(TargetAddr::Domain(packetaddr::HOST.into(), 0))
        } else {
            std::borrow::Cow::Borrowed(target)
        }
    }

    pub(super) fn is_placeholder(self, target: &TargetAddr) -> bool {
        self == Self::PacketAddr
            && matches!(target, TargetAddr::Domain(host, 0) if host == packetaddr::HOST)
    }

    pub(super) fn packet_overhead(self, target: &TargetAddr) -> Result<usize> {
        if self == Self::Plain
            && matches!(target, TargetAddr::Domain(host, _) if host.trim_end_matches('.').eq_ignore_ascii_case(packetaddr::HOST))
        {
            return Err(Error::protocol("Reserved PacketAddr destination"));
        }
        if self != Self::PacketAddr {
            return Ok(0);
        }
        match target {
            TargetAddr::Ip(addr) => Ok(packetaddr::header_len(addr.ip())),
            TargetAddr::Domain(..) => Err(Error::protocol("PacketAddr requires an IP destination")),
        }
    }

    pub(super) fn encode_stream(
        self,
        out: &mut Vec<u8>,
        target: &TargetAddr,
        data: &[u8],
        first: bool,
    ) -> Result<()> {
        out.clear();
        if self == Self::Xudp {
            xudp::header(out, target, first)?;
        }
        let length = u16::try_from(data.len() + self.packet_overhead(target)?)
            .map_err(|_| Error::protocol("UDP frame too large"))?;
        out.reserve_exact(usize::from(length) + 2);
        out.extend_from_slice(&length.to_be_bytes());
        if self == Self::PacketAddr {
            packet_address(out, target)?;
        }
        out.extend_from_slice(data);
        Ok(())
    }
}

pub(super) fn packet_address(out: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    let TargetAddr::Ip(address) = target else {
        return Err(Error::protocol("PacketAddr requires an IP destination"));
    };
    packetaddr::write(out, *address);
    Ok(())
}

pub(super) fn packet_offset(packet: &[u8], target: &TargetAddr) -> io::Result<Option<usize>> {
    let mut payload = packet;
    let source = TargetAddr::Ip(packetaddr::read(&mut payload)?);
    Ok(matches_source(target, &source).then_some(packet.len() - payload.len()))
}

enum Stage {
    Prefix,
    Metadata,
    Length,
    Payload,
}

pub(super) struct Frame {
    pub(super) bytes: Vec<u8>,
    pos: usize,
    pub(super) started: Option<Instant>,
    stage: Stage,
    pub(super) source: Option<TargetAddr>,
    discard: bool,
}

impl Frame {
    pub(super) fn new() -> Self {
        Self {
            bytes: vec![0; 2],
            pos: 0,
            started: None,
            stage: Stage::Prefix,
            source: None,
            discard: false,
        }
    }

    fn expect(&mut self, stage: Stage, size: usize) {
        self.stage = stage;
        self.bytes.resize(size, 0);
        self.pos = 0;
    }

    pub(super) fn reset(&mut self) {
        self.expect(Stage::Prefix, 2);
        self.started = None;
        self.source = None;
        self.discard = false;
    }

    // Advance by at most one read so a hot mux stream cannot monopolize a pool worker.
    pub(super) fn advance(
        &mut self,
        reader: &mut dyn Read,
        encoding: Encoding,
        target: &TargetAddr,
    ) -> io::Result<bool> {
        let n = reader.read(&mut self.bytes[self.pos..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.started.get_or_insert_with(Instant::now);
        self.pos += n;
        if self.pos < self.bytes.len() {
            return Ok(false);
        }
        match self.stage {
            Stage::Prefix if encoding == Encoding::Xudp => {
                let len = u16::from_be_bytes([self.bytes[0], self.bytes[1]]) as usize;
                if !xudp::METADATA_SIZE.contains(&len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid XUDP metadata size",
                    ));
                }
                self.expect(Stage::Metadata, len);
                return Ok(false);
            }
            Stage::Metadata => {
                let reply = xudp::parse(&self.bytes)?;
                if reply.has_data {
                    self.discard = reply.discard
                        || reply
                            .source
                            .as_ref()
                            .is_some_and(|src| !matches_source(target, src));
                    self.source = reply.source;
                    self.expect(Stage::Length, 2);
                } else {
                    self.reset();
                }
                return Ok(false);
            }
            Stage::Prefix | Stage::Length => {
                let len = u16::from_be_bytes([self.bytes[0], self.bytes[1]]) as usize;
                let limit = self.source.as_ref().unwrap_or(target).udp_payload_limit();
                if encoding != Encoding::PacketAddr && !self.discard && len > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Oversized UDP reply",
                    ));
                }
                self.expect(Stage::Payload, len);
                if len > 0 {
                    return Ok(false);
                }
            }
            Stage::Payload => (),
        }
        if encoding == Encoding::PacketAddr {
            let Some(offset) = packet_offset(&self.bytes, target)? else {
                self.reset();
                return Ok(false);
            };
            if self.bytes.len() - offset > target.udp_payload_limit() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Oversized PacketAddr reply",
                ));
            }
            self.bytes.drain(..offset);
        }
        if self.discard {
            self.reset();
            return Ok(false);
        }
        Ok(true)
    }
}
