//! Authenticated requests and datagram framing for stream listeners.
mod gost;
use crate::common::domain::is_hostname;
use crate::engine::config::listener_options::{TlsAuth, TlsProtocol as Kind};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::TargetAddr;
use crate::protocol::Address;
use crate::protocol::uot;
use crate::protocol::vless::{DATA, END, KEEP, KEEP_ALIVE, METADATA_SIZE, NEW, UDP, xudp_header};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(super) struct Request {
    pub user: Option<String>,
    pub target: TargetAddr,
    pub udp: Option<Framing>,
}

#[derive(Clone, Copy)]
pub(super) enum Framing {
    Trojan,
    LengthPrefixed,
    PacketAddr,
    Snell,
    SnellV6,
    Uot,
    Xudp { id: u16, initial_data: bool },
}

#[derive(Clone, Copy)]
pub(in crate::engine::inbound) enum UotHeader {
    V1,
    V2,
}

impl UotHeader {
    pub(in crate::engine::inbound) fn for_host(host: &str, port: u16) -> Option<Self> {
        if port != 0 {
            return None;
        }
        if host.eq_ignore_ascii_case(uot::V1_HOST) {
            Some(Self::V1)
        } else if host.eq_ignore_ascii_case(uot::V2_HOST) {
            Some(Self::V2)
        } else {
            None
        }
    }

    pub(super) fn read(self, input: &mut impl Read) -> Result<(TargetAddr, Framing)> {
        if matches!(self, Self::V2) {
            let [mode] = read(input)?;
            if mode > 1 {
                return Err(Error::protocol("Unknown UoT v2 mode"));
            }
            let addr = Address::read_from_reader(input)
                .map_err(|_| Error::protocol("Invalid UoT v2 destination"))?;
            if mode == 1 {
                return Ok((destination(addr, false)?, Framing::LengthPrefixed));
            }
        }
        let host = match self {
            Self::V1 => uot::V1_HOST,
            Self::V2 => uot::V2_HOST,
        };
        Ok((TargetAddr::Domain(host.into(), 0), Framing::Uot))
    }
}

pub(super) fn read<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut data = [0; N];
    input.read_exact(&mut data)?;
    Ok(data)
}

fn crlf(input: &mut impl Read) -> Result<()> {
    if read::<2>(input)? != *b"\r\n" {
        return Err(Error::protocol("Invalid Trojan delimiter"));
    }
    Ok(())
}

pub(super) fn destination(addr: Address, placeholder: bool) -> Result<TargetAddr> {
    if addr.port() == 0 && !placeholder {
        return Err(Error::protocol("Invalid destination port"));
    }
    if let Address::Domain(name, port) = addr {
        let name = name.strip_suffix('.').unwrap_or(&name);
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }
        if !is_hostname(name) {
            return Err(Error::protocol("Invalid destination hostname"));
        }
        return Ok(TargetAddr::Domain(name.to_ascii_lowercase(), port));
    }
    Ok(addr.into())
}

fn trojan_address(input: &mut impl Read, placeholder: bool) -> Result<TargetAddr> {
    let addr =
        Address::read_from_reader(input).map_err(|_| Error::protocol("Invalid Trojan address"))?;
    destination(addr, placeholder)
}

fn vless_address(input: &mut impl Read, allow_packetaddr: bool) -> Result<TargetAddr> {
    let port = u16::from_be_bytes(read(input)?);
    let addr = match read::<1>(input)?[0] {
        1 => Address::Ipv4(Ipv4Addr::from(read::<4>(input)?), port),
        2 => {
            let mut bytes = vec![0; read::<1>(input)?[0] as usize];
            input.read_exact(&mut bytes)?;
            Address::Domain(
                String::from_utf8(bytes).map_err(|_| Error::protocol("Invalid VLESS hostname"))?,
                port,
            )
        }
        3 => Address::Ipv6(Ipv6Addr::from(read::<16>(input)?), port),
        _ => return Err(Error::protocol("Invalid VLESS address type")),
    };
    let placeholder = allow_packetaddr
        && matches!(&addr, Address::Domain(host, 0) if host == crate::protocol::packetaddr::HOST);
    destination(addr, placeholder)
}

impl TlsAuth {
    #[cfg(test)]
    pub(super) fn request(&self, input: &mut impl Read) -> Result<Request> {
        self.read_request(input, |_, _, _| panic!("Vision requires a TLS stream"))
    }

    pub(super) fn read_request<R: Read>(
        &self,
        input: &mut R,
        start_vision: impl FnOnce(&mut R, [u8; 16], bool),
    ) -> Result<Request> {
        let mut vision = None;
        let user = match self.kind {
            Kind::Trojan => {
                let user = self.authenticate(&read::<56>(input)?)?;
                crlf(input)?;
                user
            }
            Kind::GostRelay => return gost::request(self, input),
            Kind::Vless => {
                if read::<1>(input)? != [0] {
                    return Err(Error::protocol("Unsupported VLESS version"));
                }
                let uuid = read::<16>(input)?;
                let user = self.authenticate(&uuid)?;
                if self.vision {
                    let expected = crate::protocol::vless::VISION_ADDONS;
                    if read::<1>(input)? != [expected[0]] || read::<18>(input)? != expected[1..] {
                        return Err(Error::protocol("Expected VLESS Vision flow"));
                    }
                    vision = Some(uuid);
                } else if read::<1>(input)? != [0] {
                    return Err(Error::protocol("Unexpected VLESS addons"));
                }
                user
            }
        };
        let udp = match (self.kind, read::<1>(input)?[0]) {
            (_, 1) => None,
            (Kind::Trojan, 3) if self.udp => Some(Framing::Trojan),
            (Kind::Vless, 2) if self.udp && !self.vision => Some(Framing::LengthPrefixed),
            (Kind::Vless, 3) if self.udp => {
                // The first XUDP NEW is already inside Vision. A TCP destination is not.
                if let Some(uuid) = vision {
                    start_vision(input, uuid, false);
                }
                let (id, status, initial_data, target) = metadata(input)?;
                let (NEW, Some(target)) = (status, target) else {
                    return Err(Error::protocol("Expected XUDP session opening"));
                };
                return Ok(Request {
                    user,
                    target,
                    udp: Some(Framing::Xudp { id, initial_data }),
                });
            }
            _ => return Err(Error::protocol("Unsupported inbound command")),
        };
        let target = match self.kind {
            Kind::Trojan => {
                // The UDP request address is advisory. Each frame has its own destination.
                let target = trojan_address(input, udp.is_some())?;
                crlf(input)?;
                target
            }
            Kind::Vless => vless_address(input, udp.is_some())?,
            Kind::GostRelay => unreachable!("GOST request handled separately"),
        };
        if let Some(uuid) = vision {
            start_vision(input, uuid, true);
        }
        let udp = match (&target, udp) {
            (TargetAddr::Domain(host, _), Some(Framing::LengthPrefixed))
                if host == crate::protocol::packetaddr::HOST =>
            {
                Some(Framing::PacketAddr)
            }
            (_, framing) => framing,
        };
        Ok(Request { user, target, udp })
    }
}

pub(super) fn datagram(
    input: &mut impl Read,
    fixed: Option<&TargetAddr>,
) -> Result<(TargetAddr, Vec<u8>)> {
    let target = match fixed {
        Some(addr) => addr.clone(),
        None => trojan_address(input, false)?,
    };
    let len = u16::from_be_bytes(read(input)?) as usize;
    if fixed.is_none() {
        crlf(input)?;
    }
    if len > target.udp_payload_limit() {
        return Err(Error::protocol("Oversized UDP payload"));
    }
    let mut data = vec![0; len];
    input.read_exact(&mut data)?;
    Ok((target, data))
}

fn metadata(input: &mut impl Read) -> Result<(u16, u8, bool, Option<TargetAddr>)> {
    let len = usize::from(u16::from_be_bytes(read(input)?));
    if !METADATA_SIZE.contains(&len) {
        return Err(Error::protocol("Invalid XUDP metadata length"));
    }
    let mut buffer = [0; *METADATA_SIZE.end()];
    input.read_exact(&mut buffer[..len])?;
    let [hi, lo, status, flags, rest @ ..] = &buffer[..len] else {
        return Err(Error::protocol("Incomplete XUDP metadata"));
    };
    let mut rest = rest;
    let id = u16::from_be_bytes([*hi, *lo]);
    if flags & !DATA != 0 || !matches!(*status, NEW | KEEP | END | KEEP_ALIVE) {
        return Err(Error::protocol("Invalid XUDP status or flags"));
    }
    let target = if !rest.is_empty() && matches!(*status, NEW | KEEP) {
        if read::<1>(&mut rest)? != [UDP] {
            return Err(Error::protocol(
                "Only UDP sessions are accepted in VLESS mux",
            ));
        }
        Some(vless_address(&mut rest, false)?)
    } else {
        None
    };
    // An optional eight-byte global ID belongs to NEW. Never join sessions across TLS connections.
    if !(rest.is_empty() || (*status == NEW && rest.len() == 8)) {
        return Err(Error::protocol("Unexpected XUDP metadata"));
    }
    Ok((id, *status, flags & DATA != 0, target))
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Incoming {
    Datagram(u16, (TargetAddr, Vec<u8>)),
    Control,
    End(u16),
}

pub(super) enum Decoder {
    Trojan,
    LengthPrefixed(TargetAddr),
    Snell(Vec<u8>),
    PacketAddr,
    Uot,
    Xudp {
        first: Option<u16>,
        targets: HashMap<u16, TargetAddr>,
    },
}

const MAX_XUDP_SESSIONS: usize = 64;

impl Decoder {
    pub(super) fn receive(&mut self, input: &mut impl Read) -> Result<Incoming> {
        let packet = match self {
            Self::Trojan => datagram(input, None)?,
            Self::Snell(buffer) => {
                // SnellStream never joins records. A full-size read preserves the datagram boundary.
                let n = input.read(buffer)?;
                super::snell::datagram(&buffer[..n])?
            }
            Self::Uot => {
                let address = uot::read_address(input)
                    .map_err(|e| Error::protocol(format!("Invalid UoT address: {e}")))?;
                let target = destination(address, false)?;
                datagram(input, Some(&target))?
            }
            Self::LengthPrefixed(target) => datagram(input, Some(target))?,
            Self::PacketAddr => {
                let size = u16::from_be_bytes(read(input)?);
                let mut packet = input.take(u64::from(size));
                let target = TargetAddr::Ip(crate::protocol::packetaddr::read(&mut packet)?);
                let length = packet.limit() as usize;
                if length > target.udp_payload_limit() {
                    return Err(Error::protocol("Oversized PacketAddr datagram"));
                }
                let mut payload = vec![0; length];
                packet.read_exact(&mut payload)?;
                (target, payload)
            }
            Self::Xudp { first, targets } => {
                // Authentication consumed the first NEW header, but not its payload.
                let (id, status, data, target) = match first.take() {
                    Some(id) => (id, KEEP, true, None),
                    None => metadata(input)?,
                };
                let destination = match (status, data, target.as_ref()) {
                    (NEW, _, Some(addr)) => {
                        if targets.len() >= MAX_XUDP_SESSIONS || targets.contains_key(&id) {
                            return Err(Error::protocol("Duplicate or excessive XUDP session"));
                        }
                        targets.insert(id, addr.clone());
                        if !data {
                            return Ok(Incoming::Control);
                        }
                        addr
                    }
                    (KEEP, true, addr) => {
                        let original = targets
                            .get(&id)
                            .ok_or_else(|| Error::protocol("Unknown XUDP session"))?;
                        addr.unwrap_or(original)
                    }
                    (END, false, None) if targets.remove(&id).is_some() => {
                        return Ok(Incoming::End(id));
                    }
                    (KEEP, false, None) if targets.contains_key(&id) => {
                        return Ok(Incoming::Control);
                    }
                    (KEEP_ALIVE, false, None) => return Ok(Incoming::Control),
                    _ => return Err(Error::protocol("Unexpected XUDP session transition")),
                };
                return Ok(Incoming::Datagram(id, datagram(input, Some(destination))?));
            }
        };
        Ok(Incoming::Datagram(0, packet))
    }
}

impl Framing {
    pub(super) fn decoder(self, target: TargetAddr) -> Decoder {
        match self {
            Self::Trojan => Decoder::Trojan,
            Self::LengthPrefixed => Decoder::LengthPrefixed(target),
            Self::PacketAddr => Decoder::PacketAddr,
            Self::Snell => Decoder::Snell(vec![0; crate::protocol::snell::MAX_PAYLOAD_LEN]),
            Self::SnellV6 => Decoder::Snell(vec![0; crate::protocol::snell_v6::MAX_PAYLOAD]),
            Self::Uot => Decoder::Uot,
            Self::Xudp { id, initial_data } => Decoder::Xudp {
                first: initial_data.then_some(id),
                targets: HashMap::from([(id, target)]),
            },
        }
    }

    pub fn reply(self, id: u16, source: &TargetAddr, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() > source.udp_payload_limit() {
            return None;
        }
        let len = u16::try_from(data.len()).ok()?;
        let mut frame = Vec::with_capacity(data.len() + 32);
        match self {
            Self::Snell | Self::SnellV6 => {
                return super::snell::reply(source, data, frame, matches!(self, Self::SnellV6));
            }
            Self::Trojan => crate::protocol::address::AddressRef::from(source)
                .write_to_vec(&mut frame)
                .ok()?,
            Self::Xudp { .. } => xudp_header(&mut frame, id, source.into(), false).ok()?,
            Self::Uot => uot::write_address(source.into(), &mut frame).ok()?,
            Self::PacketAddr => {
                let TargetAddr::Ip(address) = source else {
                    return None;
                };
                let size = u16::try_from(
                    data.len() + crate::protocol::packetaddr::header_len(address.ip()),
                )
                .ok()?;
                frame.extend_from_slice(&size.to_be_bytes());
                crate::protocol::packetaddr::write(&mut frame, *address);
                frame.extend_from_slice(data);
                return Some(frame);
            }
            Self::LengthPrefixed => (),
        }
        frame.extend_from_slice(&len.to_be_bytes());
        if matches!(self, Self::Trojan) {
            frame.extend_from_slice(b"\r\n");
        }
        frame.extend_from_slice(data);
        Some(frame)
    }
}

#[test]
fn packetaddr_changes_destination_per_frame_and_bounds_address_reads() {
    let v4 = TargetAddr::Ip("192.0.2.8:53".parse().unwrap());
    let v6 = TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap());
    let mut stream = vec![0, 7, 1, 192, 0, 2, 8, 0, 53];
    let second = [
        0, 20, 2, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187, 42,
    ];
    stream.extend(second);
    let mut input = stream.as_slice();
    let mut decoder = Decoder::PacketAddr;
    for (target, body) in [(v4, vec![]), (v6.clone(), vec![42])] {
        assert_eq!(
            decoder.receive(&mut input).unwrap(),
            Incoming::Datagram(0, (target, body))
        );
    }
    assert!(input.is_empty());
    assert_eq!(Framing::PacketAddr.reply(0, &v6, &[42]).unwrap(), second);
    assert!(
        Framing::PacketAddr
            .reply(0, &v6, &vec![0; 65_517])
            .is_none()
    );
    for malformed in [
        &[0, 2, 2, 1][..],
        &[0, 1, 3],
        &[0, 7, 1, 127, 0, 0, 1, 0, 0],
    ] {
        let mut truncated = malformed.chain(second.as_slice());
        assert!(decoder.receive(&mut truncated).is_err());
        assert_eq!(truncated.into_inner().1, second);
    }
}

#[test]
fn datagram_limits_apply_in_both_directions_before_framing() {
    for (address, max) in [
        ("192.0.2.1:53", 65_507),
        ("[::ffff:192.0.2.1]:53", 65_507),
        ("[2001:db8::1]:53", 65_527),
    ] {
        let target = TargetAddr::Ip(address.parse().unwrap());
        let payload = vec![42; max + 1];
        for framing in [
            Framing::LengthPrefixed,
            Framing::Trojan,
            Framing::Uot,
            Framing::Xudp {
                id: 1,
                initial_data: false,
            },
        ] {
            assert!(framing.reply(1, &target, &payload).is_none());
            let reply = framing.reply(1, &target, &payload[..max]).unwrap();
            assert!(reply.ends_with(&payload[..max]));
        }
        let length = ((max + 1) as u16).to_be_bytes();
        let mut input = length.as_slice().chain(payload.as_slice());
        assert!(matches!(
            datagram(&mut input, Some(&target)),
            Err(Error::Protocol { .. })
        ));
        assert_eq!(input.into_inner().1.len(), max + 1);
    }
}
