//! AmneziaWG 1.x and 2.x datagram framing and pre-handshake signature packets.
//! WireGuard authenticates the configured handshake type before the datagram
//! is passed to the WireGuard session.

use super::{
    RandomSource, WireGuardError,
    crypto::{hash2, mac},
};
use crate::crypto::util::ct_eq;
use alloc::vec::Vec;
use core::ops::RangeInclusive;

pub const MAX_DATAGRAM: usize = 65_507;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Initiation,
    Response,
    Cookie,
    Transport,
}

impl Kind {
    const fn raw(self) -> u32 {
        self as u32 + 1
    }

    const fn min_len(self) -> usize {
        match self {
            Self::Initiation => 148,
            Self::Response => 92,
            Self::Cookie => 64,
            Self::Transport => 32,
        }
    }
}

pub struct Layout {
    headers: [RangeInclusive<u32>; 4],
    prefixes: [usize; 4],
}

impl Layout {
    pub fn new(
        headers: [RangeInclusive<u32>; 4],
        prefixes: [usize; 4],
    ) -> Result<Self, WireGuardError> {
        let kinds = [
            Kind::Initiation,
            Kind::Response,
            Kind::Cookie,
            Kind::Transport,
        ];
        for (i, range) in headers.iter().enumerate() {
            if range.is_empty()
                || prefixes[i] > MAX_DATAGRAM - kinds[i].min_len()
                || headers[..i]
                    .iter()
                    .any(|other| range.start() <= other.end() && other.start() <= range.end())
            {
                return Err(WireGuardError::InvalidPacket);
            }
        }
        Ok(Self { headers, prefixes })
    }

    pub fn max_transport_payload(&self) -> usize {
        MAX_DATAGRAM - self.prefixes[Kind::Transport as usize] - Kind::Transport.min_len()
    }

    pub fn sample_type(
        &self,
        kind: Kind,
        rng: &mut impl RandomSource,
    ) -> Result<u32, WireGuardError> {
        let range = &self.headers[kind as usize];
        random_range(*range.start(), *range.end(), rng)
    }

    /// Prepend the configured random bytes. For handshake packets the packet
    /// already contains the selected wire type and corresponding MACs.
    pub fn wrap(
        &self,
        kind: Kind,
        packet: &[u8],
        out: &mut Vec<u8>,
        rng: &mut impl RandomSource,
    ) -> Result<(), WireGuardError> {
        let prefix = self.prefixes[kind as usize];
        if packet.len() < kind.min_len()
            || packet.len() > MAX_DATAGRAM - prefix
            || (kind != Kind::Transport && packet.len() != kind.min_len())
        {
            return Err(WireGuardError::InvalidPacket);
        }
        out.resize(prefix, 0);
        if prefix != 0 {
            rng.fill_bytes(out)?;
        }
        out.extend_from_slice(packet);
        if kind == Kind::Transport {
            out[prefix..prefix + 4].copy_from_slice(&self.sample_type(kind, rng)?.to_le_bytes());
        }
        Ok(())
    }

    /// Unwrap a datagram received by an initiator. Check a response MAC against
    /// the actual wire bytes before passing the packet to the WireGuard session.
    pub fn unwrap<'a>(
        &self,
        datagram: &'a mut [u8],
        public_key: &[u8; 32],
    ) -> Option<(Kind, &'a mut [u8])> {
        for kind in [Kind::Response, Kind::Cookie, Kind::Transport] {
            let index = kind as usize;
            let prefix = self.prefixes[index];
            if datagram.len() < prefix + kind.min_len()
                || (kind != Kind::Transport && datagram.len() != prefix + kind.min_len())
            {
                continue;
            }
            let wire_type =
                u32::from_le_bytes(datagram[prefix..][..4].try_into().expect("message type"));
            if !self.headers[index].contains(&wire_type) {
                continue;
            }
            let packet = &mut datagram[prefix..];
            if kind == Kind::Response && wire_type != kind.raw() {
                let key = hash2(b"mac1----", public_key);
                let expected = mac(&key, &packet[..60]).ok()?;
                if !ct_eq(&expected, &packet[60..76]) {
                    return None;
                }
                packet[..4].copy_from_slice(&kind.raw().to_le_bytes());
                let canonical = mac(&key, &packet[..60]).ok()?;
                packet[60..76].copy_from_slice(&canonical);
            } else {
                packet[..4].copy_from_slice(&kind.raw().to_le_bytes());
            }
            return Some((kind, packet));
        }
        None
    }
}

pub fn random_range(
    min: u32,
    max: u32,
    rng: &mut impl RandomSource,
) -> Result<u32, WireGuardError> {
    if max < min {
        return Err(WireGuardError::InvalidPacket);
    }
    if min == max {
        return Ok(min);
    }
    let span = u64::from(max) - u64::from(min) + 1;
    let limit = (1u64 << 32) / span * span;
    loop {
        let mut entropy = [0; 4];
        rng.fill_bytes(&mut entropy)?;
        let value = u64::from(u32::from_le_bytes(entropy));
        if value < limit {
            return Ok(min + (value % span) as u32);
        }
    }
}

#[cfg(feature = "std")]
pub(crate) fn set_initiation_type(
    packet: &mut [u8],
    wire_type: u32,
    peer: &[u8; 32],
) -> Result<(), WireGuardError> {
    packet[..4].copy_from_slice(&wire_type.to_le_bytes());
    let tag = mac(&hash2(b"mac1----", peer), &packet[..116])?;
    packet[116..132].copy_from_slice(&tag);
    Ok(())
}

pub struct Signature {
    parts: Vec<Part>,
    size: usize,
}

enum Part {
    Bytes(Vec<u8>),
    Random {
        size: usize,
        alphabet: &'static [u8],
    },
    Timestamp,
}

impl Signature {
    pub fn parse(mut spec: &str) -> Option<Self> {
        let mut parts = Vec::new();
        let mut size = 0usize;
        while !spec.trim_start().is_empty() {
            let (tag, rest) = spec.trim_start().strip_prefix('<')?.split_once('>')?;
            let mut fields = tag.split_ascii_whitespace();
            let key = fields.next()?;
            let part = match key {
                "b" => Part::Bytes(
                    crate::crypto::codec::hex_decode(fields.next()?.strip_prefix("0x")?.as_bytes())
                        .ok()?,
                ),
                "r" | "rc" | "rd" => Part::Random {
                    size: fields.next()?.parse().ok()?,
                    alphabet: match key {
                        "rc" => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                        "rd" => b"0123456789",
                        _ => &[],
                    },
                },
                "t" => Part::Timestamp,
                _ => return None,
            };
            if fields.next().is_some() {
                return None;
            }
            size = size.checked_add(match &part {
                Part::Bytes(bytes) => bytes.len(),
                Part::Random { size, .. } => *size,
                Part::Timestamp => 4,
            })?;
            if size > MAX_DATAGRAM {
                return None;
            }
            parts.push(part);
            spec = rest;
        }
        Some(Self { parts, size })
    }

    pub fn encode(
        &self,
        time: u32,
        out: &mut Vec<u8>,
        rng: &mut impl RandomSource,
    ) -> Result<(), WireGuardError> {
        out.clear();
        out.reserve(self.size);
        for part in &self.parts {
            match part {
                Part::Bytes(bytes) => out.extend_from_slice(bytes),
                Part::Timestamp => out.extend_from_slice(&time.to_be_bytes()),
                Part::Random { size, alphabet } => {
                    let start = out.len();
                    out.resize(start + size, 0);
                    let bytes = &mut out[start..];
                    rng.fill_bytes(bytes)?;
                    if !alphabet.is_empty() {
                        for byte in bytes {
                            *byte = alphabet[usize::from(*byte) % alphabet.len()];
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
