use super::{protocol, remaining};
use crate::engine::config::vpn_options::wireguard::Amnezia;
use crate::engine::error::Result;
use crate::protocol::wireguard::{
    MSG_TYPE_COOKIE_REPLY, MSG_TYPE_HANDSHAKE_INIT, MSG_TYPE_HANDSHAKE_RESP, MSG_TYPE_TRANSPORT,
    RandomSource, SystemRandom,
    amnezia::{Kind, random_range},
};
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(in crate::engine::outbound) struct Outer {
    pub socket: UdpSocket,
    amnezia: Option<Arc<Amnezia>>,
    reserved: Option<[u8; 3]>,
    public_key: [u8; 32],
    buffer: Vec<u8>,
}

impl Outer {
    pub fn new(
        socket: UdpSocket,
        amnezia: Option<Arc<Amnezia>>,
        public_key: [u8; 32],
        reserved: Option<[u8; 3]>,
    ) -> Self {
        Self {
            socket,
            amnezia,
            reserved,
            public_key,
            buffer: Vec::new(),
        }
    }

    pub fn initiation_type(&self) -> Result<u32> {
        match &self.amnezia {
            Some(awg) => awg
                .layout
                .sample_type(Kind::Initiation, &mut SystemRandom)
                .map_err(protocol),
            None => Ok(u32::from(MSG_TYPE_HANDSHAKE_INIT)),
        }
    }

    pub fn send_initiation(&mut self, packet: &[u8], deadline: Instant) -> Result<()> {
        if let Some(awg) = &self.amnezia {
            let mut rng = SystemRandom;
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            for signature in &awg.signatures {
                remaining(deadline)?;
                signature
                    .encode(time, &mut self.buffer, &mut rng)
                    .map_err(protocol)?;
                self.socket.send(&self.buffer)?;
            }
            for _ in 0..awg.junk_count {
                remaining(deadline)?;
                let size =
                    random_range(*awg.junk.start(), *awg.junk.end(), &mut rng).map_err(protocol)?;
                self.buffer.resize(size as usize, 0);
                rng.fill_bytes(&mut self.buffer).map_err(protocol)?;
                self.socket.send(&self.buffer)?;
            }
        }
        self.send(Kind::Initiation, packet)
    }

    pub fn send(&mut self, kind: Kind, packet: &[u8]) -> Result<()> {
        let wire = if let Some(awg) = &self.amnezia {
            awg.layout
                .wrap(kind, packet, &mut self.buffer, &mut SystemRandom)
                .map_err(protocol)?;
            &self.buffer[..]
        } else if let Some(reserved) = self.reserved {
            // WARP applies the routing identifier outside the WireGuard codec.
            self.buffer.clear();
            self.buffer.extend_from_slice(packet);
            self.buffer[1..4].copy_from_slice(&reserved);
            &self.buffer[..]
        } else {
            packet
        };
        self.socket.send(wire)?;
        Ok(())
    }

    pub fn recv<'a>(&self, buffer: &'a mut [u8]) -> std::io::Result<Option<(Kind, &'a [u8])>> {
        let n = self.socket.recv(buffer)?;
        let wire = &mut buffer[..n];
        if let Some(awg) = &self.amnezia {
            return Ok(awg
                .layout
                .unwrap(wire, &self.public_key)
                .map(|(kind, packet)| (kind, &*packet)));
        }
        if self.reserved.is_some() && n >= 4 {
            wire[1..4].fill(0);
        }
        let kind = match wire {
            [MSG_TYPE_HANDSHAKE_RESP, 0, 0, 0, ..] if n == 92 => Kind::Response,
            [MSG_TYPE_COOKIE_REPLY, 0, 0, 0, ..] if n == 64 => Kind::Cookie,
            [MSG_TYPE_TRANSPORT, 0, 0, 0, ..] if n >= 32 => Kind::Transport,
            _ => return Ok(None),
        };
        Ok(Some((kind, wire)))
    }
}
