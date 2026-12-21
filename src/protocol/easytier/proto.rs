//! EasyTier wire format: peer manager framing, handshake messages, OSPF route
//! information and the RPC envelope, encoded directly in protobuf wire format.

use crate::protocol::ProtocolError;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

/// EasyTier network handshake magic.
pub const MAGIC: u32 = 0xd1e1_a5e1;
pub const VERSION: u32 = 1;
/// Size of the peer-manager header that precedes every tunneled packet.
pub const PEER_MANAGER_HEADER_SIZE: usize = 16;
pub const FLAG_ENCRYPTED: u8 = 0x01;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    Data = 1,
    HandShake = 2,
    Ping = 4,
    Pong = 5,
    RpcReq = 8,
    RpcResp = 9,
    NoiseHandshakeMsg1 = 13,
    NoiseHandshakeMsg2 = 14,
    NoiseHandshakeMsg3 = 15,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerHeader {
    pub from_peer_id: u32,
    pub to_peer_id: u32,
    pub packet_type: u8,
    pub flags: u8,
    pub forward_counter: u8,
    pub reserved: u8,
    pub len: u32,
}

impl PeerHeader {
    pub fn encode(&self) -> [u8; PEER_MANAGER_HEADER_SIZE] {
        let mut out = [0u8; PEER_MANAGER_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.from_peer_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.to_peer_id.to_le_bytes());
        out[8] = self.packet_type;
        out[9] = self.flags;
        out[10] = self.forward_counter;
        out[11] = self.reserved;
        out[12..16].copy_from_slice(&self.len.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < PEER_MANAGER_HEADER_SIZE {
            return None;
        }
        Some(Self {
            from_peer_id: u32::from_le_bytes(data[0..4].try_into().ok()?),
            to_peer_id: u32::from_le_bytes(data[4..8].try_into().ok()?),
            packet_type: data[8],
            flags: data[9],
            forward_counter: data[10],
            reserved: data[11],
            len: u32::from_le_bytes(data[12..16].try_into().ok()?),
        })
    }
}

fn protocol(message: impl Into<String>) -> ProtocolError {
    ProtocolError::Protocol(message.into())
}

// --- protobuf wire helpers --------------------------------------------------

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire_type: u32) {
    put_varint(out, ((field << 3) | wire_type) as u64);
}

fn put_u32(out: &mut Vec<u8>, field: u32, value: u32) {
    if value != 0 {
        put_tag(out, field, 0);
        put_varint(out, value as u64);
    }
}

fn put_u64(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        put_tag(out, field, 0);
        put_varint(out, value);
    }
}

fn put_bool(out: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        put_u32(out, field, 1);
    }
}

fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    if !value.is_empty() {
        put_tag(out, field, 2);
        put_varint(out, value.len() as u64);
        out.extend_from_slice(value);
    }
}

fn put_string(out: &mut Vec<u8>, field: u32, value: &str) {
    if !value.is_empty() {
        put_bytes(out, field, value.as_bytes());
    }
}

fn put_message(out: &mut Vec<u8>, field: u32, body: &[u8]) {
    put_bytes(out, field, body);
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn varint(&mut self) -> Result<u64, ProtocolError> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| protocol("truncated protobuf varint"))?;
            self.pos += 1;
            if shift >= 64 || (shift == 63 && byte > 1) {
                return Err(protocol("protobuf varint overflow"));
            }
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn key(&mut self) -> Result<(u32, u32), ProtocolError> {
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u32;
        if field == 0 {
            return Err(protocol("invalid protobuf field number 0"));
        }
        Ok((field, wire))
    }

    fn bytes(&mut self) -> Result<&'a [u8], ProtocolError> {
        let len = self.varint()? as usize;
        if len > self.data.len().saturating_sub(self.pos) {
            return Err(protocol("truncated protobuf length-delimited field"));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn skip(&mut self, wire: u32) -> Result<(), ProtocolError> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                if self.data.len() - self.pos < 8 {
                    return Err(protocol("truncated fixed64 field"));
                }
                self.pos += 8;
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                if self.data.len() - self.pos < 4 {
                    return Err(protocol("truncated fixed32 field"));
                }
                self.pos += 4;
            }
            other => return Err(protocol(format!("unsupported protobuf wire type {other}"))),
        }
        Ok(())
    }
}

fn read_u32(data: &[u8], field_wanted: u32) -> u32 {
    let mut reader = Reader::new(data);
    while !reader.done() {
        let Ok((field, wire)) = reader.key() else {
            break;
        };
        if field == field_wanted && wire == 0 {
            return reader.varint().unwrap_or(0) as u32;
        }
        if reader.skip(wire).is_err() {
            break;
        }
    }
    0
}

// --- handshake --------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandshakeMessage {
    pub magic: u32,
    pub my_peer_id: u32,
    pub version: u32,
    pub features: Vec<String>,
    pub network_name: String,
    pub network_secret_digest: Vec<u8>,
}

impl HandshakeMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 1, self.magic);
        put_u32(&mut out, 2, self.my_peer_id);
        put_u32(&mut out, 3, self.version);
        for feature in &self.features {
            put_string(&mut out, 4, feature);
        }
        put_string(&mut out, 5, &self.network_name);
        put_bytes(&mut out, 6, &self.network_secret_digest);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 0) => out.magic = reader.varint()? as u32,
                (2, 0) => out.my_peer_id = reader.varint()? as u32,
                (3, 0) => out.version = reader.varint()? as u32,
                (4, 2) => {
                    let bytes = reader.bytes()?;
                    let text = core::str::from_utf8(bytes)
                        .map_err(|_| protocol("handshake feature is not UTF-8"))?;
                    out.features.push(text.to_string());
                }
                (5, 2) => {
                    let bytes = reader.bytes()?;
                    out.network_name = core::str::from_utf8(bytes)
                        .map_err(|_| protocol("handshake network name is not UTF-8"))?
                        .to_string();
                }
                (6, 2) => out.network_secret_digest = reader.bytes()?.to_vec(),
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

// --- route information ------------------------------------------------------

// --- secure-mode Noise handshake protobuf messages -------------------------

fn encode_proto_uuid(out: &mut Vec<u8>, field: u32, id: &[u8; 16]) {
    let mut body = Vec::with_capacity(24);
    for index in 0..4 {
        let value = u32::from_le_bytes(id[index * 4..index * 4 + 4].try_into().unwrap());
        put_u32(&mut body, (index + 1) as u32, value);
    }
    put_message(out, field, &body);
}

fn decode_proto_uuid(data: &[u8]) -> Result<[u8; 16], ProtocolError> {
    let mut out = [0u8; 16];
    let mut reader = Reader::new(data);
    while !reader.done() {
        let (field, wire) = reader.key()?;
        let value = if wire == 0 {
            reader.varint()? as u32
        } else {
            reader.skip(wire)?;
            0
        };
        if wire == 0 && (1..=4).contains(&field) {
            let index = (field - 1) as usize * 4;
            out[index..index + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerConnNoiseMsg1Pb {
    pub version: u32,
    pub a_network_name: String,
    pub a_session_generation: Option<u32>,
    pub a_conn_id: [u8; 16],
    pub client_encryption_algorithm: String,
}

impl PeerConnNoiseMsg1Pb {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 1, self.version);
        put_string(&mut out, 2, &self.a_network_name);
        if let Some(generation) = self.a_session_generation {
            put_u32(&mut out, 3, generation);
        }
        encode_proto_uuid(&mut out, 4, &self.a_conn_id);
        put_string(&mut out, 5, &self.client_encryption_algorithm);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 0) => out.version = reader.varint()? as u32,
                (2, 2) => {
                    out.a_network_name = core::str::from_utf8(reader.bytes()?)
                        .map_err(|_| protocol("noise msg1 network name is not UTF-8"))?
                        .to_string();
                }
                (3, 0) => out.a_session_generation = Some(reader.varint()? as u32),
                (4, 2) => out.a_conn_id = decode_proto_uuid(reader.bytes()?)?,
                (5, 2) => {
                    out.client_encryption_algorithm = core::str::from_utf8(reader.bytes()?)
                        .map_err(|_| protocol("noise msg1 algorithm is not UTF-8"))?
                        .to_string();
                }
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerConnNoiseMsg2Pb {
    pub b_network_name: String,
    pub role_hint: u32,
    pub action: u32,
    pub b_session_generation: u32,
    pub root_key_32: Option<Vec<u8>>,
    pub initial_epoch: u32,
    pub b_conn_id: Option<[u8; 16]>,
    pub a_conn_id_echo: Option<[u8; 16]>,
    pub secret_proof_32: Option<Vec<u8>>,
    pub server_encryption_algorithm: String,
}

impl PeerConnNoiseMsg2Pb {
    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 2) => {
                    out.b_network_name = core::str::from_utf8(reader.bytes()?)
                        .map_err(|_| protocol("noise msg2 network name is not UTF-8"))?
                        .to_string();
                }
                (2, 0) => out.role_hint = reader.varint()? as u32,
                (3, 0) => out.action = reader.varint()? as u32,
                (4, 0) => out.b_session_generation = reader.varint()? as u32,
                (5, 2) => out.root_key_32 = Some(reader.bytes()?.to_vec()),
                (6, 0) => out.initial_epoch = reader.varint()? as u32,
                (7, 2) => out.b_conn_id = Some(decode_proto_uuid(reader.bytes()?)?),
                (8, 2) => out.a_conn_id_echo = Some(decode_proto_uuid(reader.bytes()?)?),
                (9, 2) => out.secret_proof_32 = Some(reader.bytes()?.to_vec()),
                (10, 2) => {
                    out.server_encryption_algorithm = core::str::from_utf8(reader.bytes()?)
                        .map_err(|_| protocol("noise msg2 algorithm is not UTF-8"))?
                        .to_string();
                }
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerConnNoiseMsg3Pb {
    pub a_conn_id_echo: Option<[u8; 16]>,
    pub b_conn_id_echo: Option<[u8; 16]>,
    pub secret_proof_32: Option<Vec<u8>>,
    pub secret_digest: Vec<u8>,
}

impl PeerConnNoiseMsg3Pb {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(id) = &self.a_conn_id_echo {
            encode_proto_uuid(&mut out, 1, id);
        }
        if let Some(id) = &self.b_conn_id_echo {
            encode_proto_uuid(&mut out, 2, id);
        }
        if let Some(proof) = &self.secret_proof_32 {
            put_bytes(&mut out, 3, proof);
        }
        put_bytes(&mut out, 4, &self.secret_digest);
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutePeerInfo {
    pub peer_id: u32,
    pub inst_id: [u8; 16],
    pub ipv4_addr: Option<Ipv4Addr>,
    pub network_length: u32,
    pub proxy_cidrs: Vec<String>,
    pub hostname: Option<String>,
    pub version: u32,
    pub easytier_version: String,
    pub peer_route_id: u64,
    pub ipv6_addr: Option<Ipv6Addr>,
    pub ipv6_network_length: u32,
    pub udp_nat_type: u32,
}

fn encode_uuid(inst: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, chunk) in inst.as_chunks::<4>().0.iter().enumerate() {
        let value = u32::from_be_bytes(*chunk);
        put_u32(&mut out, i as u32 + 1, value);
    }
    out
}

fn decode_uuid(data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut reader = Reader::new(data);
    while !reader.done() {
        let Ok((field, wire)) = reader.key() else {
            break;
        };
        if (1..=4).contains(&field) && wire == 0 {
            if let Ok(value) = reader.varint() {
                let offset = (field as usize - 1) * 4;
                out[offset..offset + 4].copy_from_slice(&(value as u32).to_be_bytes());
            }
        } else if reader.skip(wire).is_err() {
            break;
        }
    }
    out
}

impl RoutePeerInfo {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 1, self.peer_id);
        put_message(&mut out, 2, &encode_uuid(&self.inst_id));
        if let Some(ip) = self.ipv4_addr {
            let mut addr = Vec::new();
            put_u32(&mut addr, 1, u32::from_be_bytes(ip.octets()));
            put_message(&mut out, 4, &addr);
        }
        for cidr in &self.proxy_cidrs {
            put_string(&mut out, 5, cidr);
        }
        if let Some(hostname) = &self.hostname {
            put_string(&mut out, 6, hostname);
        }
        put_u32(&mut out, 7, self.udp_nat_type);
        // last_update (field 8) is overwritten by receivers; omit.
        put_u32(&mut out, 9, self.version);
        put_string(&mut out, 10, &self.easytier_version);
        // Feature flags: support_conn_list_sync and kcp/quic input disabled.
        let mut features = Vec::new();
        put_bool(&mut features, 5, true);
        put_message(&mut out, 11, &features);
        put_u64(&mut out, 12, self.peer_route_id);
        put_u32(&mut out, 13, self.network_length);
        if let Some(ip) = self.ipv6_addr {
            let mut addr = Vec::new();
            let octets = ip.octets();
            for i in 0..4 {
                let word = u32::from_be_bytes(octets[i * 4..i * 4 + 4].try_into().unwrap());
                put_u32(&mut addr, i as u32 + 1, word);
            }
            let mut inet = Vec::new();
            put_message(&mut inet, 1, &addr);
            put_u32(&mut inet, 2, self.ipv6_network_length);
            put_message(&mut out, 15, &inet);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 0) => out.peer_id = reader.varint()? as u32,
                (2, 2) => out.inst_id = decode_uuid(reader.bytes()?),
                (4, 2) => {
                    let addr = reader.bytes()?;
                    let value = read_u32(addr, 1);
                    out.ipv4_addr = Some(Ipv4Addr::from(value));
                }
                (5, 2) => {
                    if let Ok(text) = core::str::from_utf8(reader.bytes()?) {
                        out.proxy_cidrs.push(text.to_string());
                    }
                }
                (6, 2) => {
                    out.hostname = core::str::from_utf8(reader.bytes()?)
                        .ok()
                        .map(str::to_string);
                }
                (7, 0) => out.udp_nat_type = reader.varint()? as u32,
                (9, 0) => out.version = reader.varint()? as u32,
                (10, 2) => {
                    out.easytier_version = core::str::from_utf8(reader.bytes()?)
                        .unwrap_or("")
                        .to_string();
                }
                (12, 0) => out.peer_route_id = reader.varint()?,
                (13, 0) => out.network_length = reader.varint()? as u32,
                (15, 2) => {
                    let inet = reader.bytes()?;
                    let mut inner = Reader::new(inet);
                    while !inner.done() {
                        let (f, w) = inner.key()?;
                        match (f, w) {
                            (1, 2) => {
                                let addr = inner.bytes()?;
                                let mut octets = [0u8; 16];
                                let mut ar = Reader::new(addr);
                                while !ar.done() {
                                    let (af, aw) = ar.key()?;
                                    if (1..=4).contains(&af) && aw == 0 {
                                        let word = ar.varint()? as u32;
                                        let offset = (af as usize - 1) * 4;
                                        octets[offset..offset + 4]
                                            .copy_from_slice(&word.to_be_bytes());
                                    } else {
                                        ar.skip(aw)?;
                                    }
                                }
                                out.ipv6_addr = Some(Ipv6Addr::from(octets));
                            }
                            (2, 0) => out.ipv6_network_length = inner.varint()? as u32,
                            (_, w) => inner.skip(w)?,
                        }
                    }
                }
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutePeerInfos {
    pub items: Vec<RoutePeerInfo>,
}

impl RoutePeerInfos {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for item in &self.items {
            put_message(&mut out, 1, &item.encode());
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut items = Vec::new();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            if field == 1 && wire == 2 {
                items.push(RoutePeerInfo::decode(reader.bytes()?)?);
            } else {
                reader.skip(wire)?;
            }
        }
        Ok(Self { items })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerConnInfo {
    pub peer_id: u32,
    pub version: u32,
    pub connected_peer_ids: Vec<u32>,
}

fn encode_conn_peer_list(items: &[PeerConnInfo]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        let mut entry = Vec::new();
        let mut pv = Vec::new();
        put_u32(&mut pv, 1, item.peer_id);
        put_u32(&mut pv, 2, item.version);
        put_message(&mut entry, 1, &pv);
        for id in &item.connected_peer_ids {
            put_u32(&mut entry, 2, *id);
        }
        put_message(&mut out, 1, &entry);
    }
    out
}

fn decode_conn_peer_list(data: &[u8]) -> Vec<PeerConnInfo> {
    let mut items = Vec::new();
    let mut reader = Reader::new(data);
    while !reader.done() {
        let Ok((field, wire)) = reader.key() else {
            break;
        };
        if field != 1 || wire != 2 {
            if reader.skip(wire).is_err() {
                break;
            }
            continue;
        }
        let Ok(entry) = reader.bytes() else { break };
        let mut info = PeerConnInfo::default();
        let mut er = Reader::new(entry);
        while !er.done() {
            let Ok((f, w)) = er.key() else { break };
            match (f, w) {
                (1, 2) => {
                    if let Ok(pv) = er.bytes() {
                        let mut pr = Reader::new(pv);
                        while !pr.done() {
                            let Ok((pf, pw)) = pr.key() else { break };
                            match (pf, pw) {
                                (1, 0) => info.peer_id = pr.varint().unwrap_or(0) as u32,
                                (2, 0) => info.version = pr.varint().unwrap_or(0) as u32,
                                (_, pw) => {
                                    if pr.skip(pw).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                (2, 0) => {
                    if let Ok(id) = er.varint() {
                        info.connected_peer_ids.push(id as u32);
                    }
                }
                (2, 2) => {
                    // Packed repeated uint32.
                    if let Ok(packed) = er.bytes() {
                        let mut pr = Reader::new(packed);
                        while !pr.done() {
                            if let Ok(id) = pr.varint() {
                                info.connected_peer_ids.push(id as u32);
                            } else {
                                break;
                            }
                        }
                    }
                }
                (_, w) => {
                    if er.skip(w).is_err() {
                        break;
                    }
                }
            }
        }
        items.push(info);
    }
    items
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncRouteInfoRequest {
    pub my_peer_id: u32,
    pub my_session_id: u64,
    pub is_initiator: bool,
    pub peer_infos: Vec<RoutePeerInfo>,
    pub conn_peer_infos: Vec<PeerConnInfo>,
    /// `true` when this request carries a `peer_infos` message (even empty).
    pub has_peer_infos: bool,
    /// `true` when this request carries a `conn_info` oneof.
    pub has_conn_info: bool,
}

impl SyncRouteInfoRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 1, self.my_peer_id);
        put_u64(&mut out, 2, self.my_session_id);
        put_bool(&mut out, 3, self.is_initiator);
        if self.has_peer_infos {
            let infos = RoutePeerInfos {
                items: self.peer_infos.clone(),
            };
            put_message(&mut out, 4, &infos.encode());
        }
        if self.has_conn_info {
            let list = encode_conn_peer_list(&self.conn_peer_infos);
            put_message(&mut out, 7, &list);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 0) => out.my_peer_id = reader.varint()? as u32,
                (2, 0) => out.my_session_id = reader.varint()?,
                (3, 0) => out.is_initiator = reader.varint()? != 0,
                (4, 2) => {
                    out.has_peer_infos = true;
                    let infos = RoutePeerInfos::decode(reader.bytes()?)?;
                    out.peer_infos.extend(infos.items);
                }
                (5, 2) => {
                    // RouteConnBitmap: decode peer ids + bitmap.
                    out.has_conn_info = true;
                    let bitmap = reader.bytes()?;
                    decode_conn_bitmap(bitmap, &mut out.conn_peer_infos);
                }
                (7, 2) => {
                    out.has_conn_info = true;
                    out.conn_peer_infos
                        .extend(decode_conn_peer_list(reader.bytes()?));
                }
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

fn decode_conn_bitmap(data: &[u8], out: &mut Vec<PeerConnInfo>) {
    let mut peer_versions: Vec<(u32, u32)> = Vec::new();
    let mut bitmap = Vec::new();
    let mut reader = Reader::new(data);
    while !reader.done() {
        let Ok((field, wire)) = reader.key() else {
            break;
        };
        match (field, wire) {
            (1, 2) => {
                let entry = reader.bytes().unwrap_or(&[]);
                let mut er = Reader::new(entry);
                let mut peer_id = 0u32;
                let mut version = 0u32;
                while !er.done() {
                    let Ok((f, w)) = er.key() else { break };
                    match (f, w) {
                        (1, 0) => peer_id = er.varint().unwrap_or(0) as u32,
                        (2, 0) => version = er.varint().unwrap_or(0) as u32,
                        (_, w) => {
                            if er.skip(w).is_err() {
                                break;
                            }
                        }
                    }
                }
                peer_versions.push((peer_id, version));
            }
            (2, 2) => {
                if let Ok(bytes) = reader.bytes() {
                    bitmap = bytes.to_vec();
                }
            }
            (2, 0) => {
                if let Ok(byte) = reader.varint() {
                    bitmap.push(byte as u8);
                }
            }
            (_, w) => {
                if reader.skip(w).is_err() {
                    break;
                }
            }
        }
    }
    // Peer i's connected peers are rows of n bits, most-significant bit first.
    let n = peer_versions.len();
    for (i, (peer_id, version)) in peer_versions.iter().enumerate() {
        let mut connected = Vec::new();
        for (j, (connected_peer_id, _)) in peer_versions.iter().enumerate() {
            let bit_index = i * n + j;
            let byte = bitmap.get(bit_index / 8).copied().unwrap_or(0);
            let mask = 0x80 >> (bit_index % 8);
            if byte & mask != 0 {
                connected.push(*connected_peer_id);
            }
        }
        out.push(PeerConnInfo {
            peer_id: *peer_id,
            version: *version,
            connected_peer_ids: connected,
        });
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncRouteInfoResponse {
    pub is_initiator: bool,
    pub session_id: u64,
    pub error: Option<u32>,
    pub missing_peer_ids: Vec<u32>,
    pub missing_conn_peer_ids: Vec<u32>,
}

impl SyncRouteInfoResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_bool(&mut out, 1, self.is_initiator);
        put_u64(&mut out, 2, self.session_id);
        if let Some(error) = self.error {
            put_u32(&mut out, 3, error);
        }
        for id in &self.missing_peer_ids {
            put_u32(&mut out, 4, *id);
        }
        for id in &self.missing_conn_peer_ids {
            put_u32(&mut out, 5, *id);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 0) => out.is_initiator = reader.varint()? != 0,
                (2, 0) => out.session_id = reader.varint()?,
                (3, 0) => out.error = Some(reader.varint()? as u32),
                (4, 0) => out.missing_peer_ids.push(reader.varint()? as u32),
                (4, 2) => {
                    for value in decode_packed_varints(reader.bytes()?) {
                        out.missing_peer_ids.push(value as u32);
                    }
                }
                (5, 0) => out.missing_conn_peer_ids.push(reader.varint()? as u32),
                (5, 2) => {
                    for value in decode_packed_varints(reader.bytes()?) {
                        out.missing_conn_peer_ids.push(value as u32);
                    }
                }
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

fn decode_packed_varints(data: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut reader = Reader::new(data);
    while !reader.done() {
        match reader.varint() {
            Ok(value) => out.push(value),
            Err(_) => break,
        }
    }
    out
}

// --- RPC envelope -----------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcDescriptor {
    pub domain_name: String,
    pub proto_name: String,
    pub service_name: String,
    pub method_index: u32,
}

impl RpcDescriptor {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, 1, &self.domain_name);
        put_string(&mut out, 2, &self.proto_name);
        put_string(&mut out, 3, &self.service_name);
        put_u32(&mut out, 4, self.method_index);
        out
    }

    fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 2) => {
                    out.domain_name = core::str::from_utf8(reader.bytes()?)
                        .unwrap_or("")
                        .to_string()
                }
                (2, 2) => {
                    out.proto_name = core::str::from_utf8(reader.bytes()?)
                        .unwrap_or("")
                        .to_string()
                }
                (3, 2) => {
                    out.service_name = core::str::from_utf8(reader.bytes()?)
                        .unwrap_or("")
                        .to_string()
                }
                (4, 0) => out.method_index = reader.varint()? as u32,
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcCompressionInfo {
    pub algo: u32,
    pub accepted_algo: u32,
}

impl RpcCompressionInfo {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 1, self.algo);
        put_u32(&mut out, 2, self.accepted_algo);
        out
    }

    fn decode(data: &[u8]) -> Self {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let Ok((field, wire)) = reader.key() else {
                break;
            };
            match (field, wire) {
                (1, 0) => out.algo = reader.varint().unwrap_or(0) as u32,
                (2, 0) => out.accepted_algo = reader.varint().unwrap_or(0) as u32,
                (_, wire) => {
                    if reader.skip(wire).is_err() {
                        break;
                    }
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcPacket {
    pub from_peer: u32,
    pub to_peer: u32,
    pub transaction_id: i64,
    pub descriptor: Option<RpcDescriptor>,
    pub body: Vec<u8>,
    pub is_request: bool,
    pub total_pieces: u32,
    pub piece_idx: u32,
    pub trace_id: i32,
    pub compression_info: Option<RpcCompressionInfo>,
}

impl RpcPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 1, self.from_peer);
        put_u32(&mut out, 2, self.to_peer);
        if self.transaction_id != 0 {
            put_tag(&mut out, 3, 0);
            put_varint(&mut out, self.transaction_id as u64);
        }
        if let Some(desc) = &self.descriptor {
            put_message(&mut out, 4, &desc.encode());
        }
        put_bytes(&mut out, 5, &self.body);
        put_bool(&mut out, 6, self.is_request);
        put_u32(&mut out, 7, self.total_pieces);
        put_u32(&mut out, 8, self.piece_idx);
        if self.trace_id != 0 {
            put_tag(&mut out, 9, 0);
            put_varint(&mut out, self.trace_id as u64);
        }
        if let Some(info) = &self.compression_info {
            put_message(&mut out, 10, &info.encode());
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
        let mut out = Self::default();
        let mut reader = Reader::new(data);
        while !reader.done() {
            let (field, wire) = reader.key()?;
            match (field, wire) {
                (1, 0) => out.from_peer = reader.varint()? as u32,
                (2, 0) => out.to_peer = reader.varint()? as u32,
                (3, 0) => out.transaction_id = reader.varint()? as i64,
                (4, 2) => out.descriptor = Some(RpcDescriptor::decode(reader.bytes()?)?),
                (5, 2) => out.body = reader.bytes()?.to_vec(),
                (6, 0) => out.is_request = reader.varint()? != 0,
                (7, 0) => out.total_pieces = reader.varint()? as u32,
                (8, 0) => out.piece_idx = reader.varint()? as u32,
                (9, 0) => out.trace_id = reader.varint()? as i32,
                (10, 2) => out.compression_info = Some(RpcCompressionInfo::decode(reader.bytes()?)),
                (_, wire) => reader.skip(wire)?,
            }
        }
        Ok(out)
    }
}

/// Encode the inner `RpcRequest { request = bytes }` payload.
pub fn encode_rpc_request(request: &[u8], timeout_ms: i32) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 2, request);
    if timeout_ms != 0 {
        put_tag(&mut out, 3, 0);
        put_varint(&mut out, timeout_ms as u64);
    }
    out
}

pub fn decode_rpc_request(data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::new();
    let mut reader = Reader::new(data);
    while !reader.done() {
        let (field, wire) = reader.key()?;
        if field == 2 && wire == 2 {
            out = reader.bytes()?.to_vec();
        } else {
            reader.skip(wire)?;
        }
    }
    Ok(out)
}

/// Encode the inner `RpcResponse { response = bytes }` payload.
pub fn encode_rpc_response(response: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 1, response);
    out
}

pub fn decode_rpc_response(data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::new();
    let mut reader = Reader::new(data);
    while !reader.done() {
        let (field, wire) = reader.key()?;
        if field == 1 && wire == 2 {
            out = reader.bytes()?.to_vec();
        } else {
            reader.skip(wire)?;
        }
    }
    Ok(out)
}

pub fn ospf_descriptor(domain: &str) -> RpcDescriptor {
    RpcDescriptor {
        domain_name: domain.to_string(),
        proto_name: "OspfRouteRpc".to_string(),
        service_name: "OspfRouteRpc".to_string(),
        method_index: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_header_layout() {
        let header = PeerHeader {
            from_peer_id: 0x11223344,
            to_peer_id: 0x55667788,
            packet_type: PacketType::Data as u8,
            flags: FLAG_ENCRYPTED,
            forward_counter: 1,
            reserved: 0,
            len: 0x0a0b0c0d,
        };
        let bytes = header.encode();
        assert_eq!(
            bytes,
            [
                0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 1, 1, 1, 0, 0x0d, 0x0c, 0x0b, 0x0a
            ]
        );
        assert_eq!(PeerHeader::decode(&bytes), Some(header));
    }

    #[test]
    fn protobuf_varint_rejects_overflow_at_the_u64_boundary() {
        let mut reader = Reader::new(&[0x80; 10]);
        assert!(reader.varint().is_err());

        let mut reader = Reader::new(&[0xff; 9]);
        assert!(reader.varint().is_err());
    }

    #[test]
    fn handshake_roundtrip() {
        let message = HandshakeMessage {
            magic: MAGIC,
            my_peer_id: 42,
            version: VERSION,
            features: vec!["f1".into()],
            network_name: "mesh".into(),
            network_secret_digest: vec![7u8; 32],
        };
        let decoded = HandshakeMessage::decode(&message.encode()).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn route_sync_roundtrip() {
        let info = RoutePeerInfo {
            peer_id: 9,
            inst_id: [3u8; 16],
            ipv4_addr: Some(Ipv4Addr::new(10, 144, 144, 9)),
            network_length: 24,
            proxy_cidrs: vec!["192.168.1.0/24".into()],
            hostname: Some("host".into()),
            version: 2,
            easytier_version: "2.7.1".into(),
            peer_route_id: 0x1234_5678_9abc,
            ipv6_addr: None,
            ipv6_network_length: 0,
            udp_nat_type: 0,
        };
        let request = SyncRouteInfoRequest {
            my_peer_id: 9,
            my_session_id: 77,
            is_initiator: true,
            peer_infos: vec![info.clone()],
            conn_peer_infos: vec![PeerConnInfo {
                peer_id: 9,
                version: 1,
                connected_peer_ids: vec![1, 2],
            }],
            has_peer_infos: true,
            has_conn_info: true,
        };
        let decoded = SyncRouteInfoRequest::decode(&request.encode()).unwrap();
        assert_eq!(decoded, request);

        let response = SyncRouteInfoResponse {
            is_initiator: false,
            session_id: 88,
            error: None,
            missing_peer_ids: vec![3],
            missing_conn_peer_ids: vec![4, 5],
        };
        assert_eq!(
            SyncRouteInfoResponse::decode(&response.encode()).unwrap(),
            response
        );

        let rpc = RpcPacket {
            from_peer: 9,
            to_peer: 1,
            transaction_id: 1234,
            descriptor: Some(ospf_descriptor("mesh")),
            body: encode_rpc_request(&request.encode(), 3000),
            is_request: true,
            total_pieces: 1,
            piece_idx: 0,
            trace_id: 0,
            compression_info: Some(RpcCompressionInfo {
                algo: 1,
                accepted_algo: 1,
            }),
        };
        let decoded_rpc = RpcPacket::decode(&rpc.encode()).unwrap();
        assert_eq!(decoded_rpc, rpc);
        let inner = decode_rpc_request(&decoded_rpc.body).unwrap();
        assert_eq!(SyncRouteInfoRequest::decode(&inner).unwrap(), request);
    }
}
