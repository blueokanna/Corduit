//! PPP client state machine for SSTP: LCP, PAP / CHAP-MS-CHAPv2 /
//! EAP-MS-CHAPv2, IPCP and optional IPv6CP.

mod ipv6cp;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::protocol::error::{ProtocolError, Result};
use crate::protocol::mschap;
use crate::protocol::random::EntropySource;

/// PPP protocol numbers.
pub mod protocol {
    pub const IPV4: u16 = 0x0021;
    pub const IPV6: u16 = 0x0057;
    pub const IPCP: u16 = 0x8021;
    pub const IPV6CP: u16 = 0x8057;
    pub const LCP: u16 = 0xc021;
    pub const PAP: u16 = 0xc023;
    pub const CHAP: u16 = 0xc223;
    pub const EAP: u16 = 0xc227;
    pub const CCP: u16 = 0x80fd;
}

/// Control protocol codes (RFC 1661).
pub mod code {
    pub const CONFIGURE_REQUEST: u8 = 1;
    pub const CONFIGURE_ACK: u8 = 2;
    pub const CONFIGURE_NAK: u8 = 3;
    pub const CONFIGURE_REJECT: u8 = 4;
    pub const TERMINATE_REQUEST: u8 = 5;
    pub const TERMINATE_ACK: u8 = 6;
    pub const CODE_REJECT: u8 = 7;
    pub const PROTOCOL_REJECT: u8 = 8;
    pub const ECHO_REQUEST: u8 = 9;
    pub const ECHO_REPLY: u8 = 10;
    pub const DISCARD_REQUEST: u8 = 11;
}

/// LCP configuration option types.
pub mod lcp_option {
    pub const MRU: u8 = 1;
    pub const AUTH_PROTOCOL: u8 = 3;
    pub const MAGIC_NUMBER: u8 = 5;
    pub const PFC: u8 = 7;
    pub const ACFC: u8 = 8;
}

/// IPCP configuration option types.
pub mod ipcp_option {
    pub const IP_ADDRESS: u8 = 3;
    pub const PRIMARY_DNS: u8 = 129;
    pub const SECONDARY_DNS: u8 = 131;
}

/// Authentication method negotiated for PPP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PppAuth {
    Pap,
    MsChapV2,
    EapMsChapV2,
}

impl PppAuth {
    fn option(self) -> &'static [u8] {
        match self {
            Self::Pap => &[0xc0, 0x23],
            Self::MsChapV2 => &[0xc2, 0x23, 0x81],
            Self::EapMsChapV2 => &[0xc2, 0x27],
        }
    }

    pub(crate) fn validate_credentials(self, username: &str, password: &str) -> Result<()> {
        // PAP uses a one-byte length for each field. For the other methods
        // reserve space for PPP, EAP and MS-CHAPv2 headers in one SSTP frame.
        if (self == Self::Pap && (username.len() > 255 || password.len() > 255))
            || username.len() > super::MAX_PACKET_LEN - 67
        {
            return Err(ProtocolError::Protocol("PPP credential too long".into()));
        }
        Ok(())
    }

    pub fn protocol_number(self) -> u16 {
        match self {
            Self::Pap => protocol::PAP,
            Self::MsChapV2 => protocol::CHAP,
            Self::EapMsChapV2 => protocol::EAP,
        }
    }
}

/// A PPP frame (protocol + information field). Encoding uses the standard
/// HDLC address/control prefix (0xff 0x03); decoding accepts both prefixed
/// and address/control-compressed frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppFrame {
    pub protocol: u16,
    pub payload: Vec<u8>,
}

impl PppFrame {
    pub fn new(protocol: u16, payload: Vec<u8>) -> Self {
        Self { protocol, payload }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (protocol, payload) = Self::fields(bytes)?;
        Ok(Self {
            protocol,
            payload: payload.to_vec(),
        })
    }

    /// Keep the receive allocation when the SSTP transport owns the frame.
    pub fn decode_owned(mut bytes: Vec<u8>) -> Result<Self> {
        let (protocol, payload) = Self::fields(&bytes)?;
        let offset = bytes.len() - payload.len();
        bytes.drain(..offset);
        Ok(Self {
            protocol,
            payload: bytes,
        })
    }

    fn fields(bytes: &[u8]) -> Result<(u16, &[u8])> {
        let body = if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0x03 {
            &bytes[2..]
        } else {
            bytes
        };
        // RFC 1661 §2. The low bit marks the last protocol octet. An
        // omitted leading zero is legal with Protocol-Field-Compression.
        let (protocol, payload) = match body {
            [first, payload @ ..] if first & 1 != 0 && *first != 0xff => {
                (u16::from(*first), payload)
            }
            [hi, lo, payload @ ..] if hi & 1 == 0 && lo & 1 != 0 && [*hi, *lo] != [0, 0xff] => {
                (u16::from_be_bytes([*hi, *lo]), payload)
            }
            _ => return Err(ProtocolError::Protocol("invalid PPP protocol field".into())),
        };
        Ok((protocol, payload))
    }

    /// Encode with Address/Control prefix. LCP frames must always carry it
    /// (RFC 1661 §6.6); IP/control protocols accept it as well.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 4);
        out.extend_from_slice(&[0xff, 0x03]);
        out.extend_from_slice(&self.protocol.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// One control-protocol packet payload.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ControlPacket {
    code: u8,
    id: u8,
    data: Vec<u8>,
}

impl ControlPacket {
    // RFC 1661 §5.2 requires the same identifier and byte-for-byte options.
    fn acknowledges(&self, request: Option<&PppFrame>) -> bool {
        request.is_some_and(|frame| {
            frame.payload.get(1) == Some(&self.id)
                && frame.payload.get(4..) == Some(self.data.as_slice())
        })
    }

    // RFC 1661 §5.4 requires an unchanged, ordered subset of the last offer.
    // Validate the entire response before disabling even one option.
    fn rejects(&self, request: Option<&PppFrame>) -> Result<bool> {
        let Some(frame) = request else {
            return Ok(false);
        };
        if frame.payload.get(1) != Some(&self.id) || self.data.is_empty() {
            return Ok(false);
        }
        let mut offered = parse_options(&frame.payload[4..])?;
        Ok(parse_options(&self.data)?.all(|rejected| offered.any(|opt| opt == rejected)))
    }

    fn decode(protocol: u16, payload: &[u8]) -> Result<Self> {
        if payload.len() < 4 {
            return Err(ProtocolError::Protocol(format!(
                "truncated PPP control packet 0x{protocol:04x}"
            )));
        }
        let length = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        if length < 4 || length > payload.len() {
            return Err(ProtocolError::Protocol(format!(
                "invalid PPP control packet length 0x{protocol:04x}"
            )));
        }
        Ok(Self {
            code: payload[0],
            id: payload[1],
            data: payload[4..length].to_vec(),
        })
    }

    fn encode(&self) -> Vec<u8> {
        let length = self.data.len() + 4;
        let mut out = Vec::with_capacity(length);
        out.push(self.code);
        out.push(self.id);
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}

// Validate all lengths first so a malformed tail cannot partially change state.
// Borrow the values directly even for a peer sending many short options.
fn parse_options(mut data: &[u8]) -> Result<impl Iterator<Item = (u8, &[u8])>> {
    let mut offset = 0;
    while offset < data.len() {
        if offset + 2 > data.len() {
            return Err(ProtocolError::Protocol("truncated PPP option".into()));
        }
        let len = data[offset + 1] as usize;
        if len < 2 || offset + len > data.len() {
            return Err(ProtocolError::Protocol("invalid PPP option length".into()));
        }
        offset += len;
    }
    Ok(core::iter::from_fn(move || {
        let kind = *data.first()?;
        let (option, rest) = data.split_at(usize::from(data[1]));
        data = rest;
        Some((kind, &option[2..]))
    }))
}

fn reject_option(rejected: &mut Vec<u8>, kind: u8, value: &[u8]) {
    rejected.extend_from_slice(&[kind, (value.len() + 2) as u8]);
    rejected.extend_from_slice(value);
}

fn encode_options(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in options {
        out.push(*kind);
        out.push((value.len() + 2) as u8);
        out.extend_from_slice(value);
    }
    out
}

fn config_packet(code: u8, id: u8, options: &[(u8, Vec<u8>)]) -> PppFrame {
    PppFrame::new(
        protocol::LCP,
        ControlPacket {
            code,
            id,
            data: encode_options(options),
        }
        .encode(),
    )
}

/// Result of feeding one PPP frame into the client.
pub struct PppOutput {
    pub frames: Vec<PppFrame>,
    pub established: bool,
    pub hlak: Option<[u8; 32]>,
    pub assigned_ip: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub data: Vec<Vec<u8>>,
}

/// Client-side PPP state machine.
pub struct PppClient {
    auth: PppAuth,
    username: String,
    password: String,
    mru: u16,
    lcp_id: u8,
    ipcp_id: u8,
    magic: [u8; 4],
    lcp_our_acked: bool,
    lcp_peer_acked: bool,
    auth_started: bool,
    auth_done: bool,
    chap_id: Option<u8>,
    ipcp_started: bool,
    ipcp_our_acked: bool,
    ipcp_peer_acked: bool,
    requested_ip: Ipv4Addr,
    assigned_ip: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    req_dns1: Ipv4Addr,
    req_dns2: Ipv4Addr,
    offer_dns1: bool,
    offer_dns2: bool,
    challenge: Option<[u8; 16]>,
    peer_challenge: Option<[u8; 16]>,
    nt_response: Option<[u8; 24]>,
    eap_response_id: Option<u8>,
    hlak: Option<[u8; 32]>,
    established: bool,
    failed: bool,
    peer_mru: Option<u16>,
    offer_mru: bool,
    offer_magic: bool,
    last_lcp_request: Option<PppFrame>,
    last_ipcp_request: Option<PppFrame>,
    ipv6cp: Option<ipv6cp::Ipv6cp>,
}

impl PppClient {
    pub fn new(
        auth: PppAuth,
        username: &str,
        password: &str,
        mru: u16,
    ) -> Result<(Self, Vec<PppFrame>)> {
        auth.validate_credentials(username, password)?;
        let mut magic = [0u8; 4];
        crate::protocol::random::fill(&mut magic)?;
        Ok(Self::with_magic(auth, username, password, mru, magic))
    }

    /// Construct a PPP client with caller-provided board entropy.
    pub fn new_with_rng<R: EntropySource>(
        auth: PppAuth,
        username: &str,
        password: &str,
        mru: u16,
        random: &mut R,
    ) -> Result<(Self, Vec<PppFrame>)> {
        auth.validate_credentials(username, password)?;
        let mut magic = [0u8; 4];
        random.fill_bytes(&mut magic)?;
        Ok(Self::with_magic(auth, username, password, mru, magic))
    }

    fn with_magic(
        auth: PppAuth,
        username: &str,
        password: &str,
        mru: u16,
        magic: [u8; 4],
    ) -> (Self, Vec<PppFrame>) {
        let mut client = Self {
            auth,
            username: username.to_string(),
            password: password.to_string(),
            mru,
            lcp_id: 1,
            ipcp_id: 1,
            magic,
            lcp_our_acked: false,
            lcp_peer_acked: false,
            auth_started: false,
            auth_done: false,
            chap_id: None,
            ipcp_started: false,
            ipcp_our_acked: false,
            ipcp_peer_acked: false,
            requested_ip: Ipv4Addr::UNSPECIFIED,
            assigned_ip: None,
            dns: Vec::new(),
            req_dns1: Ipv4Addr::UNSPECIFIED,
            req_dns2: Ipv4Addr::UNSPECIFIED,
            offer_dns1: true,
            offer_dns2: true,
            challenge: None,
            peer_challenge: None,
            nt_response: None,
            eap_response_id: None,
            hlak: None,
            established: false,
            failed: false,
            peer_mru: None,
            offer_mru: true,
            offer_magic: true,
            last_lcp_request: None,
            last_ipcp_request: None,
            ipv6cp: None,
        };
        let initial = vec![client.lcp_request()];
        (client, initial)
    }

    pub fn is_established(&self) -> bool {
        self.established
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn hlak(&self) -> Option<[u8; 32]> {
        self.hlak
    }

    /// Outstanding Configure-Request frames that must be retransmitted until
    /// the peer acknowledges them. PPP negotiation cannot rely solely on the
    /// peer's own retransmit timer: an early frame may be discarded before
    /// the peer's corresponding layer has started (for example an IPCP
    /// request racing the final CHAP Success processing).
    pub fn pending_requests(&self) -> Vec<PppFrame> {
        let mut frames = Vec::new();
        if self.failed {
            return frames;
        }
        if !self.lcp_our_acked
            && let Some(frame) = &self.last_lcp_request
        {
            frames.push(frame.clone());
        }
        if self.auth_done
            && !self.ipcp_our_acked
            && !self.established
            && let Some(frame) = &self.last_ipcp_request
        {
            frames.push(frame.clone());
        }
        if let Some(frame) = self
            .ipv6cp
            .as_ref()
            .and_then(ipv6cp::Ipv6cp::pending_request)
        {
            frames.push(frame.clone());
        }
        frames
    }

    pub fn assigned_ip(&self) -> Option<Ipv4Addr> {
        self.assigned_ip
    }

    /// Enable required IPv6CP before network-layer negotiation. The caller
    /// supplies a nonzero initial identifier, stable per link or from entropy.
    pub fn enable_ipv6cp(&mut self, identifier: u64) -> Result<()> {
        if self.auth_done || self.ipv6cp.is_some() || identifier == 0 || self.mru < ipv6cp::MIN_MRU
        {
            return Err(ProtocolError::Protocol(
                "invalid IPv6CP configuration".into(),
            ));
        }
        self.ipv6cp = Some(ipv6cp::Ipv6cp::new(identifier));
        Ok(())
    }

    /// Local IPv6 link-local address from the negotiated interface identifier.
    pub fn ipv6_link_local(&self) -> Option<Ipv6Addr> {
        if self.failed {
            return None;
        }
        self.ipv6cp.as_ref().and_then(ipv6cp::Ipv6cp::link_local)
    }

    /// Set the initial IPCP offer before authentication. A peer may NAK it
    /// and propose a different address, which still requires a matching ACK.
    pub fn request_ipv4(&mut self, address: Ipv4Addr) -> Result<()> {
        if self.ipcp_started
            || address.octets()[0] == 0
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
        {
            return Err(ProtocolError::Protocol(
                "invalid PPP IPv4 address request".into(),
            ));
        }
        self.requested_ip = address;
        Ok(())
    }

    /// RFC 1661 §6.1 uses a peer MRU of 1500 when no option was supplied.
    pub fn transmit_mru(&self) -> u16 {
        self.peer_mru.unwrap_or(1500)
    }

    /// Receive limit after LCP. Omitting MRU restores the PPP default.
    pub fn receive_mru(&self) -> u16 {
        if self.offer_mru { self.mru } else { 1500 }
    }

    fn lcp_options(&self) -> Vec<(u8, Vec<u8>)> {
        // The server requests client authentication in its Configure-Request.
        // Sending that option here would request authentication in reverse.
        let mut options = Vec::with_capacity(2);
        if self.offer_mru {
            options.push((lcp_option::MRU, self.mru.to_be_bytes().to_vec()));
        }
        if self.offer_magic {
            options.push((lcp_option::MAGIC_NUMBER, self.magic.to_vec()));
        }
        options
    }

    fn lcp_request(&mut self) -> PppFrame {
        let id = self.lcp_id;
        self.lcp_id = self.lcp_id.wrapping_add(1);
        let frame = config_packet(code::CONFIGURE_REQUEST, id, &self.lcp_options());
        self.last_lcp_request = Some(frame.clone());
        frame
    }

    fn ipcp_request(&mut self) -> PppFrame {
        let mut options = vec![(ipcp_option::IP_ADDRESS, self.requested_ip.octets().to_vec())];
        if self.offer_dns1 {
            options.push((ipcp_option::PRIMARY_DNS, self.req_dns1.octets().to_vec()));
        }
        if self.offer_dns2 {
            options.push((ipcp_option::SECONDARY_DNS, self.req_dns2.octets().to_vec()));
        }
        let id = self.ipcp_id;
        self.ipcp_id = self.ipcp_id.wrapping_add(1);
        let frame = PppFrame::new(
            protocol::IPCP,
            ControlPacket {
                code: code::CONFIGURE_REQUEST,
                id,
                data: encode_options(&options),
            }
            .encode(),
        );
        self.last_ipcp_request = Some(frame.clone());
        frame
    }

    fn begin_auth(&mut self, out: &mut PppOutput) {
        if self.auth_started || self.auth_done {
            return;
        }
        self.auth_started = true;
        match self.auth {
            PppAuth::Pap => {
                let mut data = Vec::new();
                data.push(self.username.len() as u8);
                data.extend_from_slice(self.username.as_bytes());
                data.push(self.password.len() as u8);
                data.extend_from_slice(self.password.as_bytes());
                out.frames.push(PppFrame::new(
                    protocol::PAP,
                    ControlPacket {
                        code: 1,
                        id: 1,
                        data,
                    }
                    .encode(),
                ));
            }
            PppAuth::MsChapV2 | PppAuth::EapMsChapV2 => {
                // Wait for the server's CHAP challenge / EAP-Request.
            }
        }
    }

    fn complete_auth(&mut self, hlak: Option<[u8; 32]>, out: &mut PppOutput) {
        self.auth_done = true;
        self.hlak = Some(hlak.unwrap_or([0u8; 32]));
        if self.ipv6cp.is_some() && self.transmit_mru().min(self.receive_mru()) < ipv6cp::MIN_MRU {
            self.fail(out);
            return;
        }
        if !self.ipcp_started {
            self.ipcp_started = true;
            out.frames.push(self.ipcp_request());
            if let Some(ipv6cp) = &mut self.ipv6cp {
                out.frames.push(ipv6cp.request());
            }
        }
    }

    fn advance_negotiation(&mut self, out: &mut PppOutput) {
        if self.failed {
            return;
        }
        if self.lcp_our_acked && self.lcp_peer_acked && !self.auth_started {
            self.begin_auth(out);
        }
        if self.auth_done
            && self.ipcp_started
            && self.ipcp_our_acked
            && self.ipcp_peer_acked
            && (self.ipv6cp.is_none() || self.ipv6_link_local().is_some())
            && !self.established
        {
            let ip = self.requested_ip;
            if ip.octets()[0] == 0 || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
                self.failed = true;
            } else {
                self.assigned_ip = Some(ip);
                self.dns = [self.req_dns1, self.req_dns2]
                    .into_iter()
                    .filter(|dns| !dns.is_unspecified())
                    .collect();
                self.established = true;
            }
        }
    }

    fn fail(&mut self, out: &mut PppOutput) {
        self.failed = true;
        out.frames.push(PppFrame::new(
            protocol::LCP,
            ControlPacket {
                code: code::TERMINATE_REQUEST,
                id: 0x7f,
                data: Vec::new(),
            }
            .encode(),
        ));
    }

    /// Feed one PPP frame received from the server.
    pub fn on_frame(&mut self, frame: &PppFrame) -> Result<PppOutput> {
        let mut out = PppOutput {
            frames: Vec::new(),
            established: false,
            hlak: None,
            assigned_ip: None,
            dns: Vec::new(),
            data: Vec::new(),
        };
        if self.failed {
            return Ok(out);
        }
        let authenticating = self.auth_started && !self.auth_done;
        match frame.protocol {
            protocol::LCP => self.on_lcp(&frame.payload, &mut out)?,
            protocol::PAP if authenticating => self.on_pap(&frame.payload, &mut out)?,
            protocol::CHAP if authenticating => self.on_chap(&frame.payload, &mut out)?,
            protocol::EAP if authenticating => self.on_eap(&frame.payload, &mut out)?,
            protocol::IPCP if self.auth_done && self.ipcp_started => {
                self.on_ipcp(&frame.payload, &mut out)?
            }
            protocol::IPV6CP if self.auth_done && self.ipv6cp.is_some() => {
                let mru = self.transmit_mru();
                if let Some(ipv6cp) = &mut self.ipv6cp
                    && !ipv6cp.on_frame(&frame.payload, mru, &mut out.frames)?
                {
                    self.failed = true;
                }
            }
            protocol::IPV4 if self.established => out.data.push(frame.payload.clone()),
            protocol::IPV6 if self.established && self.ipv6_link_local().is_some() => {
                out.data.push(frame.payload.clone());
            }
            protocol::CCP | protocol::IPV6CP if self.auth_done => {
                let mut data = frame.protocol.to_be_bytes().to_vec();
                let limit = usize::from(self.transmit_mru()).min(super::MAX_PACKET_LEN - 8);
                data.extend_from_slice(
                    &frame.payload[..frame.payload.len().min(limit.saturating_sub(6))],
                );
                out.frames.push(PppFrame::new(
                    protocol::LCP,
                    ControlPacket {
                        code: code::PROTOCOL_REJECT,
                        id: self.lcp_id,
                        data,
                    }
                    .encode(),
                ));
                self.lcp_id = self.lcp_id.wrapping_add(1);
            }
            _ => {
                // Protocol-Reject for unknown protocols during negotiation is
                // optional; unknown IP protocols may be forwarded later.
            }
        }
        if self.failed {
            self.established = false;
            return Ok(out);
        }
        self.advance_negotiation(&mut out);
        out.established = self.established;
        out.hlak = self.hlak;
        out.assigned_ip = self.assigned_ip;
        out.dns = self.dns.clone();
        Ok(out)
    }

    fn on_lcp(&mut self, payload: &[u8], out: &mut PppOutput) -> Result<()> {
        let packet = ControlPacket::decode(protocol::LCP, payload)?;
        match packet.code {
            code::CONFIGURE_REQUEST => {
                let options = parse_options(&packet.data)?;
                let mut auth_seen = false;
                let mut mru = None;
                let mut rejected = Vec::new();
                for (kind, value) in options {
                    match kind {
                        lcp_option::AUTH_PROTOCOL => {
                            if auth_seen || value != self.auth.option() {
                                self.fail(out);
                                return Ok(());
                            }
                            auth_seen = true;
                        }
                        lcp_option::MRU if value.len() == 2 && mru.is_none() => {
                            let n = u16::from_be_bytes([value[0], value[1]]);
                            if n < 68 {
                                self.fail(out);
                                return Ok(());
                            }
                            mru = Some(n);
                        }
                        lcp_option::PFC | lcp_option::ACFC if value.is_empty() => {}
                        lcp_option::MAGIC_NUMBER if value.len() == 4 => {}
                        _ => reject_option(&mut rejected, kind, value),
                    }
                }
                if !rejected.is_empty() {
                    self.lcp_peer_acked = false;
                    out.frames.push(PppFrame::new(
                        protocol::LCP,
                        ControlPacket {
                            code: code::CONFIGURE_REJECT,
                            id: packet.id,
                            data: rejected,
                        }
                        .encode(),
                    ));
                    return Ok(());
                }
                if !auth_seen || (self.auth_started && mru != self.peer_mru) {
                    self.fail(out);
                    return Ok(());
                }
                self.peer_mru = mru;
                // Acknowledge the server's options verbatim.
                out.frames.push(PppFrame::new(
                    protocol::LCP,
                    ControlPacket {
                        code: code::CONFIGURE_ACK,
                        id: packet.id,
                        data: packet.data,
                    }
                    .encode(),
                ));
                self.lcp_peer_acked = true;
            }
            code::CONFIGURE_ACK => {
                if packet.acknowledges(self.last_lcp_request.as_ref()) {
                    self.lcp_our_acked = true;
                }
            }
            code::CONFIGURE_NAK => {
                if !self.lcp_our_acked && packet.id == self.lcp_id.wrapping_sub(1) {
                    let options = parse_options(&packet.data)?;
                    for (kind, value) in options {
                        if kind == lcp_option::AUTH_PROTOCOL && value != self.auth.option() {
                            self.fail(out);
                            return Ok(());
                        }
                        if kind == lcp_option::MRU && value.len() == 2 {
                            let mru = u16::from_be_bytes([value[0], value[1]]);
                            if mru >= 68 {
                                self.mru = self.mru.min(mru);
                            }
                        }
                    }
                    let request = self.lcp_request();
                    out.frames.push(request);
                }
            }
            code::CONFIGURE_REJECT => {
                if !self.lcp_our_acked && packet.rejects(self.last_lcp_request.as_ref())? {
                    let rejected = parse_options(&packet.data)?;
                    for (kind, _) in rejected {
                        match kind {
                            lcp_option::MRU => self.offer_mru = false,
                            lcp_option::MAGIC_NUMBER => self.offer_magic = false,
                            _ => return Ok(()),
                        }
                    }
                    let request = self.lcp_request();
                    out.frames.push(request);
                }
            }
            code::ECHO_REQUEST => {
                if packet.data.len() < 4 {
                    return Ok(());
                }
                let mut data = packet.data;
                data.truncate(usize::from(self.transmit_mru()).min(super::MAX_PACKET_LEN - 8) - 4);
                data[..4].copy_from_slice(if self.offer_magic {
                    &self.magic
                } else {
                    &[0; 4]
                });
                out.frames.push(PppFrame::new(
                    protocol::LCP,
                    ControlPacket {
                        code: code::ECHO_REPLY,
                        id: packet.id,
                        data,
                    }
                    .encode(),
                ));
            }
            code::TERMINATE_REQUEST => {
                out.frames.push(PppFrame::new(
                    protocol::LCP,
                    ControlPacket {
                        code: code::TERMINATE_ACK,
                        id: packet.id,
                        data: packet.data,
                    }
                    .encode(),
                ));
                self.failed = true;
            }
            code::PROTOCOL_REJECT if self.auth_done && self.ipv6cp.is_some() => {
                if matches!(packet.data.as_slice(), [0x80, 0x57, ..] | [0x00, 0x57, ..]) {
                    self.failed = true;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_pap(&mut self, payload: &[u8], out: &mut PppOutput) -> Result<()> {
        if self.auth != PppAuth::Pap {
            return Ok(());
        }
        let packet = ControlPacket::decode(protocol::PAP, payload)?;
        if packet.id != 1 {
            return Ok(());
        }
        match packet.code {
            2 => {
                // Authenticate-Ack
                self.complete_auth(Some([0u8; 32]), out);
            }
            3 => {
                self.fail(out);
            }
            _ => {}
        }
        Ok(())
    }

    fn on_chap(&mut self, payload: &[u8], out: &mut PppOutput) -> Result<()> {
        if self.auth != PppAuth::MsChapV2 {
            return Ok(());
        }
        let packet = ControlPacket::decode(protocol::CHAP, payload)?;
        if matches!(packet.code, 3 | 4) && self.chap_id != Some(packet.id) {
            return Ok(());
        }
        match packet.code {
            1 => {
                // CHAP Challenge Value: Value-Size=16, Challenge, Name.
                let (challenge, _) = mschap::decode_challenge_value(&packet.data)?;
                let mut peer_challenge = [0u8; 16];
                crate::protocol::random::fill(&mut peer_challenge)?;
                let nt_response = mschap::generate_nt_response(
                    &challenge,
                    &peer_challenge,
                    &self.username,
                    &self.password,
                );
                let value =
                    mschap::encode_response_value(&peer_challenge, &nt_response, &self.username);
                let response = ControlPacket {
                    code: 2,
                    id: packet.id,
                    data: value,
                };
                self.challenge = Some(challenge);
                self.chap_id = Some(packet.id);
                self.peer_challenge = Some(peer_challenge);
                self.nt_response = Some(nt_response);
                out.frames
                    .push(PppFrame::new(protocol::CHAP, response.encode()));
            }
            3 => {
                // Success: Value = "S=<40 hex> M=<message>"
                let message = core::str::from_utf8(&packet.data).unwrap_or("");
                let (Some(challenge), Some(peer_challenge), Some(nt_response)) =
                    (self.challenge, self.peer_challenge, self.nt_response)
                else {
                    self.fail(out);
                    return Ok(());
                };
                if !mschap::verify_authenticator_response(
                    &self.password,
                    &nt_response,
                    &peer_challenge,
                    &challenge,
                    &self.username,
                    message,
                ) {
                    self.fail(out);
                    return Ok(());
                }
                let hlak = mschap::sstp_client_hlak(&self.password, &nt_response);
                self.complete_auth(Some(hlak), out);
            }
            4 => {
                self.fail(out);
            }
            _ => {}
        }
        Ok(())
    }

    fn on_eap(&mut self, payload: &[u8], out: &mut PppOutput) -> Result<()> {
        if self.auth != PppAuth::EapMsChapV2 {
            return Ok(());
        }
        let (code, eap_id, method, data) = mschap::decode_eap(payload)?;
        match code {
            mschap::EAP_REQUEST => {
                match method {
                    Some(1) => {
                        // Identity
                        if self.challenge.is_none() {
                            let response = mschap::encode_eap(
                                mschap::EAP_RESPONSE,
                                eap_id,
                                Some(1),
                                self.username.as_bytes(),
                            );
                            out.frames.push(PppFrame::new(protocol::EAP, response));
                        }
                    }
                    Some(mschap::EAP_TYPE_MSCHAPV2) => {
                        let packet = mschap::MsChapV2Packet::decode(data)?;
                        match packet.opcode {
                            mschap::OP_CHALLENGE => {
                                self.eap_response_id = None;
                                self.hlak = None;
                                let (challenge, _) = packet.eap_challenge()?;
                                let mut peer_challenge = [0u8; 16];
                                crate::protocol::random::fill(&mut peer_challenge)?;
                                let nt_response = mschap::generate_nt_response(
                                    &challenge,
                                    &peer_challenge,
                                    &self.username,
                                    &self.password,
                                );
                                let value = mschap::MsChapV2Packet::eap_response_value(
                                    &peer_challenge,
                                    &nt_response,
                                    &self.username,
                                );
                                let response_ms = mschap::MsChapV2Packet {
                                    opcode: mschap::OP_RESPONSE,
                                    id: packet.id,
                                    value,
                                };
                                let response = mschap::encode_eap(
                                    mschap::EAP_RESPONSE,
                                    eap_id,
                                    Some(mschap::EAP_TYPE_MSCHAPV2),
                                    &response_ms.encode(),
                                );
                                self.challenge = Some(challenge);
                                self.peer_challenge = Some(peer_challenge);
                                self.nt_response = Some(nt_response);
                                out.frames.push(PppFrame::new(protocol::EAP, response));
                            }
                            mschap::OP_SUCCESS => {
                                let message = packet.success_message()?;
                                let (Some(challenge), Some(peer_challenge), Some(nt_response)) =
                                    (self.challenge, self.peer_challenge, self.nt_response)
                                else {
                                    self.fail(out);
                                    return Ok(());
                                };
                                if !mschap::verify_authenticator_response(
                                    &self.password,
                                    &nt_response,
                                    &peer_challenge,
                                    &challenge,
                                    &self.username,
                                    message,
                                ) {
                                    self.fail(out);
                                    return Ok(());
                                }
                                let hlak = mschap::sstp_client_hlak(&self.password, &nt_response);
                                self.hlak = Some(hlak);
                                self.eap_response_id = Some(eap_id);
                                // EAP-MSCHAPv2 Success Response uses the short
                                // method form: only the Success opcode.
                                let ack = mschap::encode_eap(
                                    mschap::EAP_RESPONSE,
                                    eap_id,
                                    Some(mschap::EAP_TYPE_MSCHAPV2),
                                    &[mschap::OP_SUCCESS],
                                );
                                out.frames.push(PppFrame::new(protocol::EAP, ack));
                            }
                            _ => {
                                self.fail(out);
                            }
                        }
                    }
                    _ => {
                        // RFC 3748 §5.3. Legacy Nak lists desired methods.
                        let nak = mschap::encode_eap(
                            mschap::EAP_RESPONSE,
                            eap_id,
                            Some(3),
                            &[mschap::EAP_TYPE_MSCHAPV2],
                        );
                        out.frames.push(PppFrame::new(protocol::EAP, nak));
                    }
                }
            }
            mschap::EAP_SUCCESS => {
                if self.eap_response_id != Some(eap_id) {
                    return Ok(());
                }
                self.complete_auth(self.hlak, out);
            }
            mschap::EAP_FAILURE => {
                self.fail(out);
            }
            _ => {}
        }
        Ok(())
    }

    fn on_ipcp(&mut self, payload: &[u8], out: &mut PppOutput) -> Result<()> {
        let packet = ControlPacket::decode(protocol::IPCP, payload)?;
        match packet.code {
            code::CONFIGURE_REQUEST => {
                // Only the remote IPv4 address is meaningful in this direction.
                // In particular, never acknowledge Van Jacobson compression.
                let mut rejected = Vec::new();
                let mut address_seen = false;
                for (kind, value) in parse_options(&packet.data)? {
                    if kind == ipcp_option::IP_ADDRESS && !address_seen && value.len() == 4 {
                        address_seen = true;
                    } else {
                        reject_option(&mut rejected, kind, value);
                    }
                }
                self.ipcp_peer_acked = rejected.is_empty();
                let (code, data) = if self.ipcp_peer_acked {
                    (code::CONFIGURE_ACK, packet.data)
                } else {
                    (code::CONFIGURE_REJECT, rejected)
                };
                out.frames.push(PppFrame::new(
                    protocol::IPCP,
                    ControlPacket {
                        code,
                        id: packet.id,
                        data,
                    }
                    .encode(),
                ));
            }
            code::CONFIGURE_ACK => {
                if packet.acknowledges(self.last_ipcp_request.as_ref()) {
                    self.ipcp_our_acked = true;
                }
            }
            code::CONFIGURE_NAK => {
                if !self.ipcp_our_acked && packet.id == self.ipcp_id.wrapping_sub(1) {
                    let options = parse_options(&packet.data)?;
                    for (kind, value) in options {
                        if value.len() != 4 {
                            continue;
                        }
                        let octets: [u8; 4] = value.try_into().unwrap();
                        let ip = Ipv4Addr::from(octets);
                        match kind {
                            ipcp_option::IP_ADDRESS => {
                                if ip != Ipv4Addr::UNSPECIFIED {
                                    self.requested_ip = ip;
                                }
                            }
                            ipcp_option::PRIMARY_DNS if self.offer_dns1 => self.req_dns1 = ip,
                            ipcp_option::SECONDARY_DNS if self.offer_dns2 => self.req_dns2 = ip,
                            _ => {}
                        }
                    }
                    out.frames.push(self.ipcp_request());
                }
            }
            code::CONFIGURE_REJECT => {
                if !self.ipcp_our_acked && packet.rejects(self.last_ipcp_request.as_ref())? {
                    let rejected = parse_options(&packet.data)?;
                    for (kind, _) in rejected {
                        match kind {
                            ipcp_option::IP_ADDRESS => {
                                self.fail(out);
                                return Ok(());
                            }
                            ipcp_option::PRIMARY_DNS => {
                                self.offer_dns1 = false;
                                self.req_dns1 = Ipv4Addr::UNSPECIFIED;
                            }
                            ipcp_option::SECONDARY_DNS => {
                                self.offer_dns2 = false;
                                self.req_dns2 = Ipv4Addr::UNSPECIFIED;
                            }
                            _ => {}
                        }
                    }
                    out.frames.push(self.ipcp_request());
                }
            }
            code::TERMINATE_REQUEST => {
                self.failed = true;
                out.frames.push(PppFrame::new(
                    protocol::IPCP,
                    ControlPacket {
                        code: code::TERMINATE_ACK,
                        id: packet.id,
                        data: packet.data,
                    }
                    .encode(),
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

/// Build a PPP frame carrying an IPv4 packet.
pub fn ipv4_frame(packet: &[u8]) -> PppFrame {
    PppFrame::new(protocol::IPV4, packet.to_vec())
}

/// Build a PPP frame carrying an IPv6 packet.
pub fn ipv6_frame(packet: &[u8]) -> PppFrame {
    PppFrame::new(protocol::IPV6, packet.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack_lcp_options(client: &PppClient, id: u8) -> PppFrame {
        config_packet(code::CONFIGURE_ACK, id, &client.lcp_options())
    }

    fn server_lcp_request(auth: PppAuth) -> PppFrame {
        config_packet(
            code::CONFIGURE_REQUEST,
            7,
            &[
                (lcp_option::MRU, 1400u16.to_be_bytes().to_vec()),
                (lcp_option::AUTH_PROTOCOL, auth.option().to_vec()),
                (lcp_option::MAGIC_NUMBER, vec![1, 2, 3, 4]),
            ],
        )
    }

    #[test]
    fn lcp_negotiates_each_direction_and_rejects_unsupported_options() {
        let (mut client, initial) = PppClient::new(PppAuth::Pap, "u", "p", 1400).unwrap();
        let request = ControlPacket::decode(protocol::LCP, &initial[0].payload).unwrap();
        assert!(
            !parse_options(&request.data)
                .unwrap()
                .any(|(k, _)| k == lcp_option::AUTH_PROTOCOL)
        );
        let peer = config_packet(
            code::CONFIGURE_REQUEST,
            3,
            &[
                (0x40, vec![1, 2]),
                (lcp_option::AUTH_PROTOCOL, PppAuth::Pap.option().to_vec()),
            ],
        );
        let out = client.on_frame(&peer).unwrap();
        assert_eq!(
            out.frames,
            [config_packet(
                code::CONFIGURE_REJECT,
                3,
                &[(0x40, vec![1, 2])]
            )]
        );
        let peer = config_packet(
            code::CONFIGURE_REQUEST,
            4,
            &[
                (lcp_option::MRU, 1300u16.to_be_bytes().to_vec()),
                (lcp_option::AUTH_PROTOCOL, PppAuth::Pap.option().to_vec()),
            ],
        );
        client.on_frame(&peer).unwrap();
        assert_eq!(client.transmit_mru(), 1300);
        client.request_ipv4(Ipv4Addr::new(10, 1, 2, 3)).unwrap();
        let ack = ack_lcp_options(&client, 1);
        assert_eq!(
            client.on_frame(&ack).unwrap().frames[0].protocol,
            protocol::PAP
        );
        let pap = PppFrame::new(protocol::PAP, vec![2, 1, 0, 5, 0]);
        let out = client.on_frame(&pap).unwrap();
        assert_eq!(&out.frames[0].payload[4..10], &[3, 6, 10, 1, 2, 3]);
        assert!(client.request_ipv4(Ipv4Addr::new(10, 1, 2, 4)).is_err());
        let ccp = PppFrame::new(protocol::CCP, vec![1, 2, 0, 4]);
        let out = client.on_frame(&ccp).unwrap();
        assert_eq!(out.frames[0].protocol, protocol::LCP);
        assert_eq!(out.frames[0].payload[0], code::PROTOCOL_REJECT);
        let stop = PppFrame::new(protocol::IPCP, vec![5, 2, 0, 4]);
        assert!(!client.on_frame(&stop).unwrap().established);
        assert!(client.failed());
    }

    #[test]
    fn configure_reject_must_be_an_exact_ordered_subset_of_the_outstanding_offer() {
        let (mut client, initial) = PppClient::new(PppAuth::Pap, "u", "p", 1400).unwrap();
        let offered = &initial[0].payload[4..];
        let (mru, magic) = offered.split_at(4);
        let reject = |data| {
            PppFrame::new(
                protocol::LCP,
                ControlPacket {
                    code: code::CONFIGURE_REJECT,
                    id: 1,
                    data,
                }
                .encode(),
            )
        };
        for data in [
            vec![],
            vec![1, 4, 4, 0],
            [magic, mru].concat(),
            [mru, mru].concat(),
            [mru, &[9, 2]].concat(),
        ] {
            assert!(client.on_frame(&reject(data)).unwrap().frames.is_empty());
            assert_eq!(client.pending_requests(), initial);
            assert_eq!(client.receive_mru(), 1400);
        }
        assert!(client.on_frame(&reject([mru, &[9, 3]].concat())).is_err());
        let out = client.on_frame(&reject(mru.to_vec())).unwrap();
        assert_eq!(client.receive_mru(), 1500);
        assert_eq!(&out.frames[0].payload[4..], magic);
        assert!(
            client
                .on_frame(&reject(magic.to_vec()))
                .unwrap()
                .frames
                .is_empty()
        );
    }

    #[test]
    fn ipcp_rejects_unimplemented_options_and_does_not_reoffer_rejected_dns() {
        let (mut client, _) = PppClient::new(PppAuth::Pap, "u", "p", 1400).unwrap();
        client.request_ipv4(Ipv4Addr::new(10, 0, 0, 2)).unwrap();
        client.on_frame(&server_lcp_request(PppAuth::Pap)).unwrap();
        client.on_frame(&ack_lcp_options(&client, 1)).unwrap();
        let request = client
            .on_frame(&PppFrame::new(protocol::PAP, vec![2, 1, 0, 5, 0]))
            .unwrap()
            .frames
            .remove(0);
        let ipcp = |code, id, data| {
            PppFrame::new(protocol::IPCP, ControlPacket { code, id, data }.encode())
        };
        let dns = request.payload[10..].to_vec();
        let out = client
            .on_frame(&ipcp(code::CONFIGURE_REJECT, request.payload[1], dns))
            .unwrap();
        assert_eq!(&out.frames[0].payload[4..], &[3, 6, 10, 0, 0, 2]);
        let nak = ipcp(
            code::CONFIGURE_NAK,
            out.frames[0].payload[1],
            vec![129, 6, 10, 0, 0, 3],
        );
        let mut ack = client.on_frame(&nak).unwrap().frames.remove(0);
        assert_eq!(&ack.payload[4..], &[3, 6, 10, 0, 0, 2]);
        ack.payload[0] = code::CONFIGURE_ACK;
        assert!(!client.on_frame(&ack).unwrap().established);
        let address = [3, 6, 10, 0, 0, 1];
        for invalid in [
            vec![2, 6, 0, 45, 15, 1],
            vec![3, 3, 0],
            address.to_vec(),
            vec![100, 2],
        ] {
            let frame = ipcp(
                code::CONFIGURE_REQUEST,
                17,
                [address.as_slice(), &invalid].concat(),
            );
            let out = client.on_frame(&frame).unwrap();
            assert!(!out.established);
            assert_eq!(out.frames, [ipcp(code::CONFIGURE_REJECT, 17, invalid)]);
        }
        let out = client
            .on_frame(&ipcp(code::CONFIGURE_REQUEST, 18, address.to_vec()))
            .unwrap();
        assert!(out.established && out.dns.is_empty());
        assert_eq!(
            out.frames,
            [ipcp(code::CONFIGURE_ACK, 18, address.to_vec())]
        );
    }

    #[test]
    fn compressed_ip_protocol_retains_the_first_payload_byte() {
        let expected = PppFrame::new(protocol::IPV4, vec![0x45, 0, 0, 20]);
        for head in [
            &[0x21][..],
            &[0, 0x21],
            &[0xff, 3, 0x21],
            &[0xff, 3, 0, 0x21],
        ] {
            let bytes = [head, &expected.payload].concat();
            let storage = bytes.as_ptr();
            assert_eq!(PppFrame::decode(&bytes).unwrap(), expected);
            let frame = PppFrame::decode_owned(bytes).unwrap();
            assert_eq!(frame, expected);
            assert_eq!(frame.payload.as_ptr(), storage);
        }
        for invalid in [&[][..], &[0xff, 3], &[0, 0xff], &[0, 2], &[0xc0]] {
            assert!(PppFrame::decode(invalid).is_err());
        }
    }

    #[test]
    fn authentication_method_is_fixed_and_pap_lengths_are_octets() {
        let full = "x".repeat(255);
        let long = "é".repeat(128);
        assert!(PppClient::new(PppAuth::Pap, &full, &full, 1400).is_ok());
        assert!(PppClient::new(PppAuth::Pap, &long, "pass", 1400).is_err());
        assert!(PppClient::new(PppAuth::Pap, "user", &long, 1400).is_err());
        for code in [code::CONFIGURE_REQUEST, code::CONFIGURE_NAK] {
            for method in [PppAuth::Pap.option(), &[0xc2, 0x23, 5], &[0xc2, 0x23]] {
                let (mut client, _) =
                    PppClient::new(PppAuth::MsChapV2, "u", "secret", 1400).unwrap();
                let frame = config_packet(code, 1, &[(lcp_option::AUTH_PROTOCOL, method.to_vec())]);
                let out = client.on_frame(&frame).unwrap();
                assert!(client.failed());
                assert!(out.frames.iter().all(|f| f.protocol == protocol::LCP));
                assert!(
                    client
                        .on_frame(&ack_lcp_options(&client, 1))
                        .unwrap()
                        .frames
                        .is_empty()
                );
            }
        }
    }

    #[test]
    fn only_the_current_request_can_advance_each_ppp_phase() {
        let (mut client, _) = PppClient::new(PppAuth::Pap, "u", "p", 1400).unwrap();
        let reply = |protocol, code, id, data| {
            PppFrame::new(protocol, ControlPacket { code, id, data }.encode())
        };
        let early = reply(
            protocol::IPCP,
            code::CONFIGURE_ACK,
            0,
            vec![3, 6, 10, 0, 0, 9],
        );
        let peer = reply(protocol::IPCP, code::CONFIGURE_REQUEST, 1, vec![]);
        let pap = reply(protocol::PAP, 2, 1, vec![]);
        for packet in [&early, &peer, &pap] {
            let out = client.on_frame(packet).unwrap();
            assert!(!out.established && out.frames.is_empty());
        }
        client.on_frame(&server_lcp_request(PppAuth::Pap)).unwrap();
        let altered = config_packet(code::CONFIGURE_ACK, 1, &[]);
        assert!(client.on_frame(&altered).unwrap().frames.is_empty());
        let ack = ack_lcp_options(&client, 1);
        assert_eq!(
            client.on_frame(&ack).unwrap().frames[0].protocol,
            protocol::PAP
        );
        let stale = reply(protocol::PAP, 2, 2, vec![]);
        assert!(client.on_frame(&stale).unwrap().frames.is_empty());
        assert_eq!(
            client.on_frame(&pap).unwrap().frames[0].protocol,
            protocol::IPCP
        );
        let altered = reply(
            protocol::IPCP,
            code::CONFIGURE_ACK,
            1,
            vec![3, 6, 10, 0, 0, 9],
        );
        client.on_frame(&altered).unwrap();
        assert!(!client.on_frame(&peer).unwrap().established);
        assert!(client.assigned_ip().is_none());
        assert_eq!(client.pending_requests().len(), 1);
    }

    #[test]
    fn lcp_pap_ipcp_handshake_and_data_plane() {
        let (mut client, initial) =
            PppClient::new(PppAuth::Pap, "User", "clientPass", 1400).unwrap();
        assert_eq!(initial.len(), 1);
        let req = &initial[0];
        let packet = ControlPacket::decode(protocol::LCP, &req.payload).unwrap();
        assert_eq!(packet.code, code::CONFIGURE_REQUEST);
        // Server ACKs client request.
        let ack = PppFrame::new(
            protocol::LCP,
            ControlPacket {
                code: code::CONFIGURE_ACK,
                id: packet.id,
                data: packet.data.clone(),
            }
            .encode(),
        );
        let mut out = client.on_frame(&ack).unwrap();
        assert!(!out.established);
        // Server sends its Configure-Request; client ACKs and starts PAP.
        out = client.on_frame(&server_lcp_request(PppAuth::Pap)).unwrap();
        assert_eq!(out.frames.len(), 2);
        assert_eq!(out.frames[0].protocol, protocol::LCP);
        assert_eq!(
            ControlPacket::decode(protocol::LCP, &out.frames[0].payload)
                .unwrap()
                .code,
            code::CONFIGURE_ACK
        );
        assert_eq!(out.frames[1].protocol, protocol::PAP);
        let pap = ControlPacket::decode(protocol::PAP, &out.frames[1].payload).unwrap();
        assert_eq!(pap.code, 1);
        assert!(pap.data.windows(10).any(|w| w == b"clientPass"));
        // Server PAP Ack.
        let pap_ack = PppFrame::new(
            protocol::PAP,
            ControlPacket {
                code: 2,
                id: 1,
                data: vec![0; 4],
            }
            .encode(),
        );
        out = client.on_frame(&pap_ack).unwrap();
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].protocol, protocol::IPCP);
        let ipcp = ControlPacket::decode(protocol::IPCP, &out.frames[0].payload).unwrap();
        assert_eq!(ipcp.code, code::CONFIGURE_REQUEST);
        // Server NAKs with 10.0.0.2 and DNS.
        let nak = PppFrame::new(
            protocol::IPCP,
            ControlPacket {
                code: code::CONFIGURE_NAK,
                id: ipcp.id,
                data: encode_options(&[
                    (ipcp_option::IP_ADDRESS, vec![10, 0, 0, 2]),
                    (ipcp_option::PRIMARY_DNS, vec![10, 0, 0, 53]),
                ]),
            }
            .encode(),
        );
        out = client.on_frame(&nak).unwrap();
        let new_req = ControlPacket::decode(protocol::IPCP, &out.frames[0].payload).unwrap();
        assert_eq!(new_req.id, ipcp.id.wrapping_add(1));
        assert!(
            parse_options(&new_req.data)
                .unwrap()
                .any(|(k, v)| k == ipcp_option::IP_ADDRESS && v == [10, 0, 0, 2])
        );
        // Server ACKs and sends its own request.
        let ipcp_ack = PppFrame::new(
            protocol::IPCP,
            ControlPacket {
                code: code::CONFIGURE_ACK,
                id: new_req.id,
                data: new_req.data.clone(),
            }
            .encode(),
        );
        out = client.on_frame(&ipcp_ack).unwrap();
        assert!(!out.established);
        let server_ipcp = PppFrame::new(
            protocol::IPCP,
            ControlPacket {
                code: code::CONFIGURE_REQUEST,
                id: 9,
                data: encode_options(&[(ipcp_option::IP_ADDRESS, vec![10, 0, 0, 1])]),
            }
            .encode(),
        );
        out = client.on_frame(&server_ipcp).unwrap();
        assert!(out.established);
        assert_eq!(out.assigned_ip, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(out.dns, vec!["10.0.0.53".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(out.hlak, Some([0u8; 32]));
        // Data frames flow after establishment.
        let data = PppFrame::new(protocol::IPV4, vec![0x45; 20]);
        let out = client.on_frame(&data).unwrap();
        assert_eq!(out.data, vec![vec![0x45; 20]]);
        let _ = ack_lcp_options(&client, 1);
    }

    #[test]
    fn chap_mschapv2_handshake_and_hlak() {
        let (mut client, initial) =
            PppClient::new(PppAuth::MsChapV2, "User", "clientPass", 1400).unwrap();
        let packet = ControlPacket::decode(protocol::LCP, &initial[0].payload).unwrap();
        let ack = PppFrame::new(
            protocol::LCP,
            ControlPacket {
                code: code::CONFIGURE_ACK,
                id: packet.id,
                data: packet.data.clone(),
            }
            .encode(),
        );
        client.on_frame(&ack).unwrap();
        let out = client
            .on_frame(&server_lcp_request(PppAuth::MsChapV2))
            .unwrap();
        assert_eq!(out.frames.len(), 1);
        let auth_challenge = [0x5bu8; 16];
        let challenge_packet = mschap::MsChapV2Packet {
            opcode: mschap::OP_CHALLENGE,
            id: 3,
            value: {
                let mut v = vec![16];
                v.extend_from_slice(&auth_challenge);
                v.extend_from_slice(b"server");
                v
            },
        };
        let challenge = PppFrame::new(
            protocol::CHAP,
            ControlPacket {
                code: 1,
                id: 5,
                data: challenge_packet.value,
            }
            .encode(),
        );
        let out = client.on_frame(&challenge).unwrap();
        assert_eq!(out.frames.len(), 1);
        let response = ControlPacket::decode(protocol::CHAP, &out.frames[0].payload).unwrap();
        assert_eq!(response.code, 2);
        let parsed = mschap::decode_response_value(&response.data).unwrap();
        let expected_nt = mschap::generate_nt_response(
            &auth_challenge,
            &parsed.peer_challenge,
            "User",
            "clientPass",
        );
        assert_eq!(parsed.nt_response, expected_nt);
        let success_message = mschap::generate_authenticator_response(
            "clientPass",
            &expected_nt,
            &parsed.peer_challenge,
            &auth_challenge,
            "User",
        );
        let success = PppFrame::new(
            protocol::CHAP,
            ControlPacket {
                code: 3,
                id: 5,
                data: success_message.into_bytes(),
            }
            .encode(),
        );
        let out = client.on_frame(&success).unwrap();
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].protocol, protocol::IPCP);
        assert_eq!(
            out.hlak,
            Some(mschap::sstp_client_hlak("clientPass", &expected_nt))
        );
    }

    #[test]
    fn eap_mschapv2_handshake_completes() {
        let (mut client, initial) =
            PppClient::new(PppAuth::EapMsChapV2, "User", "clientPass", 1400).unwrap();
        let packet = ControlPacket::decode(protocol::LCP, &initial[0].payload).unwrap();
        let ack = PppFrame::new(
            protocol::LCP,
            ControlPacket {
                code: code::CONFIGURE_ACK,
                id: packet.id,
                data: packet.data.clone(),
            }
            .encode(),
        );
        client.on_frame(&ack).unwrap();
        client
            .on_frame(&server_lcp_request(PppAuth::EapMsChapV2))
            .unwrap();
        let identity_req = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(mschap::EAP_REQUEST, 1, Some(1), &[]),
        );
        let out = client.on_frame(&identity_req).unwrap();
        assert_eq!(out.frames.len(), 1);
        let (code, id, method, data) = mschap::decode_eap(&out.frames[0].payload).unwrap();
        assert_eq!((code, id, method), (mschap::EAP_RESPONSE, 1, Some(1)));
        assert_eq!(data, b"User");
        assert_eq!(client.on_frame(&identity_req).unwrap().frames, out.frames);
        let unsupported = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(mschap::EAP_REQUEST, 8, Some(13), &[]),
        );
        assert_eq!(
            client.on_frame(&unsupported).unwrap().frames[0].payload,
            [2, 8, 0, 6, 3, 26]
        );
        let auth_challenge = [0x11u8; 16];
        let challenge = mschap::MsChapV2Packet {
            opcode: mschap::OP_CHALLENGE,
            id: 1,
            value: {
                let mut v = vec![16];
                v.extend_from_slice(&auth_challenge);
                v
            },
        };
        let req = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(
                mschap::EAP_REQUEST,
                2,
                Some(mschap::EAP_TYPE_MSCHAPV2),
                &challenge.encode(),
            ),
        );
        let out = client.on_frame(&req).unwrap();
        let (_, _, _, data) = mschap::decode_eap(&out.frames[0].payload).unwrap();
        let ms = mschap::MsChapV2Packet::decode(data).unwrap();
        let parsed = ms.eap_peer_response().unwrap();
        let expected_nt = mschap::generate_nt_response(
            &auth_challenge,
            &parsed.peer_challenge,
            "User",
            "clientPass",
        );
        assert_eq!(parsed.nt_response, expected_nt);
        let success_value = mschap::generate_authenticator_response(
            "clientPass",
            &expected_nt,
            &parsed.peer_challenge,
            &auth_challenge,
            "User",
        );
        let success = mschap::MsChapV2Packet {
            opcode: mschap::OP_SUCCESS,
            id: 2,
            value: success_value.into_bytes(),
        };
        let req = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(
                mschap::EAP_REQUEST,
                3,
                Some(mschap::EAP_TYPE_MSCHAPV2),
                &success.encode(),
            ),
        );
        let out = client.on_frame(&req).unwrap();
        assert_eq!(out.frames.len(), 1);
        let stale = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(mschap::EAP_SUCCESS, 4, None, &[]),
        );
        assert!(client.on_frame(&stale).unwrap().frames.is_empty());
        let eap_success = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(mschap::EAP_SUCCESS, 3, None, &[]),
        );
        let out = client.on_frame(&eap_success).unwrap();
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].protocol, protocol::IPCP);
    }
}
