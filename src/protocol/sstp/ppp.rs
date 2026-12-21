//! Minimal PPP client state machine for SSTP: LCP, PAP / CHAP-MS-CHAPv2 /
//! EAP-MS-CHAPv2, and IPCP address assignment.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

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
        let body = if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0x03 {
            &bytes[2..]
        } else {
            bytes
        };
        if body.len() < 2 {
            return Err(ProtocolError::Protocol("truncated PPP frame".into()));
        }
        let protocol = u16::from_be_bytes([body[0], body[1]]);
        if protocol == 0 || protocol & 1 == 0 {
            return Err(ProtocolError::Protocol("invalid PPP protocol field".into()));
        }
        Ok(Self {
            protocol,
            payload: body[2..].to_vec(),
        })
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

fn parse_options(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut options = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        if offset + 2 > data.len() {
            return Err(ProtocolError::Protocol("truncated PPP option".into()));
        }
        let kind = data[offset];
        let len = data[offset + 1] as usize;
        if len < 2 || offset + len > data.len() {
            return Err(ProtocolError::Protocol("invalid PPP option length".into()));
        }
        options.push((kind, data[offset + 2..offset + len].to_vec()));
        offset += len;
    }
    Ok(options)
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
    eap_identity_sent: bool,
    eap_method_done: bool,
    hlak: Option<[u8; 32]>,
    established: bool,
    failed: bool,
    peer_mru: Option<u16>,
    offer_auth: bool,
    last_lcp_request: Option<PppFrame>,
    last_ipcp_request: Option<PppFrame>,
}

impl PppClient {
    pub fn new(
        auth: PppAuth,
        username: &str,
        password: &str,
        mru: u16,
    ) -> Result<(Self, Vec<PppFrame>)> {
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
            eap_identity_sent: false,
            eap_method_done: false,
            hlak: None,
            established: false,
            failed: false,
            peer_mru: None,
            offer_auth: true,
            last_lcp_request: None,
            last_ipcp_request: None,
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
        frames
    }

    pub fn assigned_ip(&self) -> Option<Ipv4Addr> {
        self.assigned_ip
    }

    fn lcp_options(&self) -> Vec<(u8, Vec<u8>)> {
        let mut options = vec![(lcp_option::MRU, self.mru.to_be_bytes().to_vec())];
        if self.offer_auth {
            options.push((
                lcp_option::AUTH_PROTOCOL,
                match self.auth {
                    PppAuth::Pap => protocol::PAP.to_be_bytes().to_vec(),
                    PppAuth::MsChapV2 => vec![0xc2, 0x23, 0x81],
                    PppAuth::EapMsChapV2 => protocol::EAP.to_be_bytes().to_vec(),
                },
            ));
        }
        options.push((lcp_option::MAGIC_NUMBER, self.magic.to_vec()));
        if let Some(mru) = self.peer_mru {
            options[0].1 = self.mru.min(mru).to_be_bytes().to_vec();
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
        // Request the DNS options only while the server accepts them. A
        // server that has no DNS configuration rejects them; retrying with
        // them would just loop.
        if self.offer_dns1 || self.req_dns1 != Ipv4Addr::UNSPECIFIED {
            options.push((ipcp_option::PRIMARY_DNS, self.req_dns1.octets().to_vec()));
        }
        if self.offer_dns2 || self.req_dns2 != Ipv4Addr::UNSPECIFIED {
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
        if !self.ipcp_started {
            self.ipcp_started = true;
            out.frames.push(self.ipcp_request());
        }
    }

    fn begin_ipcp_if_ready(&mut self, out: &mut PppOutput) {
        if self.lcp_our_acked && self.lcp_peer_acked && !self.auth_started {
            self.begin_auth(out);
        }
        if self.ipcp_our_acked && self.ipcp_peer_acked && !self.established {
            let ip = self
                .assigned_ip
                .or(Some(self.requested_ip))
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            if ip == Ipv4Addr::UNSPECIFIED {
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
        match frame.protocol {
            protocol::LCP => self.on_lcp(&frame.payload, &mut out)?,
            protocol::PAP => self.on_pap(&frame.payload, &mut out)?,
            protocol::CHAP => self.on_chap(&frame.payload, &mut out)?,
            protocol::EAP => self.on_eap(&frame.payload, &mut out)?,
            protocol::IPCP => self.on_ipcp(&frame.payload, &mut out)?,
            protocol::IPV4 | protocol::IPV6 => {
                if self.established {
                    out.data.push(frame.payload.clone());
                }
            }
            protocol::CCP | protocol::IPV6CP => {
                // Acknowledge/ignore compression and IPv6CP requests so they
                // do not stall negotiation.
                if let Ok(packet) = ControlPacket::decode(frame.protocol, &frame.payload)
                    && packet.code == code::CONFIGURE_REQUEST
                {
                    out.frames.push(PppFrame::new(
                        frame.protocol,
                        ControlPacket {
                            code: code::CONFIGURE_ACK,
                            id: packet.id,
                            data: packet.data,
                        }
                        .encode(),
                    ));
                }
            }
            _ => {
                // Protocol-Reject for unknown protocols during negotiation is
                // optional; unknown IP protocols may be forwarded later.
            }
        }
        self.begin_ipcp_if_ready(&mut out);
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
                for (kind, value) in &options {
                    match *kind {
                        lcp_option::AUTH_PROTOCOL if value.len() >= 2 => {
                            let auth_proto = u16::from_be_bytes([value[0], value[1]]);
                            // Follow the server's requested authentication
                            // protocol when it is one we implement.
                            let required = match auth_proto {
                                protocol::PAP => Some(PppAuth::Pap),
                                protocol::CHAP => Some(PppAuth::MsChapV2),
                                protocol::EAP => Some(PppAuth::EapMsChapV2),
                                _ => None,
                            };
                            if let Some(required) = required
                                && !self.auth_started
                            {
                                self.auth = required;
                            }
                        }
                        lcp_option::MRU if value.len() == 2 => {
                            self.peer_mru = Some(u16::from_be_bytes([value[0], value[1]]).max(68));
                        }
                        _ => {}
                    }
                }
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
                if packet.id == self.lcp_id.wrapping_sub(1) {
                    self.lcp_our_acked = true;
                }
            }
            code::CONFIGURE_NAK => {
                if packet.id == self.lcp_id.wrapping_sub(1) {
                    let options = parse_options(&packet.data)?;
                    for (kind, value) in options {
                        if kind == lcp_option::MRU && value.len() == 2 {
                            let mru = u16::from_be_bytes([value[0], value[1]]);
                            if mru >= 68 {
                                self.mru = mru.min(1500);
                            }
                        }
                    }
                    // If the server NAKed our auth option, adopt its suggestion.
                    if let Some((_, value)) = parse_options(&packet.data)?
                        .into_iter()
                        .find(|(k, _)| *k == lcp_option::AUTH_PROTOCOL)
                        && value.len() >= 2
                        && !self.auth_started
                    {
                        let proto = u16::from_be_bytes([value[0], value[1]]);
                        self.auth = match proto {
                            protocol::PAP => PppAuth::Pap,
                            protocol::CHAP => PppAuth::MsChapV2,
                            protocol::EAP => PppAuth::EapMsChapV2,
                            _ => self.auth,
                        };
                    }
                    let request = self.lcp_request();
                    out.frames.push(request);
                }
            }
            code::CONFIGURE_REJECT => {
                if packet.id == self.lcp_id.wrapping_sub(1) {
                    let rejected = parse_options(&packet.data)?;
                    if rejected
                        .iter()
                        .any(|(kind, _)| *kind == lcp_option::AUTH_PROTOCOL)
                    {
                        // A peer that only wants to authenticate us rejects
                        // the auth option in our own request. Drop it and
                        // retry; its own Configure-Request still drives the
                        // authentication protocol we must speak.
                        self.offer_auth = false;
                    }
                    if rejected.iter().any(|(kind, _)| *kind == lcp_option::MRU) {
                        self.mru = 1500;
                    }
                    let request = self.lcp_request();
                    out.frames.push(request);
                }
            }
            code::ECHO_REQUEST => {
                out.frames.push(PppFrame::new(
                    protocol::LCP,
                    ControlPacket {
                        code: code::ECHO_REPLY,
                        id: packet.id,
                        data: packet.data,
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
            _ => {}
        }
        Ok(())
    }

    fn on_pap(&mut self, payload: &[u8], out: &mut PppOutput) -> Result<()> {
        if self.auth != PppAuth::Pap {
            return Ok(());
        }
        let packet = ControlPacket::decode(protocol::PAP, payload)?;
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
                        if !self.eap_identity_sent {
                            self.eap_identity_sent = true;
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
                                self.eap_method_done = true;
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
                        // Nak unsupported methods.
                        let nak = mschap::encode_eap(
                            mschap::EAP_RESPONSE,
                            eap_id,
                            Some(mschap::EAP_TYPE_MSCHAPV2),
                            &[],
                        );
                        out.frames.push(PppFrame::new(protocol::EAP, nak));
                    }
                }
            }
            mschap::EAP_SUCCESS => {
                if !self.eap_method_done {
                    self.fail(out);
                    return Ok(());
                }
                let hlak = self.hlak.unwrap_or([0u8; 32]);
                self.complete_auth(Some(hlak), out);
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
                out.frames.push(PppFrame::new(
                    protocol::IPCP,
                    ControlPacket {
                        code: code::CONFIGURE_ACK,
                        id: packet.id,
                        data: packet.data,
                    }
                    .encode(),
                ));
                self.ipcp_peer_acked = true;
            }
            code::CONFIGURE_ACK => {
                if packet.id == self.ipcp_id.wrapping_sub(1) {
                    let options = parse_options(&packet.data)?;
                    for (kind, value) in options {
                        if kind == ipcp_option::IP_ADDRESS && value.len() == 4 {
                            let octets: [u8; 4] = value.try_into().unwrap();
                            if octets != [0; 4] {
                                self.assigned_ip = Some(Ipv4Addr::from(octets));
                            }
                        }
                    }
                    // Some servers Ack the requested 0.0.0.0 first; use the
                    // address we requested once it is non-zero.
                    if self.assigned_ip.is_none() && self.requested_ip != Ipv4Addr::UNSPECIFIED {
                        self.assigned_ip = Some(self.requested_ip);
                    }
                    self.ipcp_our_acked = true;
                }
            }
            code::CONFIGURE_NAK => {
                if packet.id == self.ipcp_id.wrapping_sub(1) {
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
                            ipcp_option::PRIMARY_DNS => self.req_dns1 = ip,
                            ipcp_option::SECONDARY_DNS => self.req_dns2 = ip,
                            _ => {}
                        }
                    }
                    out.frames.push(self.ipcp_request());
                }
            }
            code::CONFIGURE_REJECT => {
                if packet.id == self.ipcp_id.wrapping_sub(1) {
                    let rejected = parse_options(&packet.data)?;
                    for (kind, _) in rejected {
                        match kind {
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

    fn server_lcp_request() -> PppFrame {
        config_packet(
            code::CONFIGURE_REQUEST,
            7,
            &[
                (lcp_option::MRU, 1400u16.to_be_bytes().to_vec()),
                (lcp_option::MAGIC_NUMBER, vec![1, 2, 3, 4]),
            ],
        )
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
        out = client.on_frame(&server_lcp_request()).unwrap();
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
        let opts = parse_options(&new_req.data).unwrap();
        assert!(
            opts.iter()
                .any(|(k, v)| *k == ipcp_option::IP_ADDRESS && v == &[10, 0, 0, 2])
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
        let out = client.on_frame(&server_lcp_request()).unwrap();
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
        client.on_frame(&server_lcp_request()).unwrap();
        let identity_req = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(mschap::EAP_REQUEST, 1, Some(1), &[]),
        );
        let out = client.on_frame(&identity_req).unwrap();
        assert_eq!(out.frames.len(), 1);
        let (code, id, method, data) = mschap::decode_eap(&out.frames[0].payload).unwrap();
        assert_eq!((code, id, method), (mschap::EAP_RESPONSE, 1, Some(1)));
        assert_eq!(data, b"User");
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
        let eap_success = PppFrame::new(
            protocol::EAP,
            mschap::encode_eap(mschap::EAP_SUCCESS, 4, None, &[]),
        );
        let out = client.on_frame(&eap_success).unwrap();
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.frames[0].protocol, protocol::IPCP);
    }
}
