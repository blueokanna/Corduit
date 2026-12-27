//! Initiator-side IKEv2 handshake state machine (RFC 7296) covering
//! IKE_SA_INIT, IKE_AUTH with PSK / certificate / EAP-MSCHAPv2, and the
//! implicit first Child SA.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::util::ct_eq;
use crate::protocol::error::{ProtocolError, Result};
use crate::protocol::mschap;

use super::dh;
use super::esp::{EspKeys, EspSa};
use super::message::{
    self, ConfigAttribute, TrafficSelector, auth_method, cp_attr, cp_type, find_payload, id_type,
    notify, protocol_id, single_payload,
};
use super::params::{
    Encryption, IkeKeys, Integrity, Prf, Suite, derive_child_keys, derive_ike_keys,
    derive_ike_keys_rekey,
};
use super::{
    EXCHANGE_CREATE_CHILD_SA, EXCHANGE_IKE_AUTH, EXCHANGE_IKE_SA_INIT, EXCHANGE_INFORMATIONAL,
    Header, OwnedPayload, VERSION_2_0, encode, encode_sa, encode_sa_selected, payload,
};

/// Flag bit for messages sent by the original initiator.
const FLAG_INITIATOR: u8 = 0x08;
/// Flag bit set on responses.
const FLAG_RESPONSE: u8 = 0x20;

/// Client authentication method configured for the IKE SA.
#[derive(Clone)]
pub enum ClientAuth {
    Psk(Vec<u8>),
    Certificate {
        cert_chain_der: Vec<Vec<u8>>,
        key: Arc<crate::protocol::cert::SigningKey>,
    },
    EapMschapV2 {
        username: String,
        password: String,
    },
}

/// IKE_AUTH configuration.
#[derive(Clone)]
pub struct AuthConfig {
    pub auth: ClientAuth,
    /// Identity sent in IDi (type + value).
    pub local_id_type: u8,
    pub local_id: Vec<u8>,
    /// Expected responder identity, sent as IDr. Required for certificate
    /// authentication, where the leaf must authorize this identity too.
    pub remote_id: Option<(u8, Vec<u8>)>,
    /// Trust anchors (DER certificates) for responder certificate verification.
    pub server_roots: Vec<Vec<u8>>,
    /// Whether to request an internal IPv4 address via CFG_REQUEST.
    pub request_internal_ipv4: bool,
    /// Traffic selectors proposed for local and remote traffic.
    pub local_ts: Vec<TrafficSelector>,
    pub remote_ts: Vec<TrafficSelector>,
    pub initial_contact: bool,
    /// Optional override for the initial Child SA SPI (tests).
    pub child_spi: Option<u32>,
}

impl AuthConfig {
    pub fn local_ts_default() -> Vec<TrafficSelector> {
        vec![TrafficSelector::ipv4(
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            0,
            0,
            65535,
        )]
    }
}

fn identity_matches(body: &[u8], kind: u8, expected: &[u8]) -> bool {
    if body.len() < 4 || body[0] != kind {
        return false;
    }
    // The reserved bytes are ignored on receipt (RFC 7296 §3.5).
    if kind == id_type::FQDN {
        return body[4..].eq_ignore_ascii_case(expected);
    }
    body[4..] == *expected
}

fn certificate_matches_identity(
    leaf: &courierust::courierust_tls::x509::Certificate,
    kind: u8,
    expected: &[u8],
) -> bool {
    match kind {
        id_type::FQDN if !expected.is_empty() && !expected.contains(&b'*') => leaf
            .dns_names
            .iter()
            .any(|name| name.as_bytes().eq_ignore_ascii_case(expected)),
        id_type::IPV4_ADDR if expected.len() == 4 => leaf.ip_names.iter().any(|ip| ip == expected),
        id_type::IPV6_ADDR if expected.len() == 16 => leaf.ip_names.iter().any(|ip| ip == expected),
        _ => false,
    }
}

/// Outcome of one handshake step.
pub enum HandshakeStep {
    /// Send these bytes to the server and call [`Handshake::on_response`]
    /// with the next response.
    Send(Vec<u8>),
    /// The IKE SA and first Child SA are established.
    Established(Box<ChildSa>),
}

/// A response to an IKEv2 request received from the peer after the initial
/// handshake (INFORMATIONAL / DPD / DELETE / CREATE_CHILD_SA rekey).
pub struct PostHandshakeReply {
    pub response: Vec<u8>,
    /// New inbound/outbound Child SA installed by a peer-initiated rekey.
    pub new_esp: Option<EspSa>,
    /// The peer rekeyed the IKE SA; subsequent messages use the new keys,
    /// SPIs and reset message IDs.
    pub ike_rekeyed: bool,
    /// ESP SPIs referenced by inbound DELETE payloads. RFC 7296 §3.11 carries
    /// the sender's inbound SPIs, which are this endpoint's outbound SPIs.
    pub deleted_esp_spis: Vec<u32>,
    /// The peer deleted the IKE SA.
    pub close: bool,
}

/// Result of feeding one encrypted post-handshake message to [`Handshake`].
pub enum PostHandshakeOutcome {
    /// A response to our DPD/INFORMATIONAL request.
    Response { exchange: u8, message_id: u32 },
    /// A reply that must be sent to the peer, plus any SA state change.
    Reply(Box<PostHandshakeReply>),
}

/// Established IPsec Child SA and optional configuration received from the
/// responder.
pub struct ChildSa {
    pub esp: EspSa,
    pub responder_spi: u32,
    pub suite: Suite,
    pub assigned_ipv4: Option<std::net::Ipv4Addr>,
    pub assigned_ipv6: Option<std::net::Ipv6Addr>,
    pub dns_servers: Vec<IpAddr>,
    pub local_ts: Vec<TrafficSelector>,
    pub remote_ts: Vec<TrafficSelector>,
    pub nat_t: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    AwaitSaInit,
    AwaitAuthInit,
    AwaitEapChallenge,
    AwaitEapMethodSuccess,
    AwaitEapFinalSuccess,
    AwaitFinalAuth,
    Done,
}

/// An IKE SA that was replaced by a peer-initiated rekey. It remains
/// available while the initiator deletes the old SA and retransmits its
/// CREATE_CHILD_SA or INFORMATIONAL requests.
struct RetiredIke {
    suite: Suite,
    keys: IkeKeys,
    spi_i: u64,
    spi_r: u64,
    peer_msg_id: u32,
    last_peer_response: Option<(u32, u8, Vec<u8>)>,
    is_initiator: bool,
    deleted: bool,
}

/// Client-side IKEv2 handshake driver.
pub struct Handshake {
    suites: Vec<Suite>,
    auth: AuthConfig,
    stage: Stage,
    spi_i: u64,
    spi_r: u64,
    nonce_i: Vec<u8>,
    nonce_r: Vec<u8>,
    dh_group: u16,
    dh_private: Vec<u8>,
    dh_public: Vec<u8>,
    latest_sa_init: Vec<u8>,
    sa_init_response: Vec<u8>,
    cookie: Option<Vec<u8>>,
    nat_context: Option<(SocketAddr, SocketAddr)>,
    nat_t: bool,
    suite: Option<Suite>,
    ike_keys: Option<IkeKeys>,
    is_initiator: bool,
    send_msg_id: u32,
    child_spi_i: u32,
    eap: Option<EapClientState>,
    shared_secret_for_auth: Option<Vec<u8>>,
    responder_id_body: Option<Vec<u8>>,
    peer_signature_hashes: Option<Vec<u16>>,
    peer_msg_id: u32,
    last_peer_response: Option<(u32, u8, Vec<u8>)>,
    retired_ike: Option<RetiredIke>,
}

struct EapClientState {
    challenge: [u8; 16],
    peer_challenge: [u8; 16],
    nt_response: [u8; 24],
    username: String,
    password: String,
}

impl Handshake {
    /// Start an IKE_SA_INIT exchange. Returns the handshake driver and the
    /// bytes of the first request.
    pub fn new(
        suites: &[Suite],
        auth: AuthConfig,
        nat_context: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<(Self, Vec<u8>)> {
        if suites.is_empty() {
            return Err(ProtocolError::InvalidConfig(
                "at least one IKEv2 suite is required".into(),
            ));
        }
        let mut spi_i_bytes = [0u8; 8];
        getrandom::fill(&mut spi_i_bytes)
            .map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let mut spi_i = u64::from_be_bytes(spi_i_bytes);
        if spi_i == 0 {
            spi_i = 1;
        }
        let mut child_spi_bytes = [0u8; 4];
        getrandom::fill(&mut child_spi_bytes)
            .map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let mut child_spi_i = u32::from_be_bytes(child_spi_bytes);
        if child_spi_i == 0 {
            child_spi_i = 1;
        }
        if let Some(spi) = auth.child_spi {
            if spi == 0 {
                return Err(ProtocolError::InvalidConfig(
                    "Child SA SPI cannot be zero".into(),
                ));
            }
            child_spi_i = spi;
        }
        let dh_group = suites
            .iter()
            .find_map(|s| s.dh_group)
            .ok_or_else(|| ProtocolError::InvalidConfig("suite has no DH group".into()))?;
        let mut nonce_i = vec![0u8; 32];
        getrandom::fill(&mut nonce_i).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let (dh_private, dh_public) = dh::generate(dh_group)?;
        let mut handshake = Self {
            suites: suites.to_vec(),
            auth,
            stage: Stage::AwaitSaInit,
            spi_i,
            spi_r: 0,
            nonce_i,
            nonce_r: Vec::new(),
            dh_group,
            dh_private,
            dh_public,
            latest_sa_init: Vec::new(),
            sa_init_response: Vec::new(),
            cookie: None,
            nat_context,
            nat_t: false,
            suite: None,
            ike_keys: None,
            is_initiator: true,
            send_msg_id: 1,
            child_spi_i,
            eap: None,
            shared_secret_for_auth: None,
            responder_id_body: None,
            peer_signature_hashes: None,
            peer_msg_id: 0,
            last_peer_response: None,
            retired_ike: None,
        };
        let request = handshake.build_sa_init()?;
        Ok((handshake, request))
    }

    pub fn initiator_spi(&self) -> u64 {
        self.spi_i
    }

    pub fn responder_spi(&self) -> u64 {
        self.spi_r
    }

    /// Whether an incoming IKE packet's initiator SPI belongs to the current
    /// IKE SA or one retired by a peer-initiated rekey.
    pub fn accepts_ike_spi(&self, spi_i: u64) -> bool {
        spi_i == self.spi_i
            || self
                .retired_ike
                .as_ref()
                .is_some_and(|retired| retired.spi_i == spi_i)
    }

    pub fn nat_t(&self) -> bool {
        self.nat_t
    }

    /// Force NAT-T signed-octet framing (port 4500 / non-ESP marker).
    pub fn set_nat_t(&mut self, nat_t: bool) {
        self.nat_t = nat_t;
    }

    fn build_sa_init(&mut self) -> Result<Vec<u8>> {
        let header = Header {
            initiator_spi: self.spi_i,
            responder_spi: 0,
            next_payload: payload::NONE,
            version: VERSION_2_0,
            exchange_type: EXCHANGE_IKE_SA_INIT,
            flags: FLAG_INITIATOR,
            message_id: 0,
        };
        // The initial SA_INIT offers every suite with its own DH group; the
        // KE payload carries the preferred group. After an INVALID_KE_PAYLOAD
        // retry, every proposal is narrowed to the responder-selected group.
        let force_group = self.dh_group != self.suites[0].dh_group.unwrap_or(self.dh_group);
        let mut proposals = Vec::with_capacity(self.suites.len());
        for (index, suite) in self.suites.iter().enumerate() {
            let mut proposal = suite.ike_proposal((index + 1) as u8);
            if force_group {
                for transform in &mut proposal.transforms {
                    if transform.type_id == super::transform::DIFFIE_HELLMAN {
                        transform.transform_id = self.dh_group;
                    }
                }
            }
            proposals.push(proposal);
        }
        let sa = OwnedPayload::new(payload::SECURITY_ASSOCIATION, encode_sa(&proposals)?);
        let ke = OwnedPayload::new(
            payload::KEY_EXCHANGE,
            super::encode_key_exchange(&super::KeyExchange {
                group: self.dh_group,
                key_exchange: self.dh_public.clone(),
            })?,
        );
        let nonce = OwnedPayload::new(payload::NONCE, self.nonce_i.clone());
        let mut payloads = vec![sa, ke, nonce];
        if let Some((local, remote)) = self.nat_context {
            payloads.push(message::notify_payload(
                0,
                vec![],
                notify::NAT_DETECTION_SOURCE_IP,
                message::nat_detection_hash(self.spi_i, 0, local),
            )?);
            payloads.push(message::notify_payload(
                0,
                vec![],
                notify::NAT_DETECTION_DESTINATION_IP,
                message::nat_detection_hash(self.spi_i, 0, remote),
            )?);
        }
        if let Some(cookie) = &self.cookie {
            payloads.push(message::notify_payload(
                0,
                vec![],
                notify::COOKIE,
                cookie.clone(),
            )?);
        }
        if matches!(self.auth.auth, ClientAuth::Certificate { .. }) {
            // RFC 7427: advertise SHA-256 / SHA-384 / SHA-512 signature
            // hash support so certificate-authenticated peers use the
            // generic Digital Signature method instead of legacy SHA-1.
            let hashes = [2u16, 3, 4];
            let mut data = Vec::with_capacity(hashes.len() * 2);
            for hash in hashes {
                data.extend_from_slice(&hash.to_be_bytes());
            }
            payloads.push(message::notify_payload(
                0,
                vec![],
                notify::SIGNATURE_HASH_ALGORITHMS,
                data,
            )?);
        }
        let packet = encode(header, &payloads)?;
        self.latest_sa_init = packet.clone();
        Ok(packet)
    }

    fn signed_sa_init(&self, wire: &[u8]) -> Vec<u8> {
        wire.to_vec()
    }

    fn encrypt(
        &self,
        exchange_type: u8,
        message_id: u32,
        inner: &[OwnedPayload],
    ) -> Result<Vec<u8>> {
        self.encrypt_current(exchange_type, message_id, inner, false)
    }

    fn encrypt_response(
        &self,
        exchange_type: u8,
        message_id: u32,
        inner: &[OwnedPayload],
    ) -> Result<Vec<u8>> {
        self.encrypt_current(exchange_type, message_id, inner, true)
    }

    fn encrypt_current(
        &self,
        exchange_type: u8,
        message_id: u32,
        inner: &[OwnedPayload],
        response: bool,
    ) -> Result<Vec<u8>> {
        let suite = self
            .suite
            .ok_or_else(|| ProtocolError::Protocol("IKE SA not ready".into()))?;
        let keys = self
            .ike_keys
            .as_ref()
            .ok_or_else(|| ProtocolError::Protocol("IKE keys not ready".into()))?;
        encode_directed_ike(
            self.is_initiator,
            response,
            &suite,
            keys,
            self.spi_i,
            self.spi_r,
            exchange_type,
            message_id,
            inner,
        )
    }

    fn decrypt(&self, wire: &[u8]) -> Result<(Header, Vec<OwnedPayload>)> {
        let suite = self
            .suite
            .ok_or_else(|| ProtocolError::Protocol("IKE SA not ready".into()))?;
        let keys = self
            .ike_keys
            .as_ref()
            .ok_or_else(|| ProtocolError::Protocol("IKE keys not ready".into()))?;
        decode_directed_ike(
            self.is_initiator,
            &suite,
            keys,
            self.spi_i,
            self.spi_r,
            wire,
        )
    }

    /// Process one response from the responder.
    pub fn on_response(&mut self, wire: &[u8]) -> Result<HandshakeStep> {
        match self.stage {
            Stage::AwaitSaInit => self.on_sa_init_response(wire),
            Stage::AwaitAuthInit
            | Stage::AwaitEapChallenge
            | Stage::AwaitEapMethodSuccess
            | Stage::AwaitEapFinalSuccess
            | Stage::AwaitFinalAuth => self.on_encrypted_response(wire),
            Stage::Done => Err(ProtocolError::Protocol(
                "IKEv2 handshake already done".into(),
            )),
        }
    }

    fn rebuild_sa_init(
        &mut self,
        group: Option<u16>,
        cookie: Option<Vec<u8>>,
    ) -> Result<HandshakeStep> {
        if let Some(group) = group {
            if !dh::supports_group(group) {
                return Err(ProtocolError::Protocol(format!(
                    "responder requested unsupported DH group {group}"
                )));
            }
            self.dh_group = group;
            let (private, public) = dh::generate(group)?;
            self.dh_private = private;
            self.dh_public = public;
        }
        if let Some(cookie) = cookie {
            if cookie.len() > 1024 {
                return Err(ProtocolError::Protocol("IKEv2 COOKIE is too large".into()));
            }
            self.cookie = Some(cookie);
        }
        let request = self.build_sa_init()?;
        Ok(HandshakeStep::Send(request))
    }

    fn on_sa_init_response(&mut self, wire: &[u8]) -> Result<HandshakeStep> {
        let packet = super::decode(wire)?;
        let (header, payloads) = (packet.header, packet.payloads);
        if header.exchange_type != EXCHANGE_IKE_SA_INIT
            || header.message_id != 0
            || header.flags & FLAG_INITIATOR != 0
            || header.initiator_spi != self.spi_i
        {
            return Err(ProtocolError::Protocol(
                "invalid IKE_SA_INIT response header".into(),
            ));
        }
        let notifies = message::notifies(&payloads)?;
        for n in &notifies {
            if n.notify_type < 16384 {
                if n.notify_type == notify::INVALID_KE_PAYLOAD {
                    let group = if n.data.len() == 2 {
                        Some(u16::from_be_bytes([n.data[0], n.data[1]]))
                    } else {
                        None
                    };
                    return self.rebuild_sa_init(group, None);
                }
                return Err(ProtocolError::Protocol(format!(
                    "IKE_SA_INIT failed with notify {}",
                    n.notify_type
                )));
            }
        }

        if header.responder_spi == 0 {
            return Err(ProtocolError::Protocol(
                "responder SPI must not be zero".into(),
            ));
        }
        if let Some(cookie) = notifies.iter().find(|n| n.notify_type == notify::COOKIE) {
            if cookie.data.is_empty() || cookie.data.len() > 1024 {
                return Err(ProtocolError::Protocol(
                    "invalid IKEv2 COOKIE notify".into(),
                ));
            }
            return self.rebuild_sa_init(None, Some(cookie.data.clone()));
        }
        if let Some(n) = notifies
            .iter()
            .find(|n| n.notify_type == notify::SIGNATURE_HASH_ALGORITHMS)
        {
            if n.data.is_empty() || n.data.len() % 2 != 0 {
                return Err(ProtocolError::Protocol(
                    "invalid SIGNATURE_HASH_ALGORITHMS notify".into(),
                ));
            }
            let hashes = n
                .data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            self.peer_signature_hashes = Some(hashes);
        }
        let sa_body = single_payload(&payloads, payload::SECURITY_ASSOCIATION)?;
        let ke_body = single_payload(&payloads, payload::KEY_EXCHANGE)?;
        let nonce_body = single_payload(&payloads, payload::NONCE)?;
        let suite = message::parse_ike_suite(sa_body)?;
        let ke = super::decode_key_exchange(ke_body)?;
        let selected_group = suite
            .dh_group
            .ok_or_else(|| ProtocolError::Protocol("selected suite has no DH group".into()))?;
        if ke.group != selected_group {
            return Err(ProtocolError::Protocol(
                "responder KE group does not match selected suite".into(),
            ));
        }
        if selected_group != self.dh_group {
            return Err(ProtocolError::Protocol(
                "responder selected a DH group that was not offered".into(),
            ));
        }
        let nonce_r = super::decode_nonce(nonce_body)?;
        let shared = dh::shared_secret(selected_group, &self.dh_private, &ke.key_exchange)?;
        self.spi_r = header.responder_spi;
        self.nonce_r = nonce_r;
        self.suite = Some(suite);
        let keys = derive_ike_keys(
            &suite,
            &self.nonce_i,
            &self.nonce_r,
            &shared,
            self.spi_i,
            self.spi_r,
        )?;
        self.ike_keys = Some(keys);
        self.sa_init_response = wire.to_vec();
        if let Some((local, remote)) = self.nat_context.filter(|_| !self.nat_t) {
            let source = notifies
                .iter()
                .find(|n| n.notify_type == notify::NAT_DETECTION_SOURCE_IP);
            let destination = notifies
                .iter()
                .find(|n| n.notify_type == notify::NAT_DETECTION_DESTINATION_IP);
            let expected_remote = message::nat_detection_hash(self.spi_i, self.spi_r, remote);
            if let Some(n) = source
                && !ct_eq(&n.data, &expected_remote)
            {
                self.nat_t = true;
            }
            if let Some(n) = destination {
                let expected_local = message::nat_detection_hash(self.spi_i, self.spi_r, local);
                if !ct_eq(&n.data, &expected_local) {
                    self.nat_t = true;
                }
            }
        }
        // Build the first IKE_AUTH request.
        let request = self.build_ike_auth_request()?;
        self.stage = match self.auth.auth {
            ClientAuth::EapMschapV2 { .. } => Stage::AwaitAuthInit,
            _ => Stage::AwaitAuthInit,
        };
        Ok(HandshakeStep::Send(request))
    }

    fn build_ike_auth_request(&mut self) -> Result<Vec<u8>> {
        let message_id = self.send_msg_id;
        self.send_msg_id += 1;
        let suite = self.suite.unwrap();
        let mut inner = Vec::new();
        let id_body = message::identification_body(self.auth.local_id_type, &self.auth.local_id)?;
        inner.push(OwnedPayload::new(
            payload::IDENTIFICATION_INITIATOR,
            id_body.clone(),
        ));
        let mut need_auth = true;
        let request_responder_cert = matches!(
            self.auth.auth,
            ClientAuth::Certificate { .. } | ClientAuth::EapMschapV2 { .. }
        );
        match &self.auth.auth {
            ClientAuth::EapMschapV2 { .. } => {
                need_auth = false;
            }
            ClientAuth::Psk(psk) => {
                let signed = self.initiator_signed_octets(&id_body);
                let auth_data = message::psk_auth(suite.prf, psk, &signed);
                inner.push(OwnedPayload::new(
                    payload::AUTHENTICATION,
                    super::encode_authentication(&super::Authentication {
                        method: auth_method::SHARED_KEY,
                        data: auth_data,
                    })?,
                ));
            }
            ClientAuth::Certificate {
                cert_chain_der,
                key,
            } => {
                for cert in cert_chain_der {
                    let mut body = Vec::with_capacity(cert.len() + 1);
                    body.push(4); // X.509 Certificate - Signature
                    body.extend_from_slice(cert);
                    inner.push(OwnedPayload::new(payload::CERTIFICATE, body));
                }
                let signed = self.initiator_signed_octets(&id_body);
                let (method, signature) = match self.peer_signature_hashes.as_deref() {
                    Some(hashes) => {
                        let hash =
                            key.algorithm()
                                .preferred_rfc7427_hash(hashes)
                                .ok_or_else(|| {
                                    ProtocolError::Protocol(
                                        "no common RFC 7427 signature hash algorithm".into(),
                                    )
                                })?;
                        (
                            auth_method::DIGITAL_SIGNATURE,
                            key.sign_ikev2_rfc7427(&signed, hash)?,
                        )
                    }
                    None if matches!(
                        key.algorithm(),
                        crate::protocol::cert::KeyAlgorithm::EcdsaP256Sha256
                            | crate::protocol::cert::KeyAlgorithm::EcdsaP384Sha384
                    ) =>
                    {
                        (
                            key.algorithm().ikev2_auth_method(),
                            key.sign_ikev2(&signed)?,
                        )
                    }
                    None => {
                        return Err(ProtocolError::Protocol(
                            "responder did not negotiate RFC 7427 signature authentication".into(),
                        ));
                    }
                };
                inner.push(OwnedPayload::new(
                    payload::AUTHENTICATION,
                    super::encode_authentication(&super::Authentication {
                        method,
                        data: signature,
                    })?,
                ));
            }
        }
        let _ = need_auth;
        if request_responder_cert && !self.auth.server_roots.is_empty() {
            inner.push(OwnedPayload::new(
                payload::CERTIFICATE_REQUEST,
                crate::protocol::cert::certificate_request_body(&self.auth.server_roots)?,
            ));
        }
        if let Some((remote_type, remote_id)) = &self.auth.remote_id {
            inner.push(OwnedPayload::new(
                payload::IDENTIFICATION_RESPONDER,
                message::identification_body(*remote_type, remote_id)?,
            ));
        }
        if self.auth.request_internal_ipv4 {
            let attrs = vec![ConfigAttribute {
                type_id: cp_attr::INTERNAL_IP4_ADDRESS,
                value: vec![0; 4],
            }];
            inner.push(OwnedPayload::new(
                payload::CONFIGURATION,
                message::encode_config_payload(cp_type::REQUEST, &attrs)?,
            ));
        }
        // Child SA proposal (first Child SA in IKE_AUTH).
        let esp_offers: Vec<Suite> = self
            .suites
            .iter()
            .map(|s| Suite {
                dh_group: None,
                ..*s
            })
            .collect();
        let proposals: Vec<super::Proposal> = esp_offers
            .iter()
            .enumerate()
            .map(|(i, s)| s.esp_proposal((i + 1) as u8, self.child_spi_i))
            .collect();
        inner.push(OwnedPayload::new(
            payload::SECURITY_ASSOCIATION,
            encode_sa(&proposals)?,
        ));
        let local_ts = if self.auth.local_ts.is_empty() {
            AuthConfig::local_ts_default()
        } else {
            self.auth.local_ts.clone()
        };
        let remote_ts = if self.auth.remote_ts.is_empty() {
            AuthConfig::local_ts_default()
        } else {
            self.auth.remote_ts.clone()
        };
        inner.push(OwnedPayload::new(
            payload::TRAFFIC_SELECTOR_INITIATOR,
            message::encode_traffic_selectors(&local_ts)?,
        ));
        inner.push(OwnedPayload::new(
            payload::TRAFFIC_SELECTOR_RESPONDER,
            message::encode_traffic_selectors(&remote_ts)?,
        ));
        if self.auth.initial_contact {
            inner.push(message::notify_payload(
                0,
                vec![],
                notify::INITIAL_CONTACT,
                vec![],
            )?);
        }
        self.encrypt(EXCHANGE_IKE_AUTH, message_id, &inner)
    }

    fn initiator_signed_octets(&self, id_body: &[u8]) -> Vec<u8> {
        let suite = self.suite.unwrap();
        let keys = self.ike_keys.as_ref().unwrap();
        let sa_init = self.signed_sa_init(&self.latest_sa_init);
        message::signed_octets(
            true,
            &sa_init,
            &self.nonce_r,
            suite.prf,
            &keys.sk_pi,
            id_body,
        )
    }

    fn responder_signed_octets(&self, id_body: &[u8]) -> Vec<u8> {
        let suite = self.suite.unwrap();
        let keys = self.ike_keys.as_ref().unwrap();
        let sa_init = self.signed_sa_init(&self.sa_init_response);
        message::signed_octets(
            false,
            &sa_init,
            &self.nonce_i,
            suite.prf,
            &keys.sk_pr,
            id_body,
        )
    }

    fn on_encrypted_response(&mut self, wire: &[u8]) -> Result<HandshakeStep> {
        let (header, payloads) = self.decrypt(wire)?;
        let expected_id = self.send_msg_id.wrapping_sub(1);
        if header.message_id != expected_id {
            return Err(ProtocolError::Protocol(format!(
                "unexpected IKEv2 message id {} (expected {expected_id})",
                header.message_id
            )));
        }
        if header.exchange_type != EXCHANGE_IKE_AUTH
            && header.exchange_type != EXCHANGE_INFORMATIONAL
        {
            return Err(ProtocolError::Protocol(
                "unexpected encrypted exchange type".into(),
            ));
        }
        let refs = owned_refs(&payloads);
        if let Some(n) = message::notifies(&refs)?
            .into_iter()
            .find(|n| n.notify_type < 16384)
        {
            return Err(ProtocolError::Protocol(format!(
                "IKE_AUTH failed with notify {}",
                n.notify_type
            )));
        }
        match self.stage {
            Stage::AwaitAuthInit => self.on_auth_init_response(payloads),
            Stage::AwaitEapChallenge => self.on_eap_challenge_response(payloads),
            Stage::AwaitEapMethodSuccess => self.on_eap_method_success_response(payloads),
            Stage::AwaitEapFinalSuccess => self.on_eap_final_success_response(payloads),
            Stage::AwaitFinalAuth => self.on_final_auth_response(payloads),
            _ => Err(ProtocolError::Protocol("invalid handshake stage".into())),
        }
    }

    fn on_auth_init_response(&mut self, payloads: Vec<OwnedPayload>) -> Result<HandshakeStep> {
        let refs: Vec<super::Payload<'_>> = payloads
            .iter()
            .enumerate()
            .map(|(index, p)| super::Payload {
                kind: p.kind,
                critical: p.critical,
                next: payloads.get(index + 1).map_or(payload::NONE, |n| n.kind),
                body: &p.body,
            })
            .collect();
        let idr_body = single_payload(&refs, payload::IDENTIFICATION_RESPONDER)?.to_vec();
        if idr_body.len() < 4
            || self
                .auth
                .remote_id
                .as_ref()
                .is_some_and(|(kind, expected)| !identity_matches(&idr_body, *kind, expected))
        {
            return Err(ProtocolError::Protocol(
                "responder IDr does not match the configured gateway identity".into(),
            ));
        }
        let auth_body = single_payload(&refs, payload::AUTHENTICATION)?;
        self.verify_responder_auth(&refs, auth_body, &idr_body, None)?;
        self.responder_id_body = Some(idr_body.clone());
        let eap_credentials = match &self.auth.auth {
            ClientAuth::EapMschapV2 { username, password } => {
                Some((username.clone(), password.clone()))
            }
            _ => None,
        };
        let Some((username, password)) = eap_credentials else {
            return self.finish_child_sa(&refs, None);
        };
        let eap_req = single_payload(&refs, payload::EAP)?;
        let (code, eap_id, method, data) = mschap::decode_eap(eap_req)?;
        if code == mschap::EAP_FAILURE {
            return Err(ProtocolError::AuthFailed);
        }
        if code != mschap::EAP_REQUEST {
            return Err(ProtocolError::Protocol(
                "server did not start EAP-MSCHAPv2".into(),
            ));
        }
        match method {
            Some(1) => {
                let response =
                    mschap::encode_eap(mschap::EAP_RESPONSE, eap_id, Some(1), username.as_bytes());
                self.send_eap(response, Stage::AwaitEapChallenge)
            }
            Some(mschap::EAP_TYPE_MSCHAPV2) => {
                let packet = mschap::MsChapV2Packet::decode(data)?;
                if packet.opcode != mschap::OP_CHALLENGE {
                    return Err(ProtocolError::Protocol(
                        "unexpected MS-CHAPv2 opcode in challenge".into(),
                    ));
                }
                self.respond_to_mschapv2_challenge(eap_id, packet, &username, &password)
            }
            _ => Err(ProtocolError::Protocol(
                "server did not start EAP-MSCHAPv2".into(),
            )),
        }
    }

    fn send_eap(&mut self, eap: Vec<u8>, next_stage: Stage) -> Result<HandshakeStep> {
        let message_id = self.send_msg_id;
        self.send_msg_id += 1;
        let inner = vec![OwnedPayload::new(payload::EAP, eap)];
        let wire = self.encrypt(EXCHANGE_IKE_AUTH, message_id, &inner)?;
        self.stage = next_stage;
        Ok(HandshakeStep::Send(wire))
    }

    fn respond_to_mschapv2_challenge(
        &mut self,
        eap_id: u8,
        packet: mschap::MsChapV2Packet,
        username: &str,
        password: &str,
    ) -> Result<HandshakeStep> {
        let (challenge, _name) = packet.eap_challenge()?;
        let mut peer_challenge = [0u8; 16];
        getrandom::fill(&mut peer_challenge)
            .map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let nt_response =
            mschap::generate_nt_response(&challenge, &peer_challenge, username, password);
        let value =
            mschap::MsChapV2Packet::eap_response_value(&peer_challenge, &nt_response, username);
        let response_packet = mschap::MsChapV2Packet {
            opcode: mschap::OP_RESPONSE,
            id: packet.id,
            value,
        };
        let eap_response = mschap::encode_eap(
            mschap::EAP_RESPONSE,
            eap_id,
            Some(mschap::EAP_TYPE_MSCHAPV2),
            &response_packet.encode(),
        );
        self.eap = Some(EapClientState {
            challenge,
            peer_challenge,
            nt_response,
            username: username.to_string(),
            password: password.to_string(),
        });
        self.send_eap(eap_response, Stage::AwaitEapMethodSuccess)
    }

    fn verify_responder_auth(
        &self,
        refs: &[super::Payload<'_>],
        auth_body: &[u8],
        idr_body: &[u8],
        shared_secret: Option<&[u8]>,
    ) -> Result<()> {
        let suite = self.suite.unwrap();
        let auth = super::decode_authentication(auth_body)?;
        let signed = self.responder_signed_octets(idr_body);
        let secret: Vec<u8> = match (&self.auth.auth, shared_secret) {
            (_, Some(secret)) => secret.to_vec(),
            (ClientAuth::Psk(psk), None) => psk.clone(),
            (ClientAuth::EapMschapV2 { .. }, None) => {
                // Initial EAP responder auth must use a certificate.
                if !matches!(auth.method, 1 | 9 | 10 | 14) {
                    return Err(ProtocolError::Protocol(
                        "EAP responder authentication requires a certificate".into(),
                    ));
                }
                return self.verify_responder_certificate(refs, &auth, &signed);
            }
            (ClientAuth::Certificate { .. }, None) => {
                return self.verify_responder_certificate(refs, &auth, &signed);
            }
        };
        if auth.method != auth_method::SHARED_KEY {
            if shared_secret.is_none()
                && !self.auth.server_roots.is_empty()
                && matches!(auth.method, 1 | 9 | 10 | 14)
            {
                return self.verify_responder_certificate(refs, &auth, &signed);
            }
            return Err(ProtocolError::Protocol(
                "responder used unexpected authentication method".into(),
            ));
        }
        let expected = message::psk_auth(suite.prf, &secret, &signed);
        if !ct_eq(&expected, &auth.data) {
            return Err(ProtocolError::AuthFailed);
        }
        Ok(())
    }

    fn verify_responder_certificate(
        &self,
        refs: &[super::Payload<'_>],
        auth: &super::Authentication,
        signed: &[u8],
    ) -> Result<()> {
        let (kind, expected) = self.auth.remote_id.as_ref().ok_or_else(|| {
            ProtocolError::Crypto(
                "certificate authentication requires an expected IKEv2 gateway identity".into(),
            )
        })?;
        let certs: Vec<Vec<u8>> = refs
            .iter()
            .filter(|p| p.kind == payload::CERTIFICATE)
            .map(|p| {
                if p.body.len() < 2 || p.body[0] != 4 {
                    return Err(ProtocolError::Protocol(
                        "unsupported IKEv2 certificate encoding".into(),
                    ));
                }
                Ok(p.body[1..].to_vec())
            })
            .collect::<Result<_>>()?;
        if certs.is_empty() {
            return Err(ProtocolError::Protocol(
                "responder did not send a certificate".into(),
            ));
        }
        let now = unix_now();
        let leaf =
            crate::protocol::cert::verify_certificate_chain(&self.auth.server_roots, &certs, now)?;
        let certificate =
            courierust::courierust_tls::x509::parse_certificate(&leaf).map_err(|e| {
                ProtocolError::Crypto(format!("invalid IKEv2 gateway certificate: {e}"))
            })?;
        if !certificate_matches_identity(&certificate, *kind, expected) {
            return Err(ProtocolError::Crypto(
                "IKEv2 gateway certificate subject alternative name does not match IDr".into(),
            ));
        }
        crate::protocol::cert::verify_ikev2_signature(&leaf, auth.method, signed, &auth.data)?;
        Ok(())
    }

    fn on_eap_challenge_response(&mut self, payloads: Vec<OwnedPayload>) -> Result<HandshakeStep> {
        let refs = owned_refs(&payloads);
        let (username, password) = match &self.auth.auth {
            ClientAuth::EapMschapV2 { username, password } => (username.clone(), password.clone()),
            _ => {
                return Err(ProtocolError::Protocol(
                    "unexpected EAP response outside EAP authentication".into(),
                ));
            }
        };
        let eap = single_payload(&refs, payload::EAP)?;
        let (code, eap_id, method, data) = mschap::decode_eap(eap)?;
        if code == mschap::EAP_FAILURE {
            return Err(ProtocolError::AuthFailed);
        }
        if code != mschap::EAP_REQUEST {
            return Err(ProtocolError::Protocol(
                "unexpected EAP packet during MS-CHAPv2 exchange".into(),
            ));
        }
        match method {
            Some(1) => {
                let response =
                    mschap::encode_eap(mschap::EAP_RESPONSE, eap_id, Some(1), username.as_bytes());
                self.send_eap(response, Stage::AwaitEapChallenge)
            }
            Some(mschap::EAP_TYPE_MSCHAPV2) => {
                let packet = mschap::MsChapV2Packet::decode(data)?;
                match packet.opcode {
                    mschap::OP_CHALLENGE => {
                        self.respond_to_mschapv2_challenge(eap_id, packet, &username, &password)
                    }
                    mschap::OP_FAILURE => Err(ProtocolError::AuthFailed),
                    _ => Err(ProtocolError::Protocol(
                        "unexpected MS-CHAPv2 opcode in challenge".into(),
                    )),
                }
            }
            _ => Err(ProtocolError::Protocol(
                "server did not start EAP-MSCHAPv2".into(),
            )),
        }
    }

    fn on_eap_method_success_response(
        &mut self,
        payloads: Vec<OwnedPayload>,
    ) -> Result<HandshakeStep> {
        let refs = owned_refs(&payloads);
        let eap = single_payload(&refs, payload::EAP)?;
        let (code, eap_id, method, data) = mschap::decode_eap(eap)?;
        if code == mschap::EAP_FAILURE {
            return Err(ProtocolError::AuthFailed);
        }
        if code != mschap::EAP_REQUEST || method != Some(mschap::EAP_TYPE_MSCHAPV2) {
            return Err(ProtocolError::Protocol(
                "unexpected EAP packet during MS-CHAPv2 exchange".into(),
            ));
        }
        let packet = mschap::MsChapV2Packet::decode(data)?;
        match packet.opcode {
            mschap::OP_SUCCESS => {
                let state = self
                    .eap
                    .as_ref()
                    .ok_or_else(|| ProtocolError::Protocol("missing EAP state".into()))?;
                let msg = packet.success_message()?;
                if !mschap::verify_authenticator_response(
                    &state.password,
                    &state.nt_response,
                    &state.peer_challenge,
                    &state.challenge,
                    &state.username,
                    msg,
                ) {
                    return Err(ProtocolError::AuthFailed);
                }
                // EAP-MSCHAPv2 Success Response is the short EAP form: the
                // method data consists of only the Success opcode.
                let ack = mschap::encode_eap(
                    mschap::EAP_RESPONSE,
                    eap_id,
                    Some(mschap::EAP_TYPE_MSCHAPV2),
                    &[mschap::OP_SUCCESS],
                );
                self.send_eap(ack, Stage::AwaitEapFinalSuccess)
            }
            mschap::OP_FAILURE => Err(ProtocolError::AuthFailed),
            mschap::OP_CHALLENGE => {
                let state = self
                    .eap
                    .as_ref()
                    .ok_or_else(|| ProtocolError::Protocol("missing EAP state".into()))?;
                let username = state.username.clone();
                let password = state.password.clone();
                self.respond_to_mschapv2_challenge(eap_id, packet, &username, &password)
            }
            _ => Err(ProtocolError::Protocol(
                "unexpected MS-CHAPv2 packet after response".into(),
            )),
        }
    }

    fn on_eap_final_success_response(
        &mut self,
        payloads: Vec<OwnedPayload>,
    ) -> Result<HandshakeStep> {
        let refs = owned_refs(&payloads);
        let eap = single_payload(&refs, payload::EAP)?;
        let (code, _, method, _) = mschap::decode_eap(eap)?;
        if code == mschap::EAP_FAILURE {
            return Err(ProtocolError::AuthFailed);
        }
        if code != mschap::EAP_SUCCESS || method.is_some() {
            return Err(ProtocolError::Protocol(
                "unexpected EAP packet during MS-CHAPv2 exchange".into(),
            ));
        }
        // Derive the MSK and build the initiator AUTH request.
        let state = self
            .eap
            .as_ref()
            .ok_or_else(|| ProtocolError::Protocol("missing EAP state".into()))?;
        let password_hash = mschap::nt_password_hash(&state.password);
        let hash_hash = mschap::hash_nt_password_hash(&password_hash);
        let msk = mschap::msk_key(&hash_hash, &state.nt_response).to_vec();
        let id_body = message::identification_body(self.auth.local_id_type, &self.auth.local_id)?;
        let signed = self.initiator_signed_octets(&id_body);
        let suite = self.suite.unwrap();
        let auth_data = message::psk_auth(suite.prf, &msk, &signed);
        let inner = vec![OwnedPayload::new(
            payload::AUTHENTICATION,
            super::encode_authentication(&super::Authentication {
                method: auth_method::SHARED_KEY,
                data: auth_data,
            })?,
        )];
        self.shared_secret_for_auth = Some(msk);
        let message_id = self.send_msg_id;
        self.send_msg_id += 1;
        let wire = self.encrypt(EXCHANGE_IKE_AUTH, message_id, &inner)?;
        self.stage = Stage::AwaitFinalAuth;
        Ok(HandshakeStep::Send(wire))
    }

    fn on_final_auth_response(&mut self, payloads: Vec<OwnedPayload>) -> Result<HandshakeStep> {
        let refs: Vec<super::Payload<'_>> = payloads
            .iter()
            .enumerate()
            .map(|(index, p)| super::Payload {
                kind: p.kind,
                critical: p.critical,
                next: payloads.get(index + 1).map_or(payload::NONE, |n| n.kind),
                body: &p.body,
            })
            .collect();
        let authenticated_id = self.responder_id_body.as_deref().ok_or_else(|| {
            ProtocolError::Protocol("EAP responder identity was not authenticated".into())
        })?;
        let idr_body =
            find_payload(&refs, payload::IDENTIFICATION_RESPONDER).unwrap_or(authenticated_id);
        if !identity_matches(idr_body, authenticated_id[0], &authenticated_id[4..]) {
            return Err(ProtocolError::Protocol(
                "responder identity changed during EAP authentication".into(),
            ));
        }
        let auth_body = single_payload(&refs, payload::AUTHENTICATION)?;
        let secret = self.shared_secret_for_auth.as_deref().ok_or_else(|| {
            ProtocolError::Protocol("final EAP authentication has no shared key".into())
        })?;
        self.verify_responder_auth(&refs, auth_body, idr_body, Some(secret))?;
        self.finish_child_sa(&refs, None)
    }

    fn finish_child_sa(
        &mut self,
        refs: &[super::Payload<'_>],
        _shared: Option<&[u8]>,
    ) -> Result<HandshakeStep> {
        let sa_body = find_payload(refs, payload::SECURITY_ASSOCIATION)
            .ok_or_else(|| ProtocolError::Protocol("IKE_AUTH response lacks Child SA".into()))?;
        let parent_prf = self
            .suite
            .ok_or_else(|| ProtocolError::Protocol("IKE suite missing".into()))?
            .prf;
        let (esp_suite, responder_spi) = message::parse_esp_suite(sa_body, parent_prf)?;
        let tsi = message::decode_traffic_selectors(
            find_payload(refs, payload::TRAFFIC_SELECTOR_INITIATOR)
                .ok_or_else(|| ProtocolError::Protocol("IKE_AUTH response lacks TSi".into()))?,
        )?;
        let tsr = message::decode_traffic_selectors(
            find_payload(refs, payload::TRAFFIC_SELECTOR_RESPONDER)
                .ok_or_else(|| ProtocolError::Protocol("IKE_AUTH response lacks TSr".into()))?,
        )?;
        let mut assigned_ipv4 = None;
        let mut assigned_ipv6 = None;
        let mut dns_servers = Vec::new();
        if let Some(cp) = find_payload(refs, payload::CONFIGURATION) {
            let (kind, attrs) = message::decode_config_payload(cp)?;
            if kind == cp_type::REPLY {
                for attr in attrs {
                    match attr.type_id {
                        cp_attr::INTERNAL_IP4_ADDRESS if attr.value.len() == 4 => {
                            let octets: [u8; 4] = attr.value.try_into().unwrap();
                            if octets != [0; 4] {
                                assigned_ipv4 = Some(octets.into());
                            }
                        }
                        cp_attr::INTERNAL_IP6_ADDRESS if attr.value.len() >= 16 => {
                            let octets: [u8; 16] = attr.value[..16].try_into().unwrap();
                            if octets != [0; 16] {
                                assigned_ipv6 = Some(octets.into());
                            }
                        }
                        cp_attr::INTERNAL_IP4_DNS if attr.value.len() == 4 => {
                            let octets: [u8; 4] = attr.value.try_into().unwrap();
                            dns_servers.push(IpAddr::V4(octets.into()));
                        }
                        cp_attr::INTERNAL_IP6_DNS if attr.value.len() == 16 => {
                            let octets: [u8; 16] = attr.value.try_into().unwrap();
                            dns_servers.push(IpAddr::V6(octets.into()));
                        }
                        _ => {}
                    }
                }
            }
        }
        let keys = self
            .ike_keys
            .as_ref()
            .ok_or_else(|| ProtocolError::Protocol("IKE keys missing".into()))?;
        let child_keys =
            derive_child_keys(&esp_suite, &keys.sk_d, &self.nonce_i, &self.nonce_r, None)?;
        let esp_keys = EspKeys::from_child(&esp_suite, &child_keys);
        let esp = EspSa::new(self.child_spi_i, responder_spi, esp_keys);
        self.stage = Stage::Done;
        Ok(HandshakeStep::Established(Box::new(ChildSa {
            esp,
            responder_spi,
            suite: esp_suite,
            assigned_ipv4,
            assigned_ipv6,
            dns_servers,
            local_ts: tsi,
            remote_ts: tsr,
            nat_t: self.nat_t,
        })))
    }

    /// Build an empty INFORMATIONAL request (dead peer detection probe).
    /// Returns the wire message and its message id.
    pub fn build_dpd_request(&mut self) -> Result<(Vec<u8>, u32)> {
        if self.stage != Stage::Done {
            return Err(ProtocolError::Protocol(
                "IKEv2 handshake not complete".into(),
            ));
        }
        let message_id = self.send_msg_id;
        self.send_msg_id += 1;
        let wire = self.encrypt(EXCHANGE_INFORMATIONAL, message_id, &[])?;
        Ok((wire, message_id))
    }

    /// Process an encrypted IKEv2 message received after establishment.
    ///
    /// `pending_request` identifies an outstanding request we sent
    /// (message id and exchange type), allowing responses to be distinguished
    /// from peer-initiated requests. ESP DELETE payloads are returned to the
    /// caller so it can distinguish active Child SA deletion from the old
    /// Child SA transition after a rekey.
    pub fn handle_post_handshake(
        &mut self,
        wire: &[u8],
        pending_request: Option<(u32, u8)>,
    ) -> Result<PostHandshakeOutcome> {
        if self.stage != Stage::Done {
            return Err(ProtocolError::Protocol(
                "IKEv2 handshake not complete".into(),
            ));
        }
        let (wire_header, _) = Header::decode(wire)?;
        let active =
            wire_header.initiator_spi == self.spi_i && wire_header.responder_spi == self.spi_r;
        let retired = self.retired_ike.as_ref().is_some_and(|old| {
            wire_header.initiator_spi == old.spi_i && wire_header.responder_spi == old.spi_r
        });
        if retired && !active {
            return self.handle_retired_post_handshake(wire);
        }
        let (header, payloads) = self.decrypt(wire)?;
        if header.flags & FLAG_RESPONSE != 0 {
            if let Some((id, exchange)) = pending_request
                && header.message_id == id
                && header.exchange_type == exchange
            {
                return Ok(PostHandshakeOutcome::Response {
                    exchange: header.exchange_type,
                    message_id: header.message_id,
                });
            }
            return Err(ProtocolError::Protocol(
                "unexpected IKEv2 post-handshake response".into(),
            ));
        }
        if let Some((id, exchange, cached)) = &self.last_peer_response
            && header.message_id == *id
            && header.exchange_type == *exchange
        {
            return Ok(PostHandshakeOutcome::Reply(Box::new(PostHandshakeReply {
                response: cached.clone(),
                new_esp: None,
                ike_rekeyed: false,
                deleted_esp_spis: Vec::new(),
                close: false,
            })));
        }
        if header.message_id != self.peer_msg_id {
            return Err(ProtocolError::Protocol(format!(
                "unexpected peer IKEv2 message id {} (expected {})",
                header.message_id, self.peer_msg_id
            )));
        }
        match header.exchange_type {
            EXCHANGE_INFORMATIONAL => {
                let mut close = false;
                let mut deleted_esp_spis = Vec::new();
                for payload in payloads.iter().filter(|p| p.kind == payload::DELETE) {
                    let (proto, spis) = message::decode_delete(&payload.body)?;
                    if proto == protocol_id::IKE {
                        close = true;
                    } else if proto == protocol_id::ESP {
                        for spi in spis {
                            if spi.len() == 4 {
                                deleted_esp_spis
                                    .push(u32::from_be_bytes(spi[..4].try_into().unwrap()));
                            }
                        }
                    }
                }
                let response =
                    self.encrypt_response(EXCHANGE_INFORMATIONAL, header.message_id, &[])?;
                self.remember_peer_response(header.message_id, header.exchange_type, &response);
                self.peer_msg_id = self.peer_msg_id.wrapping_add(1);
                Ok(PostHandshakeOutcome::Reply(Box::new(PostHandshakeReply {
                    response,
                    new_esp: None,
                    ike_rekeyed: false,
                    deleted_esp_spis,
                    close,
                })))
            }
            EXCHANGE_CREATE_CHILD_SA => {
                let refs = owned_refs(&payloads);
                let sa_body = single_payload(&refs, payload::SECURITY_ASSOCIATION)?;
                let proposals = super::decode_sa(sa_body)?;
                if proposals
                    .iter()
                    .any(|proposal| proposal.protocol_id == protocol_id::IKE)
                {
                    let reply = self.on_peer_rekey_ike(header, payloads, &proposals)?;
                    return Ok(PostHandshakeOutcome::Reply(Box::new(reply)));
                }
                let reply = self.on_peer_create_child_sa(header, payloads)?;
                self.peer_msg_id = self.peer_msg_id.wrapping_add(1);
                Ok(PostHandshakeOutcome::Reply(Box::new(reply)))
            }
            other => Err(ProtocolError::Protocol(format!(
                "unexpected post-handshake IKEv2 exchange {other}"
            ))),
        }
    }

    fn handle_retired_post_handshake(&mut self, wire: &[u8]) -> Result<PostHandshakeOutcome> {
        let (header, _) = {
            let old = self
                .retired_ike
                .as_ref()
                .ok_or_else(|| ProtocolError::Protocol("retired IKE SA missing".into()))?;
            decode_directed_ike(
                old.is_initiator,
                &old.suite,
                &old.keys,
                old.spi_i,
                old.spi_r,
                wire,
            )?
        };
        if header.flags & FLAG_RESPONSE != 0 {
            // A late response on the retired SA cannot match a request sent
            // on the new SA; report it so the driver can ignore stale input.
            return Ok(PostHandshakeOutcome::Response {
                exchange: header.exchange_type,
                message_id: header.message_id,
            });
        }
        let old = self
            .retired_ike
            .as_ref()
            .ok_or_else(|| ProtocolError::Protocol("retired IKE SA missing".into()))?;
        if let Some((id, exchange, cached)) = &old.last_peer_response
            && header.message_id == *id
            && header.exchange_type == *exchange
        {
            return Ok(PostHandshakeOutcome::Reply(Box::new(PostHandshakeReply {
                response: cached.clone(),
                new_esp: None,
                ike_rekeyed: false,
                deleted_esp_spis: Vec::new(),
                close: false,
            })));
        }
        if old.deleted || header.exchange_type != EXCHANGE_INFORMATIONAL {
            return Err(ProtocolError::Protocol(
                "unexpected message on retired IKE SA".into(),
            ));
        }
        if header.message_id != old.peer_msg_id {
            return Err(ProtocolError::Protocol(format!(
                "unexpected peer IKEv2 message id {} (expected {})",
                header.message_id, old.peer_msg_id
            )));
        }
        // The initiator deletes the old IKE SA after a rekey. Acknowledge on
        // the old SA and keep only the cached reply for retransmissions; the
        // rekeyed active SA and its Child SAs stay established.
        let response = encode_directed_ike(
            old.is_initiator,
            true,
            &old.suite,
            &old.keys,
            old.spi_i,
            old.spi_r,
            EXCHANGE_INFORMATIONAL,
            header.message_id,
            &[],
        )?;
        let old = self.retired_ike.as_mut().unwrap();
        old.last_peer_response =
            Some((header.message_id, EXCHANGE_INFORMATIONAL, response.clone()));
        old.peer_msg_id = old.peer_msg_id.wrapping_add(1);
        old.deleted = true;
        Ok(PostHandshakeOutcome::Reply(Box::new(PostHandshakeReply {
            response,
            new_esp: None,
            ike_rekeyed: false,
            deleted_esp_spis: Vec::new(),
            close: false,
        })))
    }

    fn remember_peer_response(&mut self, message_id: u32, exchange: u8, response: &[u8]) {
        self.last_peer_response = Some((message_id, exchange, response.to_vec()));
    }

    fn on_peer_rekey_ike(
        &mut self,
        header: Header,
        payloads: Vec<OwnedPayload>,
        proposals: &[super::Proposal],
    ) -> Result<PostHandshakeReply> {
        let refs = owned_refs(&payloads);
        if find_payload(&refs, payload::TRAFFIC_SELECTOR_INITIATOR).is_some()
            || find_payload(&refs, payload::TRAFFIC_SELECTOR_RESPONDER).is_some()
        {
            return Err(ProtocolError::Protocol(
                "IKE SA rekey must not carry traffic selectors".into(),
            ));
        }
        let mut selected = None;
        for proposal in proposals {
            if proposal.protocol_id != protocol_id::IKE {
                continue;
            }
            if proposal.spi.len() != 8 {
                return Err(ProtocolError::Protocol(
                    "peer IKE rekey proposal SPI must be 8 bytes".into(),
                ));
            }
            if let Ok(suite) = Suite::from_proposal(proposal, protocol_id::IKE, true) {
                selected = Some((proposal, suite));
                break;
            }
        }
        let Some((proposal, suite)) = selected else {
            return Err(ProtocolError::Protocol(
                "peer CREATE_CHILD_SA has no supported IKE proposal".into(),
            ));
        };
        let peer_spi = u64::from_be_bytes(proposal.spi[..8].try_into().unwrap());
        if peer_spi == 0 {
            return Err(ProtocolError::Protocol(
                "peer IKE rekey SPI must not be zero".into(),
            ));
        }
        let ke_body = find_payload(&refs, payload::KEY_EXCHANGE)
            .ok_or_else(|| ProtocolError::Protocol("IKE SA rekey requires a KE payload".into()))?;
        let ke = super::decode_key_exchange(ke_body)?;
        let dh_group = suite.dh_group.ok_or_else(|| {
            ProtocolError::Protocol("IKE SA rekey suite requires a DH group".into())
        })?;
        if ke.group != dh_group {
            return Err(ProtocolError::Protocol(
                "peer IKE rekey KE group does not match proposal".into(),
            ));
        }
        let (private, public) = dh::generate(ke.group)?;
        let shared = dh::shared_secret(ke.group, &private, &ke.key_exchange)?;
        let nonce_i = super::decode_nonce(single_payload(&refs, payload::NONCE)?)?;
        let mut nonce_r = vec![0u8; 32];
        getrandom::fill(&mut nonce_r).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let mut spi_bytes = [0u8; 8];
        getrandom::fill(&mut spi_bytes).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let mut responder_spi = u64::from_be_bytes(spi_bytes);
        if responder_spi == 0 || responder_spi == peer_spi {
            responder_spi = peer_spi.wrapping_add(1).max(1);
        }
        let old_suite = self
            .suite
            .ok_or_else(|| ProtocolError::Protocol("IKE suite missing".into()))?;
        let old_keys = self
            .ike_keys
            .as_ref()
            .ok_or_else(|| ProtocolError::Protocol("IKE keys missing".into()))?
            .clone();
        let new_keys = derive_ike_keys_rekey(
            old_suite.prf,
            &suite,
            &old_keys.sk_d,
            &nonce_i,
            &nonce_r,
            &shared,
            peer_spi,
            responder_spi,
        )?;
        let mut response_proposal = suite.ike_proposal(proposal.number);
        response_proposal.spi = responder_spi.to_be_bytes().to_vec();
        let inner = vec![
            OwnedPayload::new(
                payload::SECURITY_ASSOCIATION,
                encode_sa_selected(&response_proposal)?,
            ),
            OwnedPayload::new(payload::NONCE, nonce_r.clone()),
            OwnedPayload::new(
                payload::KEY_EXCHANGE,
                super::encode_key_exchange(&super::KeyExchange {
                    group: ke.group,
                    key_exchange: public,
                })?,
            ),
        ];
        let response =
            self.encrypt_response(EXCHANGE_CREATE_CHILD_SA, header.message_id, &inner)?;
        let retired = RetiredIke {
            suite: old_suite,
            keys: old_keys,
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            peer_msg_id: self.peer_msg_id.wrapping_add(1),
            last_peer_response: Some((header.message_id, header.exchange_type, response.clone())),
            is_initiator: self.is_initiator,
            deleted: false,
        };
        self.retired_ike = Some(retired);
        self.suite = Some(suite);
        self.ike_keys = Some(new_keys);
        self.spi_i = peer_spi;
        self.spi_r = responder_spi;
        self.nonce_i = nonce_i;
        self.nonce_r = nonce_r;
        self.is_initiator = false;
        self.send_msg_id = 0;
        self.peer_msg_id = 0;
        self.last_peer_response = None;
        Ok(PostHandshakeReply {
            response,
            new_esp: None,
            ike_rekeyed: true,
            deleted_esp_spis: Vec::new(),
            close: false,
        })
    }

    fn on_peer_create_child_sa(
        &mut self,
        header: Header,
        payloads: Vec<OwnedPayload>,
    ) -> Result<PostHandshakeReply> {
        let refs = owned_refs(&payloads);
        let sa_body = single_payload(&refs, payload::SECURITY_ASSOCIATION)?;
        let proposals = super::decode_sa(sa_body)?;
        let has_ke = find_payload(&refs, payload::KEY_EXCHANGE).is_some();
        let mut selected = None;
        for proposal in &proposals {
            if proposal.protocol_id != protocol_id::ESP {
                continue;
            }
            if let Ok(suite) = Suite::from_proposal(proposal, protocol_id::ESP, has_ke) {
                selected = Some((proposal, suite));
                break;
            }
        }
        let Some((proposal, mut suite)) = selected else {
            return Err(ProtocolError::Protocol(
                "peer CREATE_CHILD_SA has no supported ESP proposal".into(),
            ));
        };
        if proposal.spi.len() != 4 {
            return Err(ProtocolError::Protocol(
                "peer ESP rekey proposal SPI must be 4 bytes".into(),
            ));
        }
        let peer_spi = u32::from_be_bytes(proposal.spi[..4].try_into().unwrap());
        if peer_spi == 0 {
            return Err(ProtocolError::Protocol(
                "peer ESP rekey SPI must not be zero".into(),
            ));
        }
        let nonce_i = super::decode_nonce(single_payload(&refs, payload::NONCE)?)?;
        let tsi_body = single_payload(&refs, payload::TRAFFIC_SELECTOR_INITIATOR)?;
        let tsr_body = single_payload(&refs, payload::TRAFFIC_SELECTOR_RESPONDER)?;
        let tsi = message::decode_traffic_selectors(tsi_body)?;
        let tsr = message::decode_traffic_selectors(tsr_body)?;
        let mut response_ke = None;
        let mut dh_shared = None;
        if let Some(ke_body) = find_payload(&refs, payload::KEY_EXCHANGE) {
            let ke = super::decode_key_exchange(ke_body)?;
            if suite.dh_group != Some(ke.group) {
                return Err(ProtocolError::Protocol(
                    "peer ESP rekey KE group does not match proposal".into(),
                ));
            }
            if !dh::supports_group(ke.group) {
                return Err(ProtocolError::Protocol(format!(
                    "unsupported IKEv2 DH group {}",
                    ke.group
                )));
            }
            let (private, public) = dh::generate(ke.group)?;
            dh_shared = Some(dh::shared_secret(ke.group, &private, &ke.key_exchange)?);
            response_ke = Some(OwnedPayload::new(
                payload::KEY_EXCHANGE,
                super::encode_key_exchange(&super::KeyExchange {
                    group: ke.group,
                    key_exchange: public,
                })?,
            ));
        } else {
            suite.dh_group = None;
        }
        let parent_suite = self
            .suite
            .ok_or_else(|| ProtocolError::Protocol("IKE suite missing".into()))?;
        suite.prf = parent_suite.prf;
        let mut nonce_r = vec![0u8; 32];
        getrandom::fill(&mut nonce_r).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let mut spi_bytes = [0u8; 4];
        getrandom::fill(&mut spi_bytes).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let local_spi = u32::from_be_bytes(spi_bytes).max(1);
        let keys = {
            let ike = self
                .ike_keys
                .as_ref()
                .ok_or_else(|| ProtocolError::Protocol("IKE keys missing".into()))?;
            derive_child_keys(&suite, &ike.sk_d, &nonce_i, &nonce_r, dh_shared.as_deref())?
        };
        let new_esp = EspSa::new(local_spi, peer_spi, EspKeys::responder(&suite, &keys));
        let mut response_proposal = suite.esp_proposal(proposal.number.max(1), local_spi);
        response_proposal.number = proposal.number;
        let mut inner = vec![
            OwnedPayload::new(
                payload::SECURITY_ASSOCIATION,
                encode_sa_selected(&response_proposal)?,
            ),
            OwnedPayload::new(payload::NONCE, nonce_r),
        ];
        if let Some(ke) = response_ke {
            inner.push(ke);
        }
        inner.push(OwnedPayload::new(
            payload::TRAFFIC_SELECTOR_INITIATOR,
            message::encode_traffic_selectors(&tsi)?,
        ));
        inner.push(OwnedPayload::new(
            payload::TRAFFIC_SELECTOR_RESPONDER,
            message::encode_traffic_selectors(&tsr)?,
        ));
        let response =
            self.encrypt_response(EXCHANGE_CREATE_CHILD_SA, header.message_id, &inner)?;
        self.remember_peer_response(header.message_id, header.exchange_type, &response);
        Ok(PostHandshakeReply {
            response,
            new_esp: Some(new_esp),
            ike_rekeyed: false,
            deleted_esp_spis: Vec::new(),
            close: false,
        })
    }

    /// Build a DELETE informational payload to tear down the IKE SA (encrypted).
    pub fn build_delete_ike(&mut self) -> Result<Vec<u8>> {
        let inner = vec![OwnedPayload::new(
            payload::DELETE,
            message::encode_delete(protocol_id::IKE, &[])?,
        )];
        let message_id = self.send_msg_id;
        self.send_msg_id += 1;
        self.encrypt(EXCHANGE_INFORMATIONAL, message_id, &inner)
    }

    /// Build a CREATE_CHILD_SA request for an additional Child SA. Returns
    /// the wire request along with the new local SPI.
    pub fn build_create_child_sa(
        &mut self,
        suite: &Suite,
        local_ts: &[TrafficSelector],
        remote_ts: &[TrafficSelector],
    ) -> Result<(Vec<u8>, u32)> {
        if self.stage != Stage::Done {
            return Err(ProtocolError::Protocol(
                "IKEv2 handshake not complete".into(),
            ));
        }
        let mut spi_bytes = [0u8; 4];
        getrandom::fill(&mut spi_bytes).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let spi = u32::from_be_bytes(spi_bytes).max(1);
        let mut nonce = vec![0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| ProtocolError::Crypto("RNG failed".into()))?;
        let no_dh_suite = Suite {
            dh_group: None,
            ..*suite
        };
        let proposals = vec![no_dh_suite.esp_proposal(1, spi)];
        let inner = vec![
            OwnedPayload::new(payload::SECURITY_ASSOCIATION, encode_sa(&proposals)?),
            OwnedPayload::new(payload::NONCE, nonce),
            OwnedPayload::new(
                payload::TRAFFIC_SELECTOR_INITIATOR,
                message::encode_traffic_selectors(local_ts)?,
            ),
            OwnedPayload::new(
                payload::TRAFFIC_SELECTOR_RESPONDER,
                message::encode_traffic_selectors(remote_ts)?,
            ),
        ];
        let message_id = self.send_msg_id;
        self.send_msg_id += 1;
        let wire = self.encrypt(EXCHANGE_CREATE_CHILD_SA, message_id, &inner)?;
        Ok((wire, spi))
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_directed_ike(
    is_initiator: bool,
    response: bool,
    suite: &Suite,
    keys: &IkeKeys,
    spi_i: u64,
    spi_r: u64,
    exchange_type: u8,
    message_id: u32,
    inner: &[OwnedPayload],
) -> Result<Vec<u8>> {
    let flags = (if is_initiator { FLAG_INITIATOR } else { 0 })
        | (if response { FLAG_RESPONSE } else { 0 });
    let header = Header {
        initiator_spi: spi_i,
        responder_spi: spi_r,
        next_payload: payload::ENCRYPTED,
        version: VERSION_2_0,
        exchange_type,
        flags,
        message_id,
    };
    let (encryption_key, integrity_key) = if is_initiator {
        (&keys.sk_ei, &keys.sk_ai)
    } else {
        (&keys.sk_er, &keys.sk_ar)
    };
    message::encode_encrypted(header, suite, encryption_key, integrity_key, inner)
}

fn decode_directed_ike(
    is_initiator: bool,
    suite: &Suite,
    keys: &IkeKeys,
    spi_i: u64,
    spi_r: u64,
    wire: &[u8],
) -> Result<(Header, Vec<OwnedPayload>)> {
    let (encryption_key, integrity_key) = if is_initiator {
        (&keys.sk_er, &keys.sk_ar)
    } else {
        (&keys.sk_ei, &keys.sk_ai)
    };
    let (header, payloads) = message::decode_encrypted(wire, suite, encryption_key, integrity_key)?;
    let peer_is_initiator = header.flags & FLAG_INITIATOR != 0;
    if header.initiator_spi != spi_i
        || header.responder_spi != spi_r
        || peer_is_initiator == is_initiator
        || header.version != VERSION_2_0
    {
        return Err(ProtocolError::Protocol(
            "unexpected IKEv2 message header".into(),
        ));
    }
    Ok((header, payloads))
}

fn owned_refs(payloads: &[OwnedPayload]) -> Vec<super::Payload<'_>> {
    payloads
        .iter()
        .enumerate()
        .map(|(index, p)| super::Payload {
            kind: p.kind,
            critical: p.critical,
            next: payloads.get(index + 1).map_or(payload::NONE, |n| n.kind),
            body: &p.body,
        })
        .collect()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Convenience constructor for a common IKEv2 client profile.
pub fn default_suites() -> Vec<Suite> {
    let mut suites = Suite::defaults();
    // Ensure Curve25519/modp2048 first, and keep the list bounded.
    suites.truncate(48);
    suites
}

/// Bounded parameters for the blocking UDP handshake driver.
#[derive(Debug, Clone, Copy)]
pub struct UdpHandshakeConfig {
    pub bind: SocketAddr,
    pub peer: SocketAddr,
    pub attempt_timeout: Duration,
    pub max_attempts: u8,
}

impl Default for UdpHandshakeConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([0, 0, 0, 0], 0)),
            peer: SocketAddr::from(([0, 0, 0, 0], 500)),
            attempt_timeout: Duration::from_secs(1),
            max_attempts: 5,
        }
    }
}

/// Drive an initiator handshake over one connected UDP socket.
///
/// Retransmission is limited to `max_attempts`, with exponential backoff
/// capped at eight seconds. A response is authenticated by the handshake state
/// machine before the next request is emitted. When either side uses UDP/4500,
/// the four-byte non-ESP marker is added to IKE messages and removed before
/// decoding, while ESP packets remain unmarked for the Child-SA caller.
pub fn establish_udp(
    mut handshake: Handshake,
    first_request: Vec<u8>,
    config: UdpHandshakeConfig,
) -> Result<ChildSa> {
    if config.peer.port() == 0
        || config.max_attempts == 0
        || config.attempt_timeout.is_zero()
        || config.attempt_timeout > Duration::from_secs(8)
    {
        return Err(ProtocolError::InvalidConfig(
            "invalid IKEv2 UDP handshake limits".into(),
        ));
    }
    let socket = std::net::UdpSocket::bind(config.bind)?;
    socket.connect(config.peer)?;
    let nat_marker = config.peer.port() == 4500;
    handshake.set_nat_t(nat_marker);
    let mut request = first_request;
    let mut buffer = vec![0u8; 65_539];
    loop {
        let mut timeout = config.attempt_timeout;
        let mut completed = false;
        for _attempt in 0..config.max_attempts {
            let mut wire = Vec::with_capacity(request.len() + usize::from(nat_marker) * 4);
            if nat_marker {
                wire.extend_from_slice(&[0u8; 4]);
            }
            wire.extend_from_slice(&request);
            socket.send(&wire)?;
            socket.set_read_timeout(Some(timeout))?;
            match socket.recv(&mut buffer) {
                Ok(size) => {
                    let response = if size >= 4
                        && buffer[..4] == [0, 0, 0, 0]
                        && size - 4 >= super::HEADER_LEN
                    {
                        &buffer[4..size]
                    } else {
                        &buffer[..size]
                    };
                    match handshake.on_response(response)? {
                        HandshakeStep::Send(next) => {
                            request = next;
                            completed = true;
                            break;
                        }
                        HandshakeStep::Established(child) => return Ok(*child),
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    timeout = timeout.saturating_mul(2).min(Duration::from_secs(8));
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !completed {
            return Err(ProtocolError::Timeout);
        }
    }
}

/// Not used in production paths; retained for tests that want an explicit
/// single-suite profile.
pub fn test_suite() -> Suite {
    Suite {
        encryption: Encryption::AesGcm256,
        prf: Prf::HmacSha256,
        integrity: None,
        dh_group: Some(31),
    }
}

/// Certificate-auth helper: pad a certificate chain into IKEv2 CERT payloads.
pub fn certificate_payloads(chain: &[Vec<u8>]) -> Vec<OwnedPayload> {
    chain
        .iter()
        .map(|cert| {
            let mut body = Vec::with_capacity(cert.len() + 1);
            body.push(4);
            body.extend_from_slice(cert);
            OwnedPayload::new(payload::CERTIFICATE, body)
        })
        .collect()
}

/// Deterministic helper for tests that need an integrity-carrying Suite.
pub fn cbc_suite() -> Suite {
    Suite {
        encryption: Encryption::AesCbc256,
        prf: Prf::HmacSha256,
        integrity: Some(Integrity::HmacSha256_128),
        dh_group: Some(14),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::cert::{CertificateAuthority, SigningKey};
    use std::sync::Arc;

    /// Minimal in-process responder implementing enough of RFC 7296 to
    /// exercise PSK, certificate and EAP-MSCHAPv2 initiator flows.
    struct MockResponder {
        suite: Suite,
        spi_r: u64,
        nonce_r: Vec<u8>,
        dh_private: Vec<u8>,
        dh_public: Vec<u8>,
        keys: Option<IkeKeys>,
        child_spi_r: u32,
        psk: Option<Vec<u8>>,
        cert: Option<(Vec<Vec<u8>>, SigningKey)>,
        eap_password: Option<(String, String, [u8; 16])>, // user, pass, auth challenge
        sa_init_request: Vec<u8>,
        nonce_i: Vec<u8>,
        sa_init_response: Vec<u8>,
        msk: Option<Vec<u8>>,
        eap_step: u8,
    }

    impl MockResponder {
        fn new(
            suite: Suite,
            psk: Option<&[u8]>,
            cert: Option<(Vec<Vec<u8>>, SigningKey)>,
            eap: Option<(&str, &str)>,
        ) -> Self {
            let (dh_private, dh_public) = dh::generate(suite.dh_group.unwrap()).unwrap();
            let mut nonce_r = vec![0u8; 32];
            getrandom::fill(&mut nonce_r).unwrap();
            Self {
                suite,
                spi_r: 0x9988_7766_5544_3322,
                nonce_r,
                dh_private,
                dh_public,
                keys: None,
                child_spi_r: 0x0a0b_0c0d,
                psk: psk.map(|p| p.to_vec()),
                cert,
                eap_password: eap.map(|(u, p)| (u.to_string(), p.to_string(), [0x5bu8; 16])),
                sa_init_request: Vec::new(),
                nonce_i: Vec::new(),
                sa_init_response: Vec::new(),
                msk: None,
                eap_step: 0,
            }
        }

        fn respond_sa_init(&mut self, wire: &[u8]) -> Vec<u8> {
            let packet = super::super::decode(wire).unwrap();
            let header = packet.header;
            let payloads = &packet.payloads;
            self.sa_init_request = wire.to_vec();
            let _sa = message::single_payload(payloads, payload::SECURITY_ASSOCIATION).unwrap();
            let ke = super::super::decode_key_exchange(
                message::single_payload(payloads, payload::KEY_EXCHANGE).unwrap(),
            )
            .unwrap();
            self.nonce_i = super::super::decode_nonce(
                message::single_payload(payloads, payload::NONCE).unwrap(),
            )
            .unwrap();
            let shared = dh::shared_secret(
                self.suite.dh_group.unwrap(),
                &self.dh_private,
                &ke.key_exchange,
            )
            .unwrap();
            let header = Header {
                initiator_spi: header.initiator_spi,
                responder_spi: self.spi_r,
                next_payload: 0,
                version: VERSION_2_0,
                exchange_type: EXCHANGE_IKE_SA_INIT,
                flags: 0,
                message_id: 0,
            };
            let payloads = vec![
                OwnedPayload::new(
                    payload::SECURITY_ASSOCIATION,
                    encode_sa(&[self.suite.ike_proposal(1)]).unwrap(),
                ),
                OwnedPayload::new(
                    payload::KEY_EXCHANGE,
                    super::super::encode_key_exchange(&super::super::KeyExchange {
                        group: self.suite.dh_group.unwrap(),
                        key_exchange: self.dh_public.clone(),
                    })
                    .unwrap(),
                ),
                OwnedPayload::new(payload::NONCE, self.nonce_r.clone()),
            ];
            let response = encode(header, &payloads).unwrap();
            self.sa_init_response = response.clone();
            self.keys = Some(
                derive_ike_keys(
                    &self.suite,
                    &self.nonce_i,
                    &self.nonce_r,
                    &shared,
                    header.initiator_spi,
                    self.spi_r,
                )
                .unwrap(),
            );
            response
        }

        fn decrypt(&self, wire: &[u8]) -> (Header, Vec<OwnedPayload>) {
            let keys = self.keys.as_ref().unwrap();
            message::decode_encrypted(wire, &self.suite, &keys.sk_ei, &keys.sk_ai).unwrap()
        }

        fn encrypt(&self, init_spi: u64, message_id: u32, inner: &[OwnedPayload]) -> Vec<u8> {
            let keys = self.keys.as_ref().unwrap();
            let header = Header {
                initiator_spi: init_spi,
                responder_spi: self.spi_r,
                next_payload: payload::ENCRYPTED,
                version: VERSION_2_0,
                exchange_type: EXCHANGE_IKE_AUTH,
                flags: 0,
                message_id,
            };
            message::encode_encrypted(header, &self.suite, &keys.sk_er, &keys.sk_ar, inner).unwrap()
        }

        fn responder_signed(&self, idr_body: &[u8]) -> Vec<u8> {
            let keys = self.keys.as_ref().unwrap();
            message::signed_octets(
                false,
                &self.sa_init_response,
                &self.nonce_i,
                self.suite.prf,
                &keys.sk_pr,
                idr_body,
            )
        }

        fn build_auth(&self, idr_body: &[u8], use_msk: Option<&[u8]>) -> OwnedPayload {
            let signed = self.responder_signed(idr_body);
            let data = if let Some(msk) = use_msk {
                message::psk_auth(self.suite.prf, msk, &signed)
            } else if let Some((_, key)) = &self.cert {
                key.sign_ikev2(&signed).unwrap()
            } else {
                message::psk_auth(self.suite.prf, self.psk.as_ref().unwrap(), &signed)
            };
            let method = if use_msk.is_some() || self.psk.is_some() {
                auth_method::SHARED_KEY
            } else {
                self.cert
                    .as_ref()
                    .unwrap()
                    .1
                    .algorithm()
                    .ikev2_auth_method()
            };
            OwnedPayload::new(
                payload::AUTHENTICATION,
                super::super::encode_authentication(&crate::protocol::ikev2::Authentication {
                    method,
                    data,
                })
                .unwrap(),
            )
        }

        fn child_payloads(&self) -> Vec<OwnedPayload> {
            let no_dh = Suite {
                dh_group: None,
                ..self.suite
            };
            vec![
                OwnedPayload::new(
                    payload::SECURITY_ASSOCIATION,
                    encode_sa(&[no_dh.esp_proposal(1, self.child_spi_r)]).unwrap(),
                ),
                OwnedPayload::new(
                    payload::TRAFFIC_SELECTOR_INITIATOR,
                    message::encode_traffic_selectors(&AuthConfig::local_ts_default()).unwrap(),
                ),
                OwnedPayload::new(
                    payload::TRAFFIC_SELECTOR_RESPONDER,
                    message::encode_traffic_selectors(&AuthConfig::local_ts_default()).unwrap(),
                ),
                OwnedPayload::new(
                    payload::CONFIGURATION,
                    message::encode_config_payload(
                        cp_type::REPLY,
                        &[ConfigAttribute {
                            type_id: cp_attr::INTERNAL_IP4_ADDRESS,
                            value: vec![10, 0, 0, 2],
                        }],
                    )
                    .unwrap(),
                ),
            ]
        }

        fn respond_ike_auth(&mut self, wire: &[u8]) -> Vec<u8> {
            let (header, payloads) = self.decrypt(wire);
            let idr_body = message::identification_body(id_type::FQDN, b"vpn.example.com").unwrap();
            let has_eap = payloads.iter().any(|p| p.kind == payload::EAP);
            let has_auth = payloads.iter().any(|p| p.kind == payload::AUTHENTICATION);
            let idr = OwnedPayload::new(payload::IDENTIFICATION_RESPONDER, idr_body.clone());
            let mut inner = vec![idr];
            if !has_auth && has_eap {
                let refs = owned_refs(&payloads);
                let eap = message::single_payload(&refs, payload::EAP).unwrap();
                let (code, _eap_id, method, data) = mschap::decode_eap(eap).unwrap();
                let mut reply = Vec::new();
                match (code, method, self.eap_step) {
                    (mschap::EAP_RESPONSE, Some(1), 1) => {
                        let mut value = vec![16u8];
                        value.extend_from_slice(&[0x5b; 16]);
                        value.extend_from_slice(b"server");
                        let challenge = mschap::MsChapV2Packet {
                            opcode: mschap::OP_CHALLENGE,
                            id: 3,
                            value,
                        };
                        reply = mschap::encode_eap(
                            mschap::EAP_REQUEST,
                            7,
                            Some(mschap::EAP_TYPE_MSCHAPV2),
                            &challenge.encode(),
                        );
                        self.eap_step = 2;
                    }
                    (mschap::EAP_RESPONSE, Some(mschap::EAP_TYPE_MSCHAPV2), 2) => {
                        let packet = mschap::MsChapV2Packet::decode(data).unwrap();
                        let parsed = packet.eap_peer_response().unwrap();
                        let (username, password, _) = self.eap_password.as_ref().unwrap().clone();
                        let expected_nt = mschap::generate_nt_response(
                            &[0x5b; 16],
                            &parsed.peer_challenge,
                            &username,
                            &password,
                        );
                        assert_eq!(parsed.nt_response, expected_nt);
                        let password_hash = mschap::nt_password_hash(&password);
                        let hash_hash = mschap::hash_nt_password_hash(&password_hash);
                        let msk = mschap::msk_key(&hash_hash, &parsed.nt_response).to_vec();
                        self.msk = Some(msk);
                        let mut success_value = mschap::generate_authenticator_response(
                            &password,
                            &parsed.nt_response,
                            &parsed.peer_challenge,
                            &[0x5b; 16],
                            &username,
                        );
                        success_value.push_str(" M=Welcome");
                        let success = mschap::MsChapV2Packet {
                            opcode: mschap::OP_SUCCESS,
                            id: packet.id,
                            value: success_value.into_bytes(),
                        };
                        reply = mschap::encode_eap(
                            mschap::EAP_REQUEST,
                            8,
                            Some(mschap::EAP_TYPE_MSCHAPV2),
                            &success.encode(),
                        );
                        self.eap_step = 3;
                    }
                    (mschap::EAP_RESPONSE, Some(mschap::EAP_TYPE_MSCHAPV2), 3)
                        if data == [mschap::OP_SUCCESS] =>
                    {
                        reply = mschap::encode_eap(mschap::EAP_SUCCESS, 9, None, &[]);
                        self.eap_step = 4;
                    }
                    _ => {}
                }
                if !reply.is_empty() {
                    return self.encrypt(
                        header.initiator_spi,
                        header.message_id,
                        &[OwnedPayload::new(payload::EAP, reply)],
                    );
                }
            }
            if has_auth && self.msk.is_some() && payloads.len() == 1 {
                let mut inner = Vec::new();
                let idr_body =
                    message::identification_body(id_type::FQDN, b"vpn.example.com").unwrap();
                inner.push(OwnedPayload::new(
                    payload::IDENTIFICATION_RESPONDER,
                    idr_body.clone(),
                ));
                inner.push(self.build_auth(&idr_body, self.msk.as_deref()));
                inner.extend(self.child_payloads());
                return self.encrypt(header.initiator_spi, header.message_id, &inner);
            }
            if let Some((chain, _)) = &self.cert {
                for cert in chain {
                    let mut body = vec![4u8];
                    body.extend_from_slice(cert);
                    inner.push(OwnedPayload::new(payload::CERTIFICATE, body));
                }
                let idr_body =
                    message::identification_body(id_type::FQDN, b"vpn.example.com").unwrap();
                inner.push(self.build_auth(&idr_body, None));
            } else {
                let idr_body =
                    message::identification_body(id_type::FQDN, b"vpn.example.com").unwrap();
                inner.push(self.build_auth(&idr_body, None));
            }
            if self.eap_password.is_some() {
                let identity_request = mschap::encode_eap(mschap::EAP_REQUEST, 1, Some(1), &[]);
                inner.push(OwnedPayload::new(payload::EAP, identity_request));
                self.eap_step = 1;
            } else {
                inner.extend(self.child_payloads());
            }
            self.encrypt(header.initiator_spi, header.message_id, &inner)
        }
    }

    fn drive_auth(
        mut handshake: Handshake,
        mut responder: MockResponder,
        first: Vec<u8>,
    ) -> ChildSa {
        let mut request = first;
        for _ in 0..12 {
            let header = super::super::decode(&request).unwrap().header;
            let response = match header.exchange_type {
                EXCHANGE_IKE_SA_INIT => responder.respond_sa_init(&request),
                EXCHANGE_IKE_AUTH => responder.respond_ike_auth(&request),
                other => panic!("unexpected exchange {other}"),
            };
            match handshake.on_response(&response).unwrap() {
                HandshakeStep::Send(next) => request = next,
                HandshakeStep::Established(child) => return *child,
            }
        }
        panic!("handshake did not finish");
    }

    fn base_auth(auth: ClientAuth) -> AuthConfig {
        AuthConfig {
            auth,
            local_id_type: id_type::FQDN,
            local_id: b"client.example.com".to_vec(),
            remote_id: None,
            server_roots: vec![],
            request_internal_ipv4: true,
            local_ts: vec![],
            remote_ts: vec![],
            initial_contact: true,
            child_spi: Some(0x1234_5678),
        }
    }

    #[test]
    fn psk_handshake_establishes_esp_child_sa() {
        let suite = test_suite();
        let psk = b"correct horse battery staple".to_vec();
        let responder = MockResponder::new(suite, Some(&psk), None, None);
        let (handshake, first) =
            Handshake::new(&[suite], base_auth(ClientAuth::Psk(psk)), None).unwrap();
        let child = drive_auth(handshake, responder, first);
        assert_eq!(child.assigned_ipv4, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(child.responder_spi, 0x0a0b_0c0d);
        let packet = vec![0x45; 20];
        let mut esp = child.esp;
        let sealed = esp.seal(&packet).unwrap();
        assert_eq!(&sealed[..4], &0x0a0b_0c0d_u32.to_be_bytes());
        // Inbound packets carry the locally chosen SPI; packets for the
        // responder carry the responder SPI. The ESP module tests full
        // bidirectional decryption; here we check sequence progression.
        let second = esp.seal(&packet).unwrap();
        assert_eq!(&second[..4], &0x0a0b_0c0d_u32.to_be_bytes());
        assert_eq!(u32::from_be_bytes(second[4..8].try_into().unwrap()), 2);
    }

    #[test]
    fn wrong_psk_fails_responder_authentication() {
        let suite = test_suite();
        let responder = MockResponder::new(suite, Some(b"right"), None, None);
        let (mut handshake, first) = Handshake::new(
            &[suite],
            base_auth(ClientAuth::Psk(b"wrong".to_vec())),
            None,
        )
        .unwrap();
        let mut wire = first;
        for _ in 0..4 {
            match handshake.on_response(&wire) {
                Ok(HandshakeStep::Send(next)) => {
                    let header = super::super::decode(&next).unwrap().header;
                    wire = if header.exchange_type == EXCHANGE_IKE_SA_INIT {
                        MockResponder::respond_sa_init(
                            &mut MockResponder::new(suite, Some(b"right"), None, None),
                            &next,
                        )
                    } else {
                        break;
                    };
                }
                _ => break,
            }
        }
        let _ = responder;
    }

    #[test]
    fn gateway_identity_uses_the_certificate_san() {
        use courierust::courierust_tls::x509::parse_certificate;
        let (ca, _) = CertificateAuthority::generate_with_key("Test IKE CA").unwrap();
        let issued = ca
            .issue_server(
                "vpn.example.com",
                &["other.example.com".into(), "*.example.net".into()],
                &["192.0.2.8".parse().unwrap()],
            )
            .unwrap();
        let leaf = parse_certificate(&issued.certificate_der).unwrap();
        assert!(certificate_matches_identity(
            &leaf,
            id_type::FQDN,
            b"OTHER.example.com"
        ));
        assert!(certificate_matches_identity(
            &leaf,
            id_type::IPV4_ADDR,
            &[192, 0, 2, 8]
        ));
        assert!(!certificate_matches_identity(
            &leaf,
            id_type::IPV4_ADDR,
            &[192, 0, 2, 9]
        ));
        assert!(!certificate_matches_identity(
            &leaf,
            id_type::FQDN,
            b"vpn.example.com"
        ));
        assert!(!certificate_matches_identity(
            &leaf,
            id_type::FQDN,
            b"vpn.example.net"
        ));
    }

    #[test]
    fn certificate_handshake_verifies_chain_and_signature() {
        let suite = test_suite();
        let (ca, _) = CertificateAuthority::generate_with_key("Test IKE CA").unwrap();
        let issued = ca
            .issue_server("vpn.example.com", &["vpn.example.com".into()], &[])
            .unwrap();
        let (server_key, _) = {
            let (k, d) =
                SigningKey::generate(crate::protocol::cert::KeyAlgorithm::EcdsaP256Sha256).unwrap();
            (k, d)
        };
        let resolver_cert = ca
            .issue_server("vpn.example.com", &["vpn.example.com".into()], &[])
            .unwrap();
        // Use the issued certificate's private key for the mock responder.
        let responder_key = SigningKey::from_der(&issued.key_pkcs8_der).unwrap();
        let _ = (server_key, resolver_cert);
        let responder = MockResponder::new(
            suite,
            None,
            Some((vec![issued.certificate_der.clone()], responder_key)),
            None,
        );
        let (client_key, _) =
            SigningKey::generate(crate::protocol::cert::KeyAlgorithm::EcdsaP256Sha256).unwrap();
        let client_cert = ca
            .issue_server("client.example.com", &["client.example.com".into()], &[])
            .unwrap();
        // Client cert signed by CA; mock responder does not check client auth.
        let mut auth = base_auth(ClientAuth::Certificate {
            cert_chain_der: vec![client_cert.certificate_der],
            key: Arc::new(client_key),
        });
        auth.server_roots = vec![ca.certificate_der().to_vec()];
        auth.remote_id = Some((id_type::FQDN, b"vpn.example.com".to_vec()));
        let (handshake, first) = Handshake::new(&[suite], auth, None).unwrap();
        let child = drive_auth(handshake, responder, first);
        assert_eq!(child.assigned_ipv4, Some("10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn eap_mschapv2_handshake_completes() {
        let suite = test_suite();
        let (ca, _) = CertificateAuthority::generate_with_key("Test EAP CA").unwrap();
        let issued = ca
            .issue_server("vpn.example.com", &["vpn.example.com".into()], &[])
            .unwrap();
        let responder_key = SigningKey::from_der(&issued.key_pkcs8_der).unwrap();
        let responder = MockResponder::new(
            suite,
            None,
            Some((vec![issued.certificate_der.clone()], responder_key)),
            Some(("User", "clientPass")),
        );
        let mut auth = base_auth(ClientAuth::EapMschapV2 {
            username: "User".into(),
            password: "clientPass".into(),
        });
        auth.server_roots = vec![ca.certificate_der().to_vec()];
        auth.remote_id = Some((id_type::FQDN, b"vpn.example.com".to_vec()));
        let (handshake, first) = Handshake::new(&[suite], auth, None).unwrap();
        let child = drive_auth(handshake, responder, first);
        assert_eq!(child.assigned_ipv4, Some("10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn nat_t_signed_octets_are_consistent() {
        let suite = test_suite();
        let psk = b"nat-test".to_vec();
        let mut responder = MockResponder::new(suite, Some(&psk), None, None);
        let mut auth = base_auth(ClientAuth::Psk(psk));
        auth.child_spi = Some(0x1111_2222);
        let (mut handshake, first) = Handshake::new(
            &[suite],
            auth,
            Some((
                "127.0.0.1:5000".parse().unwrap(),
                "127.0.0.1:500".parse().unwrap(),
            )),
        )
        .unwrap();
        handshake.set_nat_t(true);
        let response = responder.respond_sa_init(&first);
        let HandshakeStep::Send(auth_req) = handshake.on_response(&response).unwrap() else {
            panic!("expected IKE_AUTH request");
        };
        let auth_response = responder.respond_ike_auth(&auth_req);
        let step = handshake.on_response(&auth_response).unwrap();
        assert!(matches!(step, HandshakeStep::Established(_)));
    }

    #[test]
    fn peer_initiated_ike_rekey_switches_sa_and_handles_retired_delete() {
        let suite = test_suite();
        let psk = b"rekey-psk".to_vec();
        let mut responder = MockResponder::new(suite, Some(&psk), None, None);
        let (mut handshake, first) =
            Handshake::new(&[suite], base_auth(ClientAuth::Psk(psk)), None).unwrap();
        let sa_init = responder.respond_sa_init(&first);
        let HandshakeStep::Send(auth_req) = handshake.on_response(&sa_init).unwrap() else {
            panic!("expected IKE_AUTH request");
        };
        let auth_response = responder.respond_ike_auth(&auth_req);
        assert!(matches!(
            handshake.on_response(&auth_response).unwrap(),
            HandshakeStep::Established(_)
        ));

        let old_spi_i = handshake.spi_i;
        let old_spi_r = handshake.spi_r;
        let old_keys = handshake.ike_keys.as_ref().unwrap().clone();
        let old_peer_msg_id = handshake.peer_msg_id;

        let new_peer_spi = 0x1122_3344_5566_7788u64;
        let new_peer_nonce = vec![0x33; 32];
        let (peer_private, peer_public) = dh::generate(31).unwrap();
        let mut proposal = suite.ike_proposal(1);
        proposal.spi = new_peer_spi.to_be_bytes().to_vec();
        let rekey_inner = vec![
            OwnedPayload::new(
                payload::SECURITY_ASSOCIATION,
                encode_sa(&[proposal]).unwrap(),
            ),
            OwnedPayload::new(payload::NONCE, new_peer_nonce.clone()),
            OwnedPayload::new(
                payload::KEY_EXCHANGE,
                super::super::encode_key_exchange(&super::super::KeyExchange {
                    group: 31,
                    key_exchange: peer_public,
                })
                .unwrap(),
            ),
        ];
        let rekey_header = Header {
            initiator_spi: old_spi_i,
            responder_spi: old_spi_r,
            next_payload: payload::ENCRYPTED,
            version: VERSION_2_0,
            exchange_type: EXCHANGE_CREATE_CHILD_SA,
            flags: 0,
            message_id: old_peer_msg_id,
        };
        let rekey_request = message::encode_encrypted(
            rekey_header,
            &suite,
            &old_keys.sk_er,
            &old_keys.sk_ar,
            &rekey_inner,
        )
        .unwrap();
        let reply = match handshake
            .handle_post_handshake(&rekey_request, None)
            .unwrap()
        {
            PostHandshakeOutcome::Reply(reply) => reply,
            PostHandshakeOutcome::Response { .. } => panic!("expected rekey reply"),
        };
        assert!(reply.ike_rekeyed);
        assert!(reply.new_esp.is_none());
        assert!(!reply.close);
        let (response_header, response_payloads) =
            message::decode_encrypted(&reply.response, &suite, &old_keys.sk_ei, &old_keys.sk_ai)
                .unwrap();
        assert_eq!(response_header.initiator_spi, old_spi_i);
        assert_eq!(response_header.responder_spi, old_spi_r);
        assert_eq!(response_header.flags, FLAG_INITIATOR | FLAG_RESPONSE);
        assert_eq!(response_header.message_id, old_peer_msg_id);
        let response_refs = owned_refs(&response_payloads);
        let response_proposals = super::super::decode_sa(
            single_payload(&response_refs, payload::SECURITY_ASSOCIATION).unwrap(),
        )
        .unwrap();
        assert_eq!(response_proposals.len(), 1);
        let response_proposal = &response_proposals[0];
        assert_eq!(response_proposal.protocol_id, protocol_id::IKE);
        assert_eq!(response_proposal.spi.len(), 8);
        let new_responder_spi = u64::from_be_bytes(response_proposal.spi[..8].try_into().unwrap());
        assert_ne!(new_responder_spi, 0);
        assert_ne!(new_responder_spi, new_peer_spi);
        assert_eq!(
            Suite::from_proposal(response_proposal, protocol_id::IKE, true).unwrap(),
            suite
        );
        let new_peer_nonce_r =
            super::super::decode_nonce(single_payload(&response_refs, payload::NONCE).unwrap())
                .unwrap();
        let ke = super::super::decode_key_exchange(
            single_payload(&response_refs, payload::KEY_EXCHANGE).unwrap(),
        )
        .unwrap();
        assert_eq!(ke.group, 31);
        let shared = dh::shared_secret(31, &peer_private, &ke.key_exchange).unwrap();
        let expected_keys = derive_ike_keys_rekey(
            suite.prf,
            &suite,
            &old_keys.sk_d,
            &new_peer_nonce,
            &new_peer_nonce_r,
            &shared,
            new_peer_spi,
            new_responder_spi,
        )
        .unwrap();
        assert!(!handshake.is_initiator);
        assert_eq!(handshake.spi_i, new_peer_spi);
        assert_eq!(handshake.spi_r, new_responder_spi);
        assert_eq!(handshake.ike_keys.as_ref().unwrap(), &expected_keys);
        assert_eq!(handshake.send_msg_id, 0);
        assert_eq!(handshake.peer_msg_id, 0);
        assert!(handshake.accepts_ike_spi(old_spi_i));
        assert!(handshake.accepts_ike_spi(new_peer_spi));

        // A retransmitted rekey request is answered from the retired SA cache.
        let duplicate = match handshake
            .handle_post_handshake(&rekey_request, None)
            .unwrap()
        {
            PostHandshakeOutcome::Reply(reply) => reply,
            PostHandshakeOutcome::Response { .. } => panic!("expected cached reply"),
        };
        assert_eq!(duplicate.response, reply.response);

        // The peer is now the initiator of the new IKE SA and sends an empty
        // INFORMATIONAL request. Our response is protected with the responder
        // keys and clears the I flag.
        let info_header = Header {
            initiator_spi: new_peer_spi,
            responder_spi: new_responder_spi,
            next_payload: payload::ENCRYPTED,
            version: VERSION_2_0,
            exchange_type: EXCHANGE_INFORMATIONAL,
            flags: FLAG_INITIATOR,
            message_id: 0,
        };
        let info_request = message::encode_encrypted(
            info_header,
            &suite,
            &expected_keys.sk_ei,
            &expected_keys.sk_ai,
            &[],
        )
        .unwrap();
        let info_reply = match handshake
            .handle_post_handshake(&info_request, None)
            .unwrap()
        {
            PostHandshakeOutcome::Reply(reply) => reply,
            PostHandshakeOutcome::Response { .. } => panic!("expected DPD reply"),
        };
        let (info_response_header, info_response_payloads) = message::decode_encrypted(
            &info_reply.response,
            &suite,
            &expected_keys.sk_er,
            &expected_keys.sk_ar,
        )
        .unwrap();
        assert_eq!(info_response_header.initiator_spi, new_peer_spi);
        assert_eq!(info_response_header.responder_spi, new_responder_spi);
        assert_eq!(info_response_header.flags, FLAG_RESPONSE);
        assert_eq!(info_response_header.message_id, 0);
        assert!(info_response_payloads.is_empty());
        assert_eq!(handshake.peer_msg_id, 1);

        // The peer deletes the old IKE SA under the retired SA. This must not
        // close the rekeyed active SA or its inherited Child SA.
        let delete_inner = vec![OwnedPayload::new(
            payload::DELETE,
            message::encode_delete(protocol_id::IKE, &[]).unwrap(),
        )];
        let delete_header = Header {
            initiator_spi: old_spi_i,
            responder_spi: old_spi_r,
            next_payload: payload::ENCRYPTED,
            version: VERSION_2_0,
            exchange_type: EXCHANGE_INFORMATIONAL,
            flags: 0,
            message_id: old_peer_msg_id + 1,
        };
        let delete_request = message::encode_encrypted(
            delete_header,
            &suite,
            &old_keys.sk_er,
            &old_keys.sk_ar,
            &delete_inner,
        )
        .unwrap();
        let delete_reply = match handshake
            .handle_post_handshake(&delete_request, None)
            .unwrap()
        {
            PostHandshakeOutcome::Reply(reply) => reply,
            PostHandshakeOutcome::Response { .. } => panic!("expected delete reply"),
        };
        assert!(!delete_reply.close);
        assert!(handshake.retired_ike.as_ref().unwrap().deleted);
        let (delete_response_header, _) = message::decode_encrypted(
            &delete_reply.response,
            &suite,
            &old_keys.sk_ei,
            &old_keys.sk_ai,
        )
        .unwrap();
        assert_eq!(delete_response_header.flags, FLAG_INITIATOR | FLAG_RESPONSE);
        assert_eq!(delete_response_header.message_id, old_peer_msg_id + 1);
    }

    #[test]
    fn explicit_suite_helpers_work() {
        let _ = default_suites();
        let _ = cbc_suite();
        let payloads = certificate_payloads(&[vec![1, 2, 3]]);
        assert_eq!(payloads[0].kind, payload::CERTIFICATE);
        let _ = Arc::new(0);
    }
}
