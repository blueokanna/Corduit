//! Native IKEv2/IPsec client outbound (UDP 500/4500, ESP, inner IP stack).
//!
//! One tunnel generation owns the outer UDP socket and drives both IKE
//! handshakes and the ESP data path. TCP/UDP application flows from the
//! engine are terminated by the shared in-process IP stack and carried as
//! ESP tunnel-mode packets to the responder.

mod raw;

use super::ip_stack::{self as stack, IpLink};
use raw::RawEspSocket;

use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::{queued, transient};
use crate::common::socket::resolve_host;
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::cert::SigningKey;
use crate::protocol::ikev2::esp::EspSa;
use crate::protocol::ikev2::message::id_type;
use crate::protocol::ikev2::session::{
    AuthConfig, ChildSa, ClientAuth, Handshake, HandshakeStep, PostHandshakeOutcome, default_suites,
};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use smoltcp::wire::IpAddress;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(5);
const RETRANSMIT: Duration = Duration::from_secs(2);
const DPD_INTERVAL: Duration = Duration::from_secs(30);
const DPD_TIMEOUT: Duration = Duration::from_secs(15);
const RETIRED_ESP_GRACE: Duration = Duration::from_secs(10);
const OUTBOUND_SWITCH_FALLBACK: Duration = Duration::from_millis(1000);

/// ESP Child SAs across a peer-initiated rekey. The new SA is installed
/// immediately for inbound traffic, while outbound traffic stays on the old
/// SA until the peer acknowledges the new SA (a valid inbound packet on the
/// new SA or the IKE DELETE for the old Child SA) or the switch fallback
/// elapses. This matches RFC 7296 §2.8 and avoids dropping packets sent in
/// the window before the peer has installed the new keys.
struct EspState {
    active: EspSa,
    outbound_old: Option<EspSa>,
    switch_by: Option<Instant>,
    retired: Option<(EspSa, Instant)>,
}

impl EspState {
    fn new(active: EspSa) -> Self {
        Self {
            active,
            outbound_old: None,
            switch_by: None,
            retired: None,
        }
    }

    fn install_rekeyed(&mut self, new_esp: EspSa) {
        let previous = core::mem::replace(&mut self.active, new_esp);
        if let Some(older) = self.outbound_old.take() {
            self.retired = Some((older, Instant::now()));
        }
        self.outbound_old = Some(previous);
        self.switch_by = Some(Instant::now() + OUTBOUND_SWITCH_FALLBACK);
    }

    fn confirm_outbound(&mut self) {
        if let Some(old) = self.outbound_old.take() {
            self.retired = Some((old, Instant::now()));
        }
        self.switch_by = None;
    }

    fn tick(&mut self, now: Instant) {
        if self.switch_by.is_some_and(|deadline| now >= deadline) {
            self.confirm_outbound();
        }
        if self
            .retired
            .as_ref()
            .is_some_and(|(_, since)| now.saturating_duration_since(*since) >= RETIRED_ESP_GRACE)
        {
            self.retired = None;
        }
    }

    fn open(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let has_spi = |spi: u32| {
            datagram.len() >= 4 && u32::from_be_bytes(datagram[..4].try_into().unwrap()) == spi
        };
        if has_spi(self.active.local_spi) {
            let opened = self.active.open(datagram).ok();
            if opened.is_some() {
                self.confirm_outbound();
                return opened;
            }
        }
        if let Some(old) = self.outbound_old.as_mut()
            && has_spi(old.local_spi)
            && let Ok(packet) = old.open(datagram)
        {
            return Some(packet);
        }
        if let Some((old, _)) = self.retired.as_mut()
            && has_spi(old.local_spi)
            && let Ok(packet) = old.open(datagram)
        {
            return Some(packet);
        }
        None
    }

    fn handle_deleted_spis(&mut self, spis: &[u32]) -> bool {
        let mut close = false;
        for &spi in spis {
            if spi == self.active.local_spi || spi == self.active.remote_spi {
                close = true;
            }
            if self
                .outbound_old
                .as_ref()
                .is_some_and(|old| spi == old.local_spi || spi == old.remote_spi)
            {
                self.confirm_outbound();
            }
        }
        close
    }
}

pub struct Ikev2Outbound {
    tag: String,
    server: String,
    port: u16,
    auth: AuthConfig,
    local_address: Option<IpAddr>,
    mtu: usize,
    force_nat_t: bool,
    disable_nat_t: bool,
    link: Mutex<Option<Arc<Link>>>,
}

pub(super) struct Link {
    inner: Arc<IpLink>,
    nat_t: bool,
}

impl std::ops::Deref for Link {
    type Target = Arc<IpLink>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("IKEv2 connection timed out"))
}

fn option<'a>(config: &'a OutboundConfig, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(nextjson::Value::as_str)
}

fn option_u64(config: &OutboundConfig, names: &[&str]) -> Option<u64> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(nextjson::Value::as_u64)
}

fn read_pem_certs(value: &str, field: &str) -> Result<Vec<Vec<u8>>> {
    let text = if value.contains("-----BEGIN") {
        value.to_string()
    } else {
        std::fs::read_to_string(value)
            .map_err(|e| Error::config(format!("IKEv2 {field} '{value}': {e}")))?
    };
    courierust::courierust_tls::x509::parse_pem_certificates(&text)
        .map_err(|e| Error::config(format!("IKEv2 {field}: {e}")))
}

fn read_cert_chain(value: &str, field: &str) -> Result<Vec<Vec<u8>>> {
    if value.contains("-----BEGIN") || !std::path::Path::new(value).exists() {
        return read_pem_certs(value, field);
    }
    let bytes =
        std::fs::read(value).map_err(|e| Error::config(format!("IKEv2 {field} '{value}': {e}")))?;
    if bytes.starts_with(b"-----BEGIN") {
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::config(format!("IKEv2 {field} is not UTF-8 PEM")))?;
        return read_pem_certs(&text, field);
    }
    Ok(vec![bytes])
}

fn read_key(value: &str, field: &str) -> Result<SigningKey> {
    let bytes = if value.contains("-----BEGIN") {
        value.as_bytes().to_vec()
    } else {
        std::fs::read(value).map_err(|e| Error::config(format!("IKEv2 {field} '{value}': {e}")))?
    };
    SigningKey::from_pem_or_der(&bytes).map_err(|e| Error::config(format!("IKEv2 {field}: {e}")))
}

fn parse_local_id(value: &str) -> (u8, Vec<u8>) {
    if let Ok(ip) = value.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip) => (id_type::IPV4_ADDR, ip.octets().to_vec()),
            IpAddr::V6(ip) => (id_type::IPV6_ADDR, ip.octets().to_vec()),
        }
    } else {
        (id_type::FQDN, value.as_bytes().to_vec())
    }
}

impl Ikev2Outbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let server = config
            .server
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("Invalid IKEv2 server"))?;
        let port = config.port.unwrap_or(500);
        if port == 0 {
            return Err(Error::config("Invalid IKEv2 port"));
        }
        let method = option(&config, &["auth", "auth-method", "method"])
            .unwrap_or("")
            .to_ascii_lowercase();
        let psk = option(
            &config,
            &[
                "psk",
                "preshared-key",
                "pre-shared-key",
                "preSharedKey",
                "shared-secret",
                "secret",
            ],
        );
        let username = option(&config, &["username", "user", "eap-username"]);
        let password = option(&config, &["password", "eap-password"]);
        let cert = option(
            &config,
            &["client-cert", "client-certificate", "certificate", "cert"],
        );
        let key = option(&config, &["client-key", "private-key", "privateKey", "key"]);
        let auth_kind = if !method.is_empty() {
            method.clone()
        } else if cert.is_some() || key.is_some() {
            "cert".into()
        } else if let Some(user) = username
            && password.is_some()
        {
            let _ = user;
            "eap".into()
        } else if psk.is_some() {
            "psk".into()
        } else {
            return Err(Error::config(
                "IKEv2 requires psk, eap credentials (username/password), or client cert/key",
            ));
        };
        let auth = match auth_kind.as_str() {
            "psk" | "shared-key" | "shared" => {
                let psk = psk
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .ok_or_else(|| Error::config("IKEv2 PSK authentication requires psk"))?
                    .as_bytes()
                    .to_vec();
                ClientAuth::Psk(psk)
            }
            "cert" | "certificate" | "x509" => {
                let cert_value = cert
                    .ok_or_else(|| Error::config("IKEv2 certificate auth requires client-cert"))?;
                let key_value =
                    key.ok_or_else(|| Error::config("IKEv2 certificate auth requires client-key"))?;
                let chain = read_cert_chain(cert_value, "client-cert")?;
                let signing_key = read_key(key_value, "client-key")?;
                ClientAuth::Certificate {
                    cert_chain_der: chain,
                    key: Arc::new(signing_key),
                }
            }
            "eap" | "eap-mschapv2" | "mschapv2" | "eap_mschapv2" => {
                let username = username
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .ok_or_else(|| Error::config("IKEv2 EAP requires username"))?;
                let password = password
                    .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                    .ok_or_else(|| Error::config("IKEv2 EAP requires password"))?;
                ClientAuth::EapMschapV2 {
                    username: username.to_string(),
                    password: password.to_string(),
                }
            }
            other => {
                return Err(Error::config(format!(
                    "Unsupported IKEv2 authentication method '{other}'"
                )));
            }
        };
        let ca_value = option(
            &config,
            &[
                "ca-cert",
                "ca",
                "server-ca",
                "server-cert",
                "root-ca",
                "ca-certificate",
            ],
        );
        let server_roots = match ca_value {
            Some(value) => read_cert_chain(value, "ca-cert")?,
            None => Vec::new(),
        };
        if matches!(auth, ClientAuth::EapMschapV2 { .. }) && server_roots.is_empty() {
            return Err(Error::config(
                "IKEv2 EAP requires ca-cert for responder authentication",
            ));
        }
        if matches!(auth, ClientAuth::Certificate { .. }) && server_roots.is_empty() {
            return Err(Error::config(
                "IKEv2 certificate authentication requires ca-cert for responder verification",
            ));
        }
        // Certificate EAP responder checks need roots; PSK does not.
        let local_id_value = option(&config, &["local-id", "local-identity", "identity"])
            .or(username)
            .unwrap_or(&config.tag);
        let (local_id_type, local_id) = parse_local_id(local_id_value);
        let remote_id =
            option(&config, &["server-id", "remote-id", "remote-identity"]).map(parse_local_id);
        let local_address = option(
            &config,
            &[
                "local-address",
                "localAddress",
                "ip",
                "ipv6",
                "inner-address",
            ],
        )
        .map(|value| {
            value
                .split('/')
                .next()
                .unwrap_or_default()
                .parse::<IpAddr>()
                .map_err(|_| Error::config("Invalid IKEv2 local address"))
        })
        .transpose()?;
        let mtu = option_u64(&config, &["mtu"]).unwrap_or(1400) as usize;
        if !(576..=65535).contains(&mtu) {
            return Err(Error::config("Invalid IKEv2 MTU"));
        }
        let nat_option = config
            .options
            .get("nat-t")
            .and_then(nextjson::Value::as_bool);
        let force_nat_t = port == 4500 || nat_option == Some(true);
        let disable_nat_t = nat_option == Some(false) && port != 4500;
        let request_internal_ipv4 = config
            .options
            .get("request-internal-ip")
            .and_then(nextjson::Value::as_bool)
            .unwrap_or(true);
        let auth = AuthConfig {
            auth,
            local_id_type,
            local_id,
            remote_id,
            server_roots,
            request_internal_ipv4,
            local_ts: Vec::new(),
            remote_ts: Vec::new(),
            initial_contact: true,
            child_spi: None,
        };
        Ok(Self {
            tag: config.tag,
            server,
            port,
            auth,
            local_address,
            mtu,
            force_nat_t,
            disable_nat_t,
            link: Mutex::new(None),
        })
    }

    pub(super) fn destination(&self, target: &TargetAddr, deadline: Instant) -> Result<SocketAddr> {
        let local = self.local_address;
        let valid = |addr: &SocketAddr| {
            addr.port() != 0
                && IpAddress::from(addr.ip()).is_unicast()
                && !addr.ip().is_loopback()
                && local.is_none_or(|l| l.is_ipv4() == addr.is_ipv4())
        };
        match target {
            TargetAddr::Ip(addr) => Some(*addr).filter(valid),
            TargetAddr::Domain(host, port) => resolve_host(host, *port, remaining(deadline)?)?
                .into_iter()
                .find(valid),
        }
        .ok_or_else(|| Error::network("IKEv2 target has no compatible unicast address"))
    }

    pub(super) fn connected(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Arc<Link>> {
        let mut current = loop {
            if cancel.is_cancelled() {
                return Err(Error::network("IKEv2 connection cancelled"));
            }
            if let Some(guard) = self
                .link
                .try_lock_for(remaining(deadline)?.min(Duration::from_millis(100)))
            {
                break guard;
            }
        };
        if let Some(link) = current.as_ref().filter(|link| link.reusable()) {
            return Ok(link.clone());
        }
        if let Some(old) = current.take() {
            old.stop();
        }
        let network = generation();
        let endpoints = resolve_host(&self.server, self.port, remaining(deadline)?)?;
        let mut failure = Error::network("IKEv2 endpoint unavailable");
        for (index, endpoint) in endpoints.iter().enumerate() {
            if cancel.is_cancelled() || network != generation() {
                return Err(Error::network("IKEv2 connection cancelled"));
            }
            if let Some(left) = deadline.checked_duration_since(Instant::now()) {
                let share = left / (endpoints.len() - index) as u32;
                match self.establish(*endpoint, Instant::now() + share, cancel, network) {
                    Ok((socket, raw_esp, remote, child, assigned, handshake)) => {
                        let link = Arc::new(Link::new(assigned, self.mtu, network, child.nat_t));
                        let mtu = self.mtu;
                        let worker = link.clone();
                        std::thread::Builder::new()
                            .name("corduit-ikev2".into())
                            .stack_size(crate::common::stream::RELAY_THREAD_STACK)
                            .spawn(move || {
                                struct Guard(Arc<Link>);
                                impl Drop for Guard {
                                    fn drop(&mut self) {
                                        self.0.stop();
                                    }
                                }
                                let guard = Guard(worker);
                                if let Err(err) = guard
                                    .0
                                    .drive(socket, raw_esp, remote, child.esp, mtu, handshake)
                                {
                                    tracing::debug!(%err, "IKEv2 driver stopped");
                                }
                            })?;
                        *current = Some(link.clone());
                        return Ok(link);
                    }
                    Err(error) => failure = error,
                }
            } else {
                break;
            }
        }
        Err(failure)
    }

    fn establish(
        &self,
        server: SocketAddr,
        deadline: Instant,
        cancel: &CancellationToken,
        network: u64,
    ) -> Result<(
        UdpSocket,
        Option<RawEspSocket>,
        SocketAddr,
        ChildSa,
        IpAddr,
        Handshake,
    )> {
        // Bind a socket on the source address the routing table selects.
        let local_ip = {
            let probe = if server.is_ipv4() {
                UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))?
            } else {
                UdpSocket::bind(SocketAddr::from(([0u16; 8], 0)))?
            };
            probe.connect(server)?;
            probe.local_addr()?.ip()
        };
        let socket = UdpSocket::bind(SocketAddr::new(local_ip, 0))?;
        socket.set_nonblocking(false)?;
        let local_addr = socket.local_addr()?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut remote = if self.force_nat_t && server.port() == 500 {
            SocketAddr::new(server.ip(), 4500)
        } else {
            server
        };
        let mut nat_t = self.force_nat_t || remote.port() == 4500;
        let nat_context = if self.disable_nat_t {
            None
        } else {
            Some((local_addr, remote))
        };
        let (mut handshake, mut request) =
            Handshake::new(&default_suites(), self.auth.clone(), nat_context)
                .map_err(|e| Error::protocol(format!("IKEv2 configuration: {e}")))?;
        handshake.set_nat_t(nat_t);
        send_ike(&socket, &request, remote, nat_t)?;
        let mut last_send = Instant::now();
        let mut buf = vec![0u8; 65536];
        loop {
            if cancel.is_cancelled() || network != generation() {
                return Err(Error::network("IKEv2 handshake cancelled"));
            }
            if Instant::now() >= deadline {
                return Err(Error::network("IKEv2 handshake timed out"));
            }
            if last_send.elapsed() >= RETRANSMIT {
                send_ike(&socket, &request, remote, nat_t)?;
                last_send = Instant::now();
            }
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from.ip() != remote.ip() {
                        continue;
                    }
                    if from.port() != remote.port() {
                        if from.port() == 4500 {
                            remote = from;
                            nat_t = true;
                            handshake.set_nat_t(true);
                        } else {
                            continue;
                        }
                    }
                    let datagram = &buf[..n];
                    let message = if datagram.len() >= 4 && datagram[..4] == [0, 0, 0, 0] {
                        &datagram[4..]
                    } else {
                        datagram
                    };
                    if message.len() < 28 {
                        continue;
                    }
                    match handshake.on_response(message) {
                        Ok(HandshakeStep::Send(next)) => {
                            request = next;
                            if handshake.nat_t() && !nat_t {
                                nat_t = true;
                                if remote.port() == 500 {
                                    remote.set_port(4500);
                                }
                            }
                            send_ike(&socket, &request, remote, nat_t)?;
                            last_send = Instant::now();
                        }
                        Ok(HandshakeStep::Established(child)) => {
                            let assigned = child
                                .assigned_ipv4
                                .map(IpAddr::V4)
                                .or(child.assigned_ipv6.map(IpAddr::V6))
                                .or(self.local_address)
                                .ok_or_else(|| {
                                    Error::network(
                                        "IKEv2 responder did not assign an inner address and no local-address is configured",
                                    )
                                })?;
                            let raw_esp = if child.nat_t {
                                None
                            } else {
                                Some(RawEspSocket::open(local_ip, remote.ip()).map_err(|err| {
                                    Error::network(format!(
                                        "IKEv2 non-NAT-T ESP requires a raw IP protocol 50 socket (CAP_NET_RAW/administrator privileges): {err}"
                                    ))
                                })?)
                            };
                            socket.set_read_timeout(Some(POLL))?;
                            return Ok((socket, raw_esp, remote, *child, assigned, handshake));
                        }
                        Err(err) => {
                            return Err(Error::protocol(format!("IKEv2 handshake: {err}")));
                        }
                    }
                }
                Err(err) if transient(&err) => {}
                Err(err) => return Err(err.into()),
            }
        }
    }

    pub(super) fn accepts_hop(config: &OutboundConfig, host: &str) -> bool {
        let local = option(
            config,
            &[
                "local-address",
                "localAddress",
                "ip",
                "ipv6",
                "inner-address",
            ],
        )
        .and_then(|value| {
            value
                .split('/')
                .next()
                .and_then(|v| v.parse::<IpAddr>().ok())
        });
        local.is_some_and(|local| {
            host.parse::<IpAddr>().is_ok_and(|remote| {
                remote.is_ipv4() == local.is_ipv4()
                    && IpAddress::from(remote).is_unicast()
                    && remote != local
                    && !remote.is_loopback()
            })
        })
    }

    pub(super) fn open_hop(
        &self,
        next: &TargetAddr,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        let TargetAddr::Ip(_) = next else {
            return Err(Error::config("IKEv2 requires a numeric next-hop address"));
        };
        let remote = self.destination(next, end)?;
        let token = cancel.cloned().unwrap_or_default();
        let stream = self
            .connected(end, &token)?
            .tcp(remote, end, &token, None)?;
        if let Some(cancel) = cancel {
            stream.cancel_on(cancel);
        }
        Ok(Box::new(stream))
    }
}

fn send_ike(socket: &UdpSocket, message: &[u8], remote: SocketAddr, nat_t: bool) -> Result<()> {
    if nat_t {
        let mut framed = Vec::with_capacity(message.len() + 4);
        framed.extend_from_slice(&[0u8; 4]);
        framed.extend_from_slice(message);
        socket.send_to(&framed, remote)?;
    } else {
        socket.send_to(message, remote)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_datagram(
    datagram: &[u8],
    remote: SocketAddr,
    nat_t: bool,
    raw_esp: bool,
    socket: &UdpSocket,
    handshake: &mut Handshake,
    esp: &mut EspState,
    pending_dpd: &mut Option<(u32, Instant)>,
    incoming: &mut Vec<Vec<u8>>,
    mtu: usize,
) -> Result<bool> {
    if datagram.is_empty() || datagram == [0xff] {
        return Ok(false);
    }
    let ike = if raw_esp {
        None
    } else if nat_t {
        if datagram.len() >= 4 + 28 && datagram[..4] == [0, 0, 0, 0] {
            Some(&datagram[4..])
        } else {
            None
        }
    } else if datagram.len() >= 28
        && handshake.accepts_ike_spi(u64::from_be_bytes(datagram[..8].try_into().unwrap()))
    {
        Some(datagram)
    } else {
        None
    };
    if let Some(message) = ike {
        let pending = pending_dpd
            .as_ref()
            .map(|(id, _)| (*id, crate::protocol::ikev2::EXCHANGE_INFORMATIONAL));
        match handshake
            .handle_post_handshake(message, pending)
            .map_err(|e| Error::protocol(format!("IKEv2 control: {e}")))?
        {
            PostHandshakeOutcome::Response {
                exchange,
                message_id,
            } => {
                if exchange == crate::protocol::ikev2::EXCHANGE_INFORMATIONAL
                    && pending_dpd
                        .as_ref()
                        .is_some_and(|(id, _)| *id == message_id)
                {
                    *pending_dpd = None;
                }
            }
            PostHandshakeOutcome::Reply(reply) => {
                send_ike(socket, &reply.response, remote, nat_t)?;
                if let Some(new_esp) = reply.new_esp {
                    esp.install_rekeyed(new_esp);
                }
                if reply.ike_rekeyed {
                    // Any outstanding DPD probe belonged to the retired IKE SA.
                    *pending_dpd = None;
                }
                if esp.handle_deleted_spis(&reply.deleted_esp_spis) {
                    return Ok(true);
                }
                if reply.close {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }
    if let Some(packet) = esp.open(datagram)
        && packet.len() <= mtu
    {
        incoming.push(packet);
    }
    Ok(false)
}

impl Link {
    pub(super) fn new(local: IpAddr, mtu: usize, network: u64, nat_t: bool) -> Self {
        Self {
            inner: Arc::new(IpLink::new(local, mtu, network)),
            nat_t,
        }
    }

    pub(super) fn reusable(&self) -> bool {
        self.active()
    }

    pub(super) fn drive(
        &self,
        socket: UdpSocket,
        raw_esp: Option<RawEspSocket>,
        remote: SocketAddr,
        esp: EspSa,
        mtu: usize,
        mut handshake: Handshake,
    ) -> Result<()> {
        let mut esp = EspState::new(esp);
        let mut buf = vec![0u8; 65536];
        let mut raw_buf = raw_esp
            .as_ref()
            .map(|_| vec![MaybeUninit::<u8>::uninit(); 65536]);
        let mut incoming: Vec<Vec<u8>> = Vec::new();
        let mut last_activity = Instant::now();
        let mut next_dpd = Instant::now() + DPD_INTERVAL;
        let mut pending_dpd: Option<(u32, Instant)> = None;
        let batch = stack::receive_batch(mtu);
        while self.active() {
            if let Some((_, sent)) = pending_dpd
                && sent.elapsed() >= DPD_TIMEOUT
            {
                return Err(Error::network("IKEv2 dead peer detection timed out"));
            }
            if pending_dpd.is_none() && Instant::now() >= next_dpd {
                let (request, id) = handshake
                    .build_dpd_request()
                    .map_err(|e| Error::protocol(format!("IKEv2 DPD request: {e}")))?;
                send_ike(&socket, &request, remote, self.nat_t)?;
                pending_dpd = Some((id, Instant::now()));
                next_dpd = Instant::now() + DPD_INTERVAL;
            }
            esp.tick(Instant::now());
            let (mut packets, deliveries, delay) = {
                let mut stack = self.stack.lock();
                if stack.idle() && incoming.is_empty() && self.active() {
                    self.changed
                        .wait_for(&mut stack, Duration::from_millis(100));
                    if stack.idle() && incoming.is_empty() {
                        // Still check the socket below without holding the lock.
                        drop(stack);
                        match socket.recv_from(&mut buf) {
                            Ok((n, from)) if from.ip() == remote.ip() => {
                                if process_datagram(
                                    &buf[..n],
                                    remote,
                                    self.nat_t,
                                    false,
                                    &socket,
                                    &mut handshake,
                                    &mut esp,
                                    &mut pending_dpd,
                                    &mut incoming,
                                    mtu,
                                )? {
                                    return Ok(());
                                }
                            }
                            Ok(_) => {}
                            Err(err) if transient(&err) => {}
                            Err(err) => return Err(err.into()),
                        }
                        continue;
                    }
                }
                if !self.active() {
                    break;
                }
                let (packets, replies, changed) = stack.poll(incoming.drain(..));
                if changed {
                    self.changed.notify_all();
                }
                let delay = if packets.len() >= stack::MAX_BURST {
                    Duration::ZERO
                } else {
                    self.wake.arm(stack.next_poll(), POLL)
                };
                (packets, replies, delay)
            };
            let polled = Instant::now();
            for packet in &mut packets {
                if !self.active() {
                    return Ok(());
                }
                if packet.len() > mtu {
                    return Err(Error::protocol("IKEv2 IP packet exceeds MTU"));
                }
                let sealed = if let Some(old) = esp.outbound_old.as_mut() {
                    old.seal(packet)
                } else {
                    esp.active.seal(packet)
                }
                .map_err(|e| Error::protocol(format!("IKEv2 ESP: {e}")))?;
                if self.nat_t {
                    socket.send_to(&sealed, remote)?;
                } else {
                    raw_esp
                        .as_ref()
                        .ok_or_else(|| Error::network("IKEv2 raw ESP socket is not available"))?
                        .send(&sealed)?;
                }
                last_activity = Instant::now();
            }
            for reply in deliveries {
                if !self.active() {
                    return Ok(());
                }
                reply.deliver();
            }
            if !self.active() {
                continue;
            }
            let (udp_ready, raw_ready) = self.wake.readable_pair(
                &socket,
                raw_esp.as_ref().map(RawEspSocket::socket),
                delay.saturating_sub(polled.elapsed()),
            )?;
            if !self.active() || (!udp_ready && !raw_ready) {
                continue;
            }
            if udp_ready {
                for index in 0..batch {
                    if !self.active() || (index != 0 && !queued(&socket)?) {
                        break;
                    }
                    match socket.recv_from(&mut buf) {
                        Ok((n, from)) if from.ip() == remote.ip() => {
                            if process_datagram(
                                &buf[..n],
                                remote,
                                self.nat_t,
                                false,
                                &socket,
                                &mut handshake,
                                &mut esp,
                                &mut pending_dpd,
                                &mut incoming,
                                mtu,
                            )? {
                                return Ok(());
                            }
                            last_activity = Instant::now();
                        }
                        Ok(_) => {}
                        Err(err) if transient(&err) => break,
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            if raw_ready && let (Some(raw), Some(raw_buf)) = (raw_esp.as_ref(), raw_buf.as_mut()) {
                for _ in 0..batch {
                    if !self.active() {
                        break;
                    }
                    match raw.recv(raw_buf) {
                        Ok(Some(packet)) => {
                            if process_datagram(
                                &packet,
                                remote,
                                false,
                                true,
                                &socket,
                                &mut handshake,
                                &mut esp,
                                &mut pending_dpd,
                                &mut incoming,
                                mtu,
                            )? {
                                return Ok(());
                            }
                            last_activity = Instant::now();
                        }
                        Ok(None) => break,
                        Err(err) if transient(&err) => break,
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            if self.nat_t && last_activity.elapsed() >= Duration::from_secs(15) {
                // RFC 3948 NAT keepalive: a single 0xFF octet keeps the UDP
                // mapping alive without looking like an ESP or IKE packet.
                socket.send_to(&[0xff], remote)?;
                last_activity = Instant::now();
            }
        }
        Ok(())
    }
}

impl Drop for Ikev2Outbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl OutboundProxy for Ikev2Outbound {
    fn connect(&self) -> Result<()> {
        self.connected(Instant::now() + SETUP, &CancellationToken::new())
            .map(drop)
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(link) = self.link.lock().take() {
            link.stop();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Ikev2(self))
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let deadline = Instant::now() + SETUP;
        let remote = self.destination(target, deadline)?;
        let link = self.connected(deadline, &CancellationToken::new())?;
        link.exchange(remote, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let link = self.connected(deadline, &CancellationToken::new())?;
        link.submit(target, data, sink, || self.destination(target, deadline))
    }

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let deadline = Instant::now() + probe.remaining()?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let remote = self.destination(&target, deadline)?;
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
        let stream = link.tcp(remote, deadline, &token, Some(deadline))?;
        probe.finish_stream(Box::new(stream))
    }

    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }

    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
    ) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let token = cancellation_for(connection.as_ref());
        let peer = self.destination(&target, deadline)?;
        let link = self.connected(deadline, &token)?;
        let stream = link.tcp(peer, deadline, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(peer.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ikev2::esp::EspKeys;
    use crate::protocol::ikev2::params::{ChildKeys, Encryption, Prf, Suite};
    use nextjson::Value;
    use std::collections::HashMap;

    #[test]
    fn rekeyed_child_sa_defers_outbound_switch_until_confirmed() {
        let suite = Suite {
            encryption: Encryption::AesGcm128,
            prf: Prf::HmacSha256,
            integrity: None,
            dh_group: None,
        };
        let enc = suite.encryption.key_material_len();
        let pair = |seed: u8| {
            let child = ChildKeys {
                ei: vec![seed; enc],
                er: vec![seed + 1; enc],
                ai: Vec::new(),
                ar: Vec::new(),
            };
            (
                EspKeys::from_child(&suite, &child),
                EspKeys::responder(&suite, &child),
            )
        };
        let (old_init, old_resp) = pair(1);
        let (new_init, new_resp) = pair(3);
        let mut inner = vec![0u8; 36];
        inner[0] = 0x45;

        let old = EspSa::new(0x1111_1111, 0x2222_2222, old_resp);
        let new = EspSa::new(0x3333_3333, 0x4444_4444, new_resp);
        let mut esp = EspState::new(old);
        esp.install_rekeyed(new);

        // Outbound keeps using the replaced SA until the peer proves the new
        // keys are installed (incoming new ESP or DELETE for the old Child SA).
        let sealed = esp.outbound_old.as_mut().unwrap().seal(&inner).unwrap();
        assert_eq!(
            u32::from_be_bytes(sealed[..4].try_into().unwrap()),
            0x2222_2222
        );

        let mut peer_old = EspSa::new(0x2222_2222, 0x1111_1111, old_init);
        let old_packet = peer_old.seal(&inner).unwrap();
        assert_eq!(esp.open(&old_packet).unwrap(), inner);

        assert!(!esp.handle_deleted_spis(&[0x2222_2222]));
        assert!(esp.outbound_old.is_none());

        let mut peer_new = EspSa::new(0x4444_4444, 0x3333_3333, new_init);
        let new_packet = peer_new.seal(&inner).unwrap();
        assert_eq!(esp.open(&new_packet).unwrap(), inner);

        assert!(esp.handle_deleted_spis(&[0x4444_4444]));
    }

    fn interop_config(auth: &str) -> OutboundConfig {
        let server =
            std::env::var("CORDUIT_STRONGSWAN_SERVER").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port_var = format!("CORDUIT_STRONGSWAN_{}_PORT", auth.to_ascii_uppercase());
        let port = std::env::var(&port_var)
            .unwrap_or_else(|_| panic!("set {port_var} to the forwarded strongSwan UDP port"))
            .parse::<u16>()
            .expect("valid strongSwan port");
        let mut options = HashMap::new();
        let default_client_id = if auth == "cert" {
            "client-cert.example.com"
        } else {
            "client.example.com"
        };
        options.insert(
            "local-id".to_string(),
            Value::from(
                std::env::var("CORDUIT_STRONGSWAN_CLIENT_ID")
                    .unwrap_or_else(|_| default_client_id.to_string()),
            ),
        );
        options.insert(
            "server-id".to_string(),
            Value::from(
                std::env::var("CORDUIT_STRONGSWAN_SERVER_ID")
                    .unwrap_or_else(|_| "vpn.example.com".to_string()),
            ),
        );
        let nat_t = std::env::var("CORDUIT_STRONGSWAN_NAT_T")
            .map(|value| {
                !matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(true);
        options.insert("nat-t".to_string(), Value::from(nat_t));
        options.insert("mtu".to_string(), Value::from(1400u64));
        match auth {
            "psk" => {
                options.insert("auth".to_string(), Value::from("psk"));
                options.insert(
                    "psk".to_string(),
                    Value::from(
                        std::env::var("CORDUIT_STRONGSWAN_PSK_SECRET")
                            .unwrap_or_else(|_| "test-psk-secret".to_string()),
                    ),
                );
            }
            "cert" => {
                options.insert("auth".to_string(), Value::from("cert"));
                for (name, env_name) in [
                    ("client-cert", "CORDUIT_STRONGSWAN_CLIENT_CERT"),
                    ("client-key", "CORDUIT_STRONGSWAN_CLIENT_KEY"),
                    ("ca-cert", "CORDUIT_STRONGSWAN_CA_CERT"),
                ] {
                    options.insert(
                        name.to_string(),
                        Value::from(
                            std::env::var(env_name).unwrap_or_else(|_| panic!("set {env_name}")),
                        ),
                    );
                }
            }
            "eap" => {
                options.insert("auth".to_string(), Value::from("eap"));
                options.insert(
                    "username".to_string(),
                    Value::from(
                        std::env::var("CORDUIT_STRONGSWAN_EAP_USER")
                            .unwrap_or_else(|_| "User".to_string()),
                    ),
                );
                options.insert(
                    "password".to_string(),
                    Value::from(
                        std::env::var("CORDUIT_STRONGSWAN_EAP_PASSWORD")
                            .unwrap_or_else(|_| "clientPass".to_string()),
                    ),
                );
                options.insert(
                    "ca-cert".to_string(),
                    Value::from(
                        std::env::var("CORDUIT_STRONGSWAN_CA_CERT")
                            .unwrap_or_else(|_| panic!("set CORDUIT_STRONGSWAN_CA_CERT")),
                    ),
                );
            }
            other => panic!("unknown interop auth mode {other}"),
        }
        OutboundConfig {
            outbound_type: crate::engine::config::OutboundType::Ikev2,
            tag: format!("IKEV2-STRONGSWAN-{}", auth.to_ascii_uppercase()),
            server: Some(server),
            port: Some(port),
            options,
        }
    }

    fn run_interop(auth: &str) {
        let target: SocketAddr = std::env::var("CORDUIT_STRONGSWAN_TARGET")
            .unwrap_or_else(|_| "10.0.0.1:9999".to_string())
            .parse()
            .expect("valid target address");
        let outbound = Ikev2Outbound::new(interop_config(auth))
            .unwrap_or_else(|e| panic!("IKEv2 {auth} config: {e}"));
        outbound
            .connect()
            .unwrap_or_else(|e| panic!("IKEv2 {auth} connect: {e}"));
        let reply = outbound
            .relay_udp_packet(&TargetAddr::Ip(target), b"ping")
            .unwrap_or_else(|e| panic!("IKEv2 {auth} UDP relay: {e}"));
        assert_eq!(reply, b"ping");
        let http_url = std::env::var("CORDUIT_STRONGSWAN_HTTP_URL")
            .unwrap_or_else(|_| "http://10.0.0.1:8080/".to_string());
        outbound
            .test_http_latency(&http_url, Duration::from_secs(8))
            .unwrap_or_else(|e| panic!("IKEv2 {auth} HTTP over ESP: {e}"));
        outbound.disconnect().unwrap();
    }

    #[test]
    #[ignore = "requires strongSwan with CORDUIT_STRONGSWAN_PSK_PORT"]
    fn ikev2_psk_interop_with_strongswan() {
        run_interop("psk");
    }

    #[test]
    #[ignore = "requires strongSwan with CORDUIT_STRONGSWAN_CERT_PORT and cert env vars"]
    fn ikev2_cert_interop_with_strongswan() {
        run_interop("cert");
    }

    #[test]
    #[ignore = "requires strongSwan with CORDUIT_STRONGSWAN_EAP_PORT and EAP env vars"]
    fn ikev2_eap_interop_with_strongswan() {
        run_interop("eap");
    }

    #[test]
    #[ignore = "requires strongSwan session config with short rekey/DPD timers"]
    fn ikev2_session_control_interop_with_strongswan() {
        let target: SocketAddr = std::env::var("CORDUIT_STRONGSWAN_TARGET")
            .unwrap_or_else(|_| "10.0.0.1:9999".to_string())
            .parse()
            .expect("valid target address");
        let seconds = std::env::var("CORDUIT_STRONGSWAN_SESSION_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(18);
        let outbound = Ikev2Outbound::new(interop_config("psk"))
            .unwrap_or_else(|e| panic!("IKEv2 session config: {e}"));
        outbound
            .connect()
            .unwrap_or_else(|e| panic!("IKEv2 session connect: {e}"));
        // Stay idle long enough for the responder's DPD probe; the driver
        // must answer the encrypted INFORMATIONAL request.
        std::thread::sleep(Duration::from_secs(5));
        let reply = outbound
            .relay_udp_packet(&TargetAddr::Ip(target), b"ping")
            .unwrap_or_else(|e| panic!("IKEv2 UDP relay after DPD idle: {e}"));
        assert_eq!(reply, b"ping");
        // Keep exchanging traffic across one or more Child SA rekeys.
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut pings = 0u32;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1500));
            let reply = outbound
                .relay_udp_packet(&TargetAddr::Ip(target), b"ping")
                .unwrap_or_else(|e| panic!("IKEv2 UDP relay during rekey: {e}"));
            assert_eq!(reply, b"ping");
            pings += 1;
        }
        assert!(pings >= 2, "expected repeated traffic across the rekey");
        outbound.disconnect().unwrap();
    }

    #[test]
    #[ignore = "requires strongSwan config with a short IKE SA rekey timer"]
    fn ikev2_ike_rekey_interop_with_strongswan() {
        let target: SocketAddr = std::env::var("CORDUIT_STRONGSWAN_TARGET")
            .unwrap_or_else(|_| "10.0.0.1:9999".to_string())
            .parse()
            .expect("valid target address");
        let seconds = std::env::var("CORDUIT_STRONGSWAN_IKE_REKEY_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(26);
        let outbound = Ikev2Outbound::new(interop_config("psk"))
            .unwrap_or_else(|e| panic!("IKEv2 rekey config: {e}"));
        let token = CancellationToken::new();
        let original = outbound
            .connected(Instant::now() + SETUP, &token)
            .unwrap_or_else(|e| panic!("IKEv2 rekey connect: {e}"));
        // Wait through a responder DPD probe, then exchange traffic across
        // multiple responder-initiated IKE SA and Child SA rekeys. The live
        // Link must be the same generation throughout: a dropped or torn-down
        // link would silently reconnect with a different Arc.
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut pings = 0u32;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1500));
            let reply = outbound
                .relay_udp_packet(&TargetAddr::Ip(target), b"ping")
                .unwrap_or_else(|e| panic!("IKEv2 UDP relay during IKE rekey: {e}"));
            assert_eq!(reply, b"ping");
            let current = outbound
                .connected(Instant::now() + SETUP, &token)
                .unwrap_or_else(|e| panic!("IKEv2 link after rekey: {e}"));
            assert!(
                Arc::ptr_eq(&original, &current),
                "IKE SA rekey reconnected instead of keeping the tunnel link"
            );
            pings += 1;
        }
        assert!(pings >= 4, "expected repeated traffic across IKE rekey");
        outbound.disconnect().unwrap();
    }
}
