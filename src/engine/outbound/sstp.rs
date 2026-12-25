//! Native SSTP (MS-SSTP v1) client outbound over verified TLS, PPP
//! (LCP + PAP / MS-CHAPv2 / EAP-MSCHAPv2 + IPCP and optional IPv6CP), and the shared in-process
//! IP stack for TCP/UDP relay.

use super::ip_stack::{IpLink, ipv4_destination};

use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::transient;
use crate::common::socket::{resolve_destination, resolve_host};
use crate::common::stream::handshake::{Handshake, interrupt};
use crate::common::stream::{BoxStream, PrefixedStream};
use crate::engine::config::OutboundConfig;
use crate::engine::config::vpn_options::sstp::{Ipv6Mode, Options, accepts_address, accepts_hop};
use crate::engine::error::{Error, Result};
use crate::protocol::sstp::message_type;
use crate::protocol::sstp::ppp::{self as ppp_mod, PppClient, PppFrame};
use crate::protocol::sstp::{
    self, ControlMessage, SstpStream, call_connect_request, call_connected, certificate_hash,
    message_type as msg, parse_connect_ack, select_hash_protocol,
};
use crate::protocol::tls::{ClientConfig, TlsConnector};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(25);
const READ_POLL: Duration = Duration::from_millis(5);
const RETRANSMIT: Duration = Duration::from_secs(2);

pub struct SstpOutbound {
    tag: String,
    options: Options,
    ipv6_identifier: Option<u64>,
    link: Mutex<Option<Arc<Link>>>,
}

pub(super) struct Link {
    inner: Arc<IpLink>,
}

impl std::ops::Deref for Link {
    type Target = Arc<IpLink>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    crate::common::stream::handshake::left(deadline).map_err(Error::from)
}

fn check_setup(cancel: &CancellationToken, network: u64) -> Result<()> {
    if cancel.is_cancelled() || network != generation() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "SSTP connection cancelled",
        )
        .into());
    }
    Ok(())
}

fn random_guid() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| Error::network(format!("SSTP correlation ID entropy: {e}")))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

fn http_upgrade(mut stream: BoxStream, host: &str, deadline: Instant) -> Result<BoxStream> {
    let mut io = Handshake {
        io: &mut *stream,
        end: deadline,
    };
    let request = format!(
        "SSTP_DUPLEX_POST /sra_{{BA195980-CD49-458b-9E23-C84EE0ADCD75}}/ HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Length: 18446744073709551615\r\n\
         SSTPCORRELATIONID: {{{}}}\r\n\r\n",
        random_guid()?
    );
    io.write_all(request.as_bytes())?;
    io.flush()?;
    let prefix = super::http::read_head(&mut io, deadline, |status, _| {
        if status != 200 {
            return Err(super::http::connect_failure(
                status,
                format!("SSTP HTTP upgrade refused with status {status}"),
            ));
        }
        Ok(())
    })?;
    stream.set_read_timeout(Some(remaining(deadline)?.min(Duration::from_secs(1))))?;
    stream.set_write_timeout(Some(remaining(deadline)?.min(Duration::from_secs(15))))?;
    Ok(if prefix.is_empty() {
        stream
    } else {
        Box::new(PrefixedStream::new(prefix, stream))
    })
}

impl SstpOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let options = Options::parse(&config)?;
        let ipv6_identifier = if options.ipv6.is_some() {
            let mut identifier = [0; 8];
            getrandom::fill(&mut identifier)
                .map_err(|e| Error::network(format!("SSTP IPv6CP entropy: {e}")))?;
            identifier[0] &= !0x02;
            Some(u64::from_be_bytes(identifier).max(1))
        } else {
            None
        };
        Ok(Self {
            tag: config.tag,
            options,
            ipv6_identifier,
            link: Mutex::new(None),
        })
    }

    fn destination(&self, target: &TargetAddr, deadline: Instant) -> Result<SocketAddr> {
        let ipv6 = self.options.ipv6;
        if ipv6.is_none() {
            return ipv4_destination(target, deadline);
        }
        let valid = |address: &SocketAddr| accepts_address(ipv6, *address);
        match target {
            TargetAddr::Ip(address) => Some(*address).filter(valid),
            TargetAddr::Domain(host, port) => {
                resolve_destination(host, *port, remaining(deadline)?)?
                    .into_iter()
                    .find(valid)
            }
        }
        .ok_or_else(|| {
            Error::protocol("SSTP target requires a unicast address in a configured family")
        })
    }

    pub(super) fn connected(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Arc<Link>> {
        let network = crate::common::socket::transport::begin_dial();
        let mut current = loop {
            check_setup(cancel, network)?;
            if let Some(guard) = self
                .link
                .try_lock_for(remaining(deadline)?.min(Duration::from_millis(100)))
            {
                break guard;
            }
        };
        check_setup(cancel, network)?;
        if let Some(link) = current.as_ref().filter(|link| link.reusable()) {
            return Ok(link.clone());
        }
        if let Some(old) = current.take() {
            old.stop();
        }
        let endpoints = resolve_host(
            &self.options.server,
            self.options.port,
            remaining(deadline)?,
        )?;
        let mut failure = Error::network("SSTP endpoint unavailable");
        for (index, endpoint) in endpoints.iter().enumerate() {
            check_setup(cancel, network)?;
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let share = left / (endpoints.len() - index) as u32;
            let attempt_end = deadline.min(Instant::now() + share);
            let result = self.establish(*endpoint, attempt_end, cancel, network);
            check_setup(cancel, network)?;
            match result {
                Ok((stream, assigned, ppp)) => {
                    remaining(attempt_end)?;
                    let mtu = self.options.mtu.min(usize::from(ppp.transmit_mru()));
                    let receive_mru = usize::from(ppp.receive_mru());
                    let inner = match ppp.ipv6_link_local() {
                        Some(link_local) => {
                            let ipv6 = match self.options.ipv6 {
                                Some(Ipv6Mode::Static(address)) => Some(address),
                                _ => None,
                            };
                            IpLink::with_ppp_ipv6(assigned, ipv6, link_local, mtu, network)?
                        }
                        None => IpLink::new(assigned.into(), mtu, network),
                    };
                    let link = Arc::new(Link {
                        inner: Arc::new(inner),
                    });
                    let worker = link.clone();
                    std::thread::Builder::new()
                        .name("corduit-sstp".into())
                        .stack_size(crate::common::stream::RELAY_THREAD_STACK)
                        .spawn(move || {
                            struct Guard(Arc<Link>);
                            impl Drop for Guard {
                                fn drop(&mut self) {
                                    self.0.stop();
                                }
                            }
                            let guard = Guard(worker);
                            if let Err(err) = guard.0.drive(stream, ppp, receive_mru) {
                                tracing::debug!(%err, "SSTP driver stopped");
                            }
                        })?;
                    *current = Some(link.clone());
                    return Ok(link);
                }
                Err(err) if err.denied() => return Err(err),
                Err(_) if Instant::now() >= attempt_end => {
                    failure = std::io::Error::from(std::io::ErrorKind::TimedOut).into()
                }
                Err(err) if err.retryable_dial() => failure = err,
                Err(err) => return Err(err),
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
    ) -> Result<(SstpStream<BoxStream>, Ipv4Addr, PppClient)> {
        let tcp = crate::common::socket::connect(
            &server,
            remaining(deadline)?.min(Duration::from_secs(15)),
        )?;
        let _guard = interrupt(&tcp, deadline, cancel)?;
        super::tcp::check_cancelled(cancel)?;
        let timeout = remaining(deadline)?.min(Duration::from_secs(15));
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        let connector = TlsConnector::new(ClientConfig {
            server_name: Some(self.options.sni.clone()),
            alpn: Vec::new(),
            skip_cert_verify: false,
            enable_sni: true,
        })
        .map_err(crate::engine::tls::handshake_error)?;
        let (stream, peer_cert) = connector
            .connect_capture(tcp, &self.options.sni, &self.options.roots)
            .map_err(crate::engine::tls::handshake_error)?;
        let peer_cert = peer_cert.ok_or_else(|| Error::Tls {
            message: "SSTP server presented no certificate".into(),
            source: None,
        })?;
        let host = if self.options.sni.contains(':') {
            format!("[{}]", self.options.sni)
        } else {
            self.options.sni.clone()
        };
        let stream = http_upgrade(stream, &host, deadline)?;
        let mut sstp = SstpStream::new(stream);
        sstp.inner_mut()
            .write_all(&call_connect_request())
            .and_then(|()| sstp.inner_mut().flush())
            .map_err(|e| Error::network_io("SSTP connect request failed", e))?;
        let mut ack: Option<sstp::ConnectAck> = None;
        let mut ppp: Option<PppClient> = None;
        let mut call_bound = false;
        let mut last_send = Instant::now();
        loop {
            check_setup(cancel, network)?;
            if Instant::now() >= deadline {
                return Err(Error::network("SSTP handshake timed out"));
            }
            if last_send.elapsed() >= RETRANSMIT
                && let Some(ppp_state) = ppp.as_ref()
            {
                let pending = ppp_state.pending_requests();
                if !pending.is_empty() {
                    for frame in &pending {
                        sstp.write_data(&frame.encode())
                            .map_err(|e| Error::network_io("SSTP resend failed", e))?;
                    }
                    last_send = Instant::now();
                }
            }
            let frame = match sstp.read_frame() {
                Ok(frame) => frame,
                Err(err) if transient(&err) => continue,
                Err(err) => {
                    return Err(Error::network_io("SSTP handshake read failed", err));
                }
            };
            if frame.control {
                let message = ControlMessage::decode(&frame)
                    .map_err(|e| Error::protocol(format!("SSTP control: {e}")))?;
                match message.msg_type {
                    msg::CALL_CONNECT_ACK => {
                        if ack.is_some() {
                            continue;
                        }
                        let parsed = parse_connect_ack(&frame)
                            .map_err(|e| Error::protocol(format!("SSTP ACK: {e}")))?;
                        let (mut client, initial) = PppClient::new(
                            self.options.auth,
                            &self.options.username,
                            &self.options.password,
                            self.options.mtu as u16,
                        )
                        .map_err(|e| Error::protocol(format!("SSTP PPP entropy: {e}")))?;
                        if let Some(address) = self.options.local_address {
                            client
                                .request_ipv4(address)
                                .map_err(|_| Error::config("Invalid SSTP local address"))?;
                        }
                        if let Some(identifier) = self.ipv6_identifier {
                            client
                                .enable_ipv6cp(identifier)
                                .map_err(|e| Error::protocol(format!("SSTP IPv6CP: {e}")))?;
                        }
                        for ppp_frame in &initial {
                            sstp.write_data(&ppp_frame.encode())
                                .map_err(|e| Error::network_io("SSTP LCP request failed", e))?;
                        }
                        // Sending the connect request counts as activity; the
                        // LCP retransmit timer starts now.
                        last_send = Instant::now();
                        ack = Some(parsed);
                        ppp = Some(client);
                    }
                    msg::CALL_CONNECT_NAK | msg::CALL_ABORT | msg::CALL_DISCONNECT => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "SSTP server refused the connection",
                        )
                        .into());
                    }
                    msg::ECHO_REQUEST => {
                        let _ = sstp.write_control(&ControlMessage {
                            msg_type: msg::ECHO_RESPONSE,
                            attributes: Vec::new(),
                        });
                    }
                    _ => {}
                }
            } else if let (Some(ack), Some(ppp_state)) = (ack.as_ref(), ppp.as_mut()) {
                let ppp_frame = PppFrame::decode_owned(frame.payload)
                    .map_err(|e| Error::protocol(format!("SSTP PPP frame: {e}")))?;
                let out = ppp_state
                    .on_frame(&ppp_frame)
                    .map_err(|e| Error::protocol(format!("SSTP PPP negotiation: {e}")))?;
                let failure = ppp_state.failed().then(|| {
                    if ppp_state.hlak().is_some() {
                        Error::protocol("SSTP PPP network negotiation failed")
                    } else {
                        Error::auth("SSTP PPP authentication failed")
                    }
                });
                // MS-SSTP binds the authenticated PPP call before the network
                // control protocols open. Some peers wait for it before NCP.
                if !call_bound && let Some(hlak) = out.hlak {
                    let hash_protocol = select_hash_protocol(ack.hash_mask)
                        .map_err(|e| Error::protocol(format!("SSTP hash selection: {e}")))?;
                    let cert_hash = certificate_hash(&peer_cert, hash_protocol)
                        .map_err(|e| Error::protocol(format!("SSTP certificate hash: {e}")))?;
                    let connected = call_connected(&ack.nonce, hash_protocol, &cert_hash, &hlak)
                        .map_err(|e| Error::protocol(format!("SSTP crypto binding: {e}")))?;
                    sstp.inner_mut()
                        .write_all(&connected)
                        .and_then(|()| sstp.inner_mut().flush())
                        .map_err(|e| Error::network_io("SSTP call connected failed", e))?;
                    call_bound = true;
                }
                for send in &out.frames {
                    if let Err(error) = sstp.write_data(&send.encode()) {
                        return Err(failure
                            .unwrap_or_else(|| Error::network_io("SSTP PPP send failed", error)));
                    }
                }
                if let Some(error) = failure {
                    return Err(error);
                }
                if !out.frames.is_empty() {
                    last_send = Instant::now();
                }
                if out.established {
                    let assigned = out
                        .assigned_ip
                        .ok_or_else(|| Error::network("SSTP server assigned no IPv4 address"))?;
                    sstp.inner_mut().set_read_timeout(Some(READ_POLL))?;
                    sstp.inner_mut()
                        .set_write_timeout(Some(Duration::from_secs(15)))?;
                    let ppp = ppp.take().unwrap();
                    // Keep partial or coalesced frames read with the last NCP ACK.
                    return Ok((sstp, assigned, ppp));
                }
            }
        }
    }
}

impl Link {
    pub(super) fn reusable(&self) -> bool {
        self.active()
    }

    fn drive(&self, mut sstp: SstpStream<BoxStream>, mut ppp: PppClient, mtu: usize) -> Result<()> {
        let ipv6 = ppp.ipv6_link_local().is_some();
        let mut incoming: Vec<Vec<u8>> = Vec::new();
        while self.active() {
            let (mut packets, deliveries) = {
                let mut stack = self.stack.lock();
                if !self.active() {
                    break;
                }
                let (packets, replies, changed) = stack.poll(incoming.drain(..));
                if changed {
                    self.changed.notify_all();
                }
                (packets, replies)
            };
            for packet in &mut packets {
                if !self.active() {
                    return Ok(());
                }
                sstp.write_ip(packet)
                    .map_err(|e| Error::network_io("SSTP send failed", e))?;
            }
            for reply in deliveries {
                reply.deliver();
            }
            let frame = match sstp.read_frame() {
                Ok(frame) => frame,
                Err(err) if transient(&err) => continue,
                Err(err) => return Err(Error::network(format!("SSTP stream read failed: {err}"))),
            };
            if frame.control {
                let message = match ControlMessage::decode(&frame) {
                    Ok(message) => message,
                    Err(_) => continue,
                };
                match message.msg_type {
                    message_type::ECHO_REQUEST => {
                        let _ = sstp.write_control(&ControlMessage {
                            msg_type: message_type::ECHO_RESPONSE,
                            attributes: Vec::new(),
                        });
                    }
                    message_type::CALL_DISCONNECT => {
                        let _ = sstp.write_control(&ControlMessage {
                            msg_type: message_type::CALL_DISCONNECT_ACK,
                            attributes: Vec::new(),
                        });
                        break;
                    }
                    message_type::CALL_ABORT => break,
                    _ => {}
                }
                continue;
            }
            let ppp_frame = match PppFrame::decode_owned(frame.payload) {
                Ok(frame) => frame,
                Err(_) => continue,
            };
            let version = match ppp_frame.protocol {
                ppp_mod::protocol::IPV4 => Some(4),
                ppp_mod::protocol::IPV6 if ipv6 => Some(6),
                ppp_mod::protocol::IPV6 => continue,
                _ => None,
            };
            if let Some(version) = version {
                if ppp_frame.payload.len() <= mtu
                    && ppp_frame.payload.first().is_some_and(|b| b >> 4 == version)
                {
                    incoming.push(ppp_frame.payload);
                }
                continue;
            }
            if let Ok(out) = ppp.on_frame(&ppp_frame) {
                for send in &out.frames {
                    sstp.write_data(&send.encode())?;
                }
                if ppp.failed() {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl Drop for SstpOutbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl super::RelayEntry for SstpOutbound {
    fn returns_ip_channel(&self) -> bool {
        true
    }

    fn accepts_next_hop(&self, next: &TargetAddr) -> bool {
        accepts_hop(self.options.ipv6, next)
    }

    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        super::tcp::check_cancelled(cancel)?;
        let deadline = end.min(Instant::now() + SETUP);
        remaining(deadline)?;
        let remote = self.destination(target, deadline)?;
        let link = self.connected(deadline, cancel)?;
        let channel = link.tcp(remote, deadline, cancel, None)?;
        channel.cancel_on(cancel);
        Ok(Box::new(channel))
    }
}

impl OutboundProxy for SstpOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }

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
        Some((self.options.server.clone(), self.options.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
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
        let target = TargetAddr::from(&probe);
        let remote = self.destination(&target, deadline)?;
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
        let stream = link.tcp(remote, deadline, &token, Some(deadline))?;
        probe.finish_stream(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::cert::CertificateAuthority;
    use crate::protocol::sstp::ppp::{
        PppFrame, code as ppp_code, ipcp_option, protocol as ppp_proto,
    };
    use crate::protocol::sstp::{
        self, Attribute, ControlMessage, SstpStream, attribute_id, encode_frame,
        message_type as smsg, verify_call_connected,
    };
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn fixture(port: u16) -> SstpOutbound {
        let mut config: OutboundConfig = nextjson::from_str(r#"{"type":"sstp","tag":"vpn","server":"127.0.0.1","sni":"localhost","auth":"pap","username":"u","password":"p"}"#).unwrap();
        config.port = Some(port);
        let mut out = SstpOutbound::new(config).unwrap();
        out.options
            .roots
            .push(crate::engine::outbound::test_tls::CERT.to_vec());
        out
    }

    fn accept_before(listener: &TcpListener, end: Instant) -> Arc<std::net::TcpStream> {
        listener.set_nonblocking(true).unwrap();
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(remaining(end).unwrap()))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(remaining(end).unwrap()))
                        .unwrap();
                    return Arc::new(socket);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("SSTP test did not connect: {e}"),
            }
        }
    }

    #[test]
    fn sstp_stalled_handshake_releases_the_link_lock_on_cancel_or_expiry() {
        for interrupt in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let out = fixture(listener.local_addr().unwrap().port());
            let token = CancellationToken::new();
            std::thread::scope(|scope| {
                let now = Instant::now();
                let end = now
                    + if interrupt {
                        SETUP
                    } else {
                        Duration::from_secs(1)
                    };
                let (tx, rx) = std::sync::mpsc::channel();
                let (out, token) = (&out, &token);
                scope.spawn(move || tx.send(out.connected(end, token).err().unwrap()).unwrap());
                let _stalled = accept_before(&listener, now + Duration::from_secs(3));
                if interrupt {
                    token.cancel();
                }
                let err = rx.recv_timeout(Duration::from_secs(3)).unwrap();
                if interrupt {
                    assert!(!err.retryable_dial());
                    assert_eq!(
                        err.io_cause().unwrap().kind(),
                        std::io::ErrorKind::NotConnected
                    );
                } else {
                    assert!(err.retryable_dial(), "{err}");
                }
                assert!(out.link.try_lock().unwrap().is_none());
            });
        }
    }

    #[test]
    fn sstp_retries_a_gateway_failure_then_stops_at_a_pap_refusal() {
        use crate::common::socket::{DialContext, HostResolver};
        use crate::engine::outbound::test_tls;
        use std::io::Read;
        struct Hosts([SocketAddr; 3]);
        impl HostResolver for Hosts {
            fn resolve(&self, name: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
                assert_eq!(name, "vpn.invalid");
                Ok(self.0.to_vec())
            }
        }
        let peers: [TcpListener; 3] =
            std::array::from_fn(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let dial = DialContext::new(
            Some(Arc::new(Hosts(
                peers.each_ref().map(|p| p.local_addr().unwrap()),
            ))),
            false,
        );
        let mut out = fixture(443);
        out.options.server = "vpn.invalid".into();
        let end = Instant::now() + Duration::from_secs(12);
        std::thread::scope(|scope| {
            let worker =
                scope.spawn(|| dial.scope(|| out.connected(end, &CancellationToken::new())));
            for (i, peer) in peers[..2].iter().enumerate() {
                let socket = accept_before(peer, end);
                let tls = test_tls::acceptor(b"")
                    .accept(socket.clone(), socket.clone())
                    .unwrap();
                let mut stream = crate::protocol::tls::TlsStream::new(tls, socket);
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 1024);
                }
                if i == 0 {
                    stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        .unwrap();
                    stream.flush().unwrap();
                    continue;
                }
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                stream.flush().unwrap();
                let mut wire = SstpStream::new(stream);
                assert_eq!(
                    encode_frame(&wire.read_frame().unwrap()).unwrap(),
                    call_connect_request()
                );
                let mut value = vec![0; 36];
                value[3] = sstp::HASH_PROTOCOL_SHA256;
                wire.write_control(&ControlMessage {
                    msg_type: smsg::CALL_CONNECT_ACK,
                    attributes: vec![Attribute {
                        id: attribute_id::CRYPTO_BINDING_REQ,
                        value,
                    }],
                })
                .unwrap();
                let mut lcp = PppFrame::decode(&wire.read_frame().unwrap().payload).unwrap();
                assert_eq!(lcp.protocol, ppp_proto::LCP);
                lcp.payload[0] = ppp_code::CONFIGURE_ACK;
                wire.write_data(&lcp.encode()).unwrap();
                wire.write_data(
                    &PppFrame::new(
                        ppp_proto::LCP,
                        ctrl(ppp_code::CONFIGURE_REQUEST, 1, &[3, 4, 0xc0, 0x23]),
                    )
                    .encode(),
                )
                .unwrap();
                assert_eq!(
                    PppFrame::decode(&wire.read_frame().unwrap().payload)
                        .unwrap()
                        .protocol,
                    ppp_proto::LCP
                );
                let pap = PppFrame::decode(&wire.read_frame().unwrap().payload).unwrap();
                assert_eq!(pap.protocol, ppp_proto::PAP);
                wire.write_data(
                    &PppFrame::new(ppp_proto::PAP, ctrl(3, pap.payload[1], b"\x07private"))
                        .encode(),
                )
                .unwrap();
            }
            let error = worker.join().unwrap().err().unwrap();
            assert!(
                matches!(error, Error::Auth { username: None, .. }),
                "{error}"
            );
            assert!(!error.to_string().contains("private"));
            peers[2].set_nonblocking(true).unwrap();
            assert_eq!(
                peers[2].accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = data.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if let [last] = remainder {
            sum += (*last as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn udp_reply(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut udp = Vec::with_capacity(udp_len);
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        let mut pseudo = src_ip.to_vec();
        pseudo.extend_from_slice(&dst_ip);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&udp);
        let csum = checksum(&pseudo);
        udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let s = checksum(&ip);
        ip[10..12].copy_from_slice(&s.to_be_bytes());
        ip.extend_from_slice(&udp);
        ip
    }

    type ParsedUdp = ([u8; 4], [u8; 4], u16, u16, Vec<u8>);

    fn parse_udp(packet: &[u8]) -> Option<ParsedUdp> {
        if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
            return None;
        }
        let ihl = (packet[0] & 0x0f) as usize * 4;
        if packet.len() < ihl + 8 {
            return None;
        }
        let mut src = [0u8; 4];
        src.copy_from_slice(&packet[12..16]);
        let mut dst = [0u8; 4];
        dst.copy_from_slice(&packet[16..20]);
        let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
        let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
        let len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
        if len < 8 || ihl + len > packet.len() {
            return None;
        }
        Some((
            src,
            dst,
            src_port,
            dst_port,
            packet[ihl + 8..ihl + len].to_vec(),
        ))
    }

    fn ctrl(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![code, id];
        out.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn parse_ctrl(payload: &[u8]) -> (u8, u8, Vec<u8>) {
        let len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        (payload[0], payload[1], payload[4..len].to_vec())
    }

    fn option_bytes(kind: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, (value.len() + 2) as u8];
        out.extend_from_slice(value);
        out
    }

    fn parse_options(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 2 <= data.len() {
            let kind = data[pos];
            let len = data[pos + 1] as usize;
            if len < 2 || pos + len > data.len() {
                break;
            }
            out.push((kind, data[pos + 2..pos + len].to_vec()));
            pos += len;
        }
        out
    }

    #[test]
    fn sstp_checks_authority_credentials_mtu_and_relay_addresses_before_dial() {
        use crate::engine::outbound::RelayEntry;
        let config: OutboundConfig = nextjson::from_str(r#"{"type":"sstp","tag":"vpn","server":"vpn.invalid","port":443,"auth":"pap","username":"u","password":"p","mtu":4087}"#).unwrap();
        for (key, value) in [
            ("mtu", nextjson::Value::from(4088u64)),
            ("mtu", nextjson::Value::from((1u64 << 32) + 1400)),
            ("password", "x".repeat(256).into()),
            ("auth-method", "mschapv2".into()),
            ("local-address", "10.0.0.1/33".into()),
            ("ipv6-address", "::ffff:192.0.2.1".into()),
            ("ipv6-address", "fe80::2".into()),
            ("ipv6-address", true.into()),
            ("sni", "invalid\r\nHost: other".into()),
        ] {
            let mut bad = config.clone();
            bad.options.insert(key.into(), value);
            assert!(SstpOutbound::new(bad).is_err(), "{key}");
        }
        let out = SstpOutbound::new(config).unwrap();
        assert!(out.accepts_next_hop(&TargetAddr::Ip("10.1.0.2:443".parse().unwrap())));
        assert!(!out.accepts_next_hop(&TargetAddr::Domain("exit.invalid".into(), 443)));
        for addr in [
            "[2001:db8::2]:443",
            "127.0.0.1:443",
            "224.0.0.1:443",
            "10.0.0.2:0",
        ] {
            assert!(!out.accepts_next_hop(&TargetAddr::Ip(addr.parse().unwrap())));
        }
        let mut ipv6 = nextjson::from_str::<OutboundConfig>(r#"{"type":"sstp","tag":"vpn","server":"vpn.invalid","port":443,"auth":"pap","username":"u","password":"p","ipv6-address":"link-local","mtu":1279}"#).unwrap();
        assert!(SstpOutbound::new(ipv6.clone()).is_err());
        ipv6.options.insert("mtu".into(), 1280u64.into());
        let out = SstpOutbound::new(ipv6).unwrap();
        assert!(out.accepts_next_hop(&TargetAddr::Ip("[fe80::1]:443".parse().unwrap())));
        assert!(!out.accepts_next_hop(&TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap())));
    }

    #[test]
    fn sstp_outbound_pap_data_path_over_tls() {
        sstp_pap_data_path(false);
    }

    #[test]
    fn sstp_outbound_ipv6cp_and_dual_stack_data_over_tls() {
        sstp_pap_data_path(true);
    }

    fn sstp_pap_data_path(ipv6: bool) {
        use super::super::ip_stack::Stack;
        use smoltcp::socket::tcp;
        use std::io::Read;
        use std::net::Ipv6Addr;
        let remote_global: Ipv6Addr = "2001:db8::9".parse().unwrap();
        let local_global: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let remote_link_local: Ipv6Addr = "fe80::9".parse().unwrap();
        let local_link_local: Ipv6Addr = "fe80::2".parse().unwrap();
        let (ca, _key) = CertificateAuthority::generate_with_key("SSTP Test CA").unwrap();
        let cert = ca
            .issue_server("localhost", &["localhost".into()], &[])
            .unwrap();
        let identity = cert.identity.clone();
        let ca_pem = ca.certificate_pem();
        let cert_der = cert.certificate_der.clone();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let server = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                let Ok((tcp, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                tcp.set_nonblocking(false).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
                let acceptor = courierust::courierust_tls::TlsAcceptor::new(
                    courierust::courierust_tls::ServerConfig {
                        identity: identity.clone(),
                        alpn: vec![],
                        min_version: courierust::courierust_tls::TlsVersion::Tls12,
                        max_version: courierust::courierust_tls::TlsVersion::Tls13,
                        session_ticket_key: None,
                        client_auth: None,
                    },
                );
                let raw = Arc::new(tcp);
                let tls = acceptor.accept(raw.clone(), raw.clone()).unwrap();
                let mut tls_stream = crate::protocol::tls::TlsStream::new(tls, raw.clone());
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    std::io::Read::read_exact(&mut tls_stream, &mut byte).unwrap();
                    head.push(byte[0]);
                }
                assert!(String::from_utf8_lossy(&head).starts_with("SSTP_DUPLEX_POST "));
                std::io::Write::write_all(
                    &mut tls_stream,
                    b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n",
                )
                .unwrap();
                std::io::Write::flush(&mut tls_stream).unwrap();
                raw.set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                let mut sstp = SstpStream::new(tls_stream);
                let nonce = [0x5au8; 32];
                let mut cert_hash = Vec::new();
                let mut sent_lcp_req = false;
                let mut sent_ipcp_req = false;
                let mut sent_nak = false;
                let mut bound = false;
                let mut sent_ipv6_request = false;
                let mut ipv6_acked = false;
                let mut tcp_peer = ipv6.then(|| {
                    let mut stack = Stack::new(remote_global.into(), 1400);
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; 4096]),
                        tcp::SocketBuffer::new(vec![0; 4096]),
                    );
                    socket.listen(8080).unwrap();
                    let handle = stack.test_sockets().add(socket);
                    (stack, handle)
                });
                let mut echo_received = false;
                let mut sample_message: Vec<u8> = Vec::new();
                loop {
                    if stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    let frame = match sstp.read_frame() {
                        Ok(frame) => frame,
                        Err(e) if transient(&e) => continue,
                        Err(_) => break,
                    };
                    if frame.control {
                        let Ok(message) = ControlMessage::decode(&frame) else {
                            break;
                        };
                        match message.msg_type {
                            smsg::ECHO_RESPONSE => echo_received = true,
                            smsg::CALL_CONNECT_REQUEST => {
                                let mut value = vec![0, 0, 0, 0x03];
                                value.extend_from_slice(&nonce);
                                let ack = ControlMessage {
                                    msg_type: smsg::CALL_CONNECT_ACK,
                                    attributes: vec![Attribute {
                                        id: attribute_id::CRYPTO_BINDING_REQ,
                                        value,
                                    }],
                                };
                                sstp.write_control(&ack).unwrap();
                                let hash_protocol = sstp::select_hash_protocol(0x03).unwrap();
                                cert_hash =
                                    sstp::certificate_hash(&cert_der, hash_protocol).unwrap();
                            }
                            smsg::CALL_CONNECTED => {
                                assert!(!bound);
                                let encoded = encode_frame(&frame).unwrap();
                                assert!(verify_call_connected(
                                    &encoded, &nonce, &cert_hash, &[0u8; 32]
                                ));
                                bound = true;
                            }
                            smsg::CALL_DISCONNECT | smsg::CALL_ABORT => break,
                            _ => {}
                        }
                        continue;
                    }
                    let Ok(ppp) = PppFrame::decode(&frame.payload) else {
                        continue;
                    };
                    match ppp.protocol {
                        ppp_proto::LCP => {
                            let (code, id, data) = parse_ctrl(&ppp.payload);
                            if code == ppp_code::CONFIGURE_REQUEST {
                                sstp.write_data(
                                    &PppFrame::new(
                                        ppp_proto::LCP,
                                        ctrl(ppp_code::CONFIGURE_ACK, id, &data),
                                    )
                                    .encode(),
                                )
                                .unwrap();
                                if !sent_lcp_req {
                                    sent_lcp_req = true;
                                    sstp.write_data(
                                        &PppFrame::new(
                                            ppp_proto::LCP,
                                            ctrl(
                                                ppp_code::CONFIGURE_REQUEST,
                                                1,
                                                &[3, 4, 0xc0, 0x23],
                                            ),
                                        )
                                        .encode(),
                                    )
                                    .unwrap();
                                }
                            }
                        }
                        ppp_proto::PAP => {
                            let (code, id, _) = parse_ctrl(&ppp.payload);
                            if code == 1 {
                                sstp.write_data(
                                    &PppFrame::new(ppp_proto::PAP, ctrl(2, id, &[])).encode(),
                                )
                                .unwrap();
                            }
                        }
                        ppp_proto::IPCP => {
                            assert!(bound, "network negotiation preceded SSTP binding");
                            let (code, id, data) = parse_ctrl(&ppp.payload);
                            if code == ppp_code::CONFIGURE_REQUEST {
                                let opts = parse_options(&data);
                                let requested = opts
                                    .iter()
                                    .find(|(k, _)| *k == ipcp_option::IP_ADDRESS)
                                    .map(|(_, v)| [v[0], v[1], v[2], v[3]])
                                    .unwrap_or([0; 4]);
                                if requested == [0, 0, 0, 0] && !sent_nak {
                                    sent_nak = true;
                                    let mut nak =
                                        option_bytes(ipcp_option::IP_ADDRESS, &[10, 0, 0, 2]);
                                    nak.extend_from_slice(&option_bytes(
                                        ipcp_option::PRIMARY_DNS,
                                        &[10, 0, 0, 1],
                                    ));
                                    sstp.write_data(
                                        &PppFrame::new(
                                            ppp_proto::IPCP,
                                            ctrl(ppp_code::CONFIGURE_NAK, id, &nak),
                                        )
                                        .encode(),
                                    )
                                    .unwrap();
                                    if !sent_ipcp_req {
                                        sent_ipcp_req = true;
                                        let opts =
                                            option_bytes(ipcp_option::IP_ADDRESS, &[10, 0, 0, 1]);
                                        sstp.write_data(
                                            &PppFrame::new(
                                                ppp_proto::IPCP,
                                                ctrl(ppp_code::CONFIGURE_REQUEST, 1, &opts),
                                            )
                                            .encode(),
                                        )
                                        .unwrap();
                                    }
                                } else {
                                    let mut batch = encode_frame(&sstp::Frame {
                                        control: false,
                                        payload: PppFrame::new(
                                            ppp_proto::IPCP,
                                            ctrl(ppp_code::CONFIGURE_ACK, id, &data),
                                        )
                                        .encode(),
                                    })
                                    .unwrap();
                                    batch.extend(sstp::simple_control(smsg::ECHO_REQUEST).unwrap());
                                    sstp.inner_mut().write_all(&batch).unwrap();
                                    sstp.inner_mut().flush().unwrap();
                                    if !sent_ipcp_req {
                                        sent_ipcp_req = true;
                                        let opts =
                                            option_bytes(ipcp_option::IP_ADDRESS, &[10, 0, 0, 1]);
                                        sstp.write_data(
                                            &PppFrame::new(
                                                ppp_proto::IPCP,
                                                ctrl(ppp_code::CONFIGURE_REQUEST, 1, &opts),
                                            )
                                            .encode(),
                                        )
                                        .unwrap();
                                    }
                                }
                            }
                        }
                        ppp_proto::IPV6CP if ipv6 => {
                            assert!(bound);
                            let (code, id, data) = parse_ctrl(&ppp.payload);
                            let desired = option_bytes(1, &2u64.to_be_bytes());
                            match code {
                                ppp_code::CONFIGURE_REQUEST => {
                                    let (response, options) = if sent_ipv6_request {
                                        assert_eq!(data, desired);
                                        (ppp_code::CONFIGURE_ACK, data)
                                    } else {
                                        (ppp_code::CONFIGURE_NAK, desired)
                                    };
                                    sstp.write_data(
                                        &PppFrame::new(
                                            ppp_proto::IPV6CP,
                                            ctrl(response, id, &options),
                                        )
                                        .encode(),
                                    )
                                    .unwrap();
                                    if !sent_ipv6_request {
                                        sent_ipv6_request = true;
                                        let peer = option_bytes(1, &9u64.to_be_bytes());
                                        sstp.write_data(
                                            &PppFrame::new(
                                                ppp_proto::IPV6CP,
                                                ctrl(ppp_code::CONFIGURE_REQUEST, 42, &peer),
                                            )
                                            .encode(),
                                        )
                                        .unwrap();
                                    }
                                }
                                ppp_code::CONFIGURE_ACK => {
                                    assert_eq!(
                                        (id, data),
                                        (42, option_bytes(1, &9u64.to_be_bytes()))
                                    );
                                    ipv6_acked = true;
                                }
                                _ => panic!("unexpected IPv6CP code {code}"),
                            }
                        }
                        ppp_proto::IPV6 if ipv6 => {
                            assert!(ipv6_acked);
                            let packet = &ppp.payload;
                            if packet[6] == 6 {
                                let (stack, handle) = tcp_peer.as_mut().unwrap();
                                let (mut packets, _, _) = stack.poll(std::iter::once(ppp.payload));
                                let socket = stack.test_sockets().get_mut::<tcp::Socket>(*handle);
                                if socket.can_recv() {
                                    let mut payload = [0; 8];
                                    let n = socket.recv_slice(&mut payload).unwrap();
                                    assert_eq!(socket.send_slice(&payload[..n]).unwrap(), n);
                                    packets.extend(stack.poll(std::iter::empty()).0);
                                }
                                for mut reply in packets {
                                    sstp.write_ip(&mut reply).unwrap();
                                }
                                continue;
                            }
                            assert_eq!((packet[0] >> 4, packet[6]), (6, 17));
                            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
                            let dst =
                                Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
                            assert!(
                                matches!((src, dst), (a, b) if (a, b) == (local_global, remote_global) || (a, b) == (local_link_local, remote_link_local))
                            );
                            let port = u16::from_be_bytes([packet[40], packet[41]]);
                            assert_eq!(&packet[48..], b"ping6");
                            let reply = crate::netstack::solidtcp::packet::build_ipv6_udp(
                                dst, src, 9999, port, b"pong6",
                            );
                            sstp.write_data(&PppFrame::new(ppp_proto::IPV6, reply).encode())
                                .unwrap();
                        }
                        ppp_proto::IPV4 => {
                            let payload = ppp.payload.clone();
                            if let Some((src_ip, dst_ip, src_port, dst_port, data)) =
                                parse_udp(&payload)
                            {
                                sample_message = data.clone();
                                let reply =
                                    udp_reply([10, 0, 0, 9], src_ip, dst_port, src_port, b"pong");
                                let _ = (src_ip, dst_ip);
                                sstp.write_data(&PppFrame::new(ppp_proto::IPV4, reply).encode())
                                    .unwrap();
                            }
                        }
                        _ => {}
                    }
                }
                if sample_message == b"ping" {
                    assert!(
                        echo_received,
                        "lost the frame coalesced with the last IPCP ACK"
                    );
                    if !ipv6 {
                        break;
                    }
                }
            }
        });
        let mut options = std::collections::HashMap::new();
        options.insert("username".to_string(), nextjson::Value::from("user"));
        options.insert("password".to_string(), nextjson::Value::from("pass"));
        options.insert("auth".to_string(), nextjson::Value::from("pap"));
        options.insert("ca-cert".to_string(), nextjson::Value::from(ca_pem));
        options.insert("sni".to_string(), nextjson::Value::from("localhost"));
        if ipv6 {
            options.insert("ipv6-address".into(), local_global.to_string().into());
        }
        let config = OutboundConfig {
            outbound_type: crate::engine::config::OutboundType::Sstp,
            tag: "SSTP".to_string(),
            server: Some("127.0.0.1".to_string()),
            port: Some(addr.port()),
            options,
        };
        let outbound = SstpOutbound::new(config).unwrap();
        let reply = outbound
            .relay_udp_packet(
                &TargetAddr::Ip(SocketAddr::new("10.0.0.9".parse().unwrap(), 9999)),
                b"ping",
            )
            .unwrap();
        assert_eq!(reply, b"pong");
        if ipv6 {
            for address in [remote_global, remote_link_local] {
                let target = TargetAddr::Ip((address, 9999).into());
                assert_eq!(
                    outbound.relay_udp_packet(&target, b"ping6").unwrap(),
                    b"pong6"
                );
            }
            let target = TargetAddr::Ip((remote_global, 8080).into());
            let cancel = CancellationToken::new();
            let mut stream = outbound
                .tcp_dialer()
                .unwrap()
                .dial_tcp(&cancel, &target)
                .unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream.write_all(b"tcp6").unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"tcp6");
        }
        outbound.disconnect().unwrap();
        stop.store(true, Ordering::Release);
        server.join().unwrap();
    }

    #[test]
    #[ignore = "requires an external SSTP server (e.g. accel-ppp) and CORDUIT_SSTP_PORT/CORDUIT_SSTP_CA_CERT"]
    fn sstp_interop_with_external_server() {
        let server =
            std::env::var("CORDUIT_SSTP_SERVER").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port = std::env::var("CORDUIT_SSTP_PORT")
            .expect("set CORDUIT_SSTP_PORT to the forwarded SSTP TLS port")
            .parse::<u16>()
            .expect("valid SSTP port");
        let auth = std::env::var("CORDUIT_SSTP_AUTH").unwrap_or_else(|_| "mschapv2".to_string());
        let mut options = std::collections::HashMap::new();
        options.insert(
            "username".to_string(),
            nextjson::Value::from(
                std::env::var("CORDUIT_SSTP_USER").unwrap_or_else(|_| "user".to_string()),
            ),
        );
        options.insert(
            "password".to_string(),
            nextjson::Value::from(
                std::env::var("CORDUIT_SSTP_PASS").unwrap_or_else(|_| "pass".to_string()),
            ),
        );
        options.insert("auth".to_string(), nextjson::Value::from(auth));
        options.insert(
            "sni".to_string(),
            nextjson::Value::from(
                std::env::var("CORDUIT_SSTP_SNI").unwrap_or_else(|_| "vpn.example.com".to_string()),
            ),
        );
        options.insert(
            "ca-cert".to_string(),
            nextjson::Value::from(
                std::env::var("CORDUIT_SSTP_CA_CERT").expect("set CORDUIT_SSTP_CA_CERT"),
            ),
        );
        if let Ok(address) = std::env::var("CORDUIT_SSTP_IPV6_ADDRESS") {
            options.insert("ipv6-address".into(), address.into());
        }
        let config = OutboundConfig {
            outbound_type: crate::engine::config::OutboundType::Sstp,
            tag: "SSTP-EXT".to_string(),
            server: Some(server),
            port: Some(port),
            options,
        };
        let target: SocketAddr = std::env::var("CORDUIT_SSTP_UDP_TARGET")
            .unwrap_or_else(|_| "10.126.126.1:9998".to_string())
            .parse()
            .expect("valid UDP target");
        let outbound =
            SstpOutbound::new(config).unwrap_or_else(|e| panic!("SSTP external config: {e}"));
        outbound
            .connect()
            .unwrap_or_else(|e| panic!("SSTP external connect: {e}"));
        let reply = outbound
            .relay_udp_packet(&TargetAddr::Ip(target), b"ping")
            .unwrap_or_else(|e| panic!("SSTP external UDP relay: {e}"));
        assert_eq!(reply, b"ping");
        let http_url = std::env::var("CORDUIT_SSTP_HTTP_URL")
            .unwrap_or_else(|_| "http://10.126.126.1:8081/".to_string());
        outbound
            .test_http_latency(&http_url, Duration::from_secs(8))
            .unwrap_or_else(|e| panic!("SSTP external HTTP over PPP: {e}"));
        outbound.disconnect().unwrap();
    }
}
