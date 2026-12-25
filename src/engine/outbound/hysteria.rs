//! Hysteria 1 outbound on the in-repo QUIC v1 transport.
//!
//! Hysteria 1 is not Hysteria 2 with a smaller version number: they are
//! different protocols sharing a name, a port convention and an author. v1
//! authenticates on a dedicated **control stream** with a struct-encoded
//! hello, opens one bi-stream per TCP connection, and relays UDP with
//! struct-encoded datagrams. v2 authenticates with an HTTP/3 `POST /auth` and
//! frames requests differently. Only the QUIC layer is common.
//!
//! Wire format (as implemented by `apernet/hysteria` v1.3.5, package
//! `core/cs`). Every integer is big-endian and every struct is packed with no
//! alignment padding, which is what Go's `struc` produces:
//!
//! ```text
//! control stream (the first bi-stream, opened by the client)
//!   [u8 version = 3]
//!   [u64 send_bps][u64 recv_bps][u16 auth_len][auth]        client hello
//!   <- [u8 ok][u64 send_bps][u64 recv_bps][u16 msg_len][msg]
//!
//! TCP (one bi-stream per connection)
//!   [u8 udp = 0][u16 host_len][host][u16 port]              client request
//!   <- [u8 ok][u32 udp_session_id][u16 msg_len][msg]        server response
//!   then raw bytes both ways on the same stream
//!
//! UDP (one long-lived bi-stream per session, QUIC datagrams for the data)
//!   session stream: [u8 udp = 1][u16 host_len][host][u16 port]
//!                   <- [u8 ok][u32 udp_session_id][u16 msg_len][msg]
//!   datagram:       [u32 session_id][u16 host_len][host][u16 port]
//!                   [u16 msg_id][u8 frag_id][u8 frag_count]
//!                   [u16 data_len][data]
//!   frag_count is 1 for an unfragmented message; fragments share msg_id.
//! ```
//!
//! # Honest scope
//!
//! * ALPN is `hysteria` — v1's own value. Offering v2's `h3` fails the
//!   handshake, because the server selects the protocol by name.
//! * `up`/`down` are advisory. The server uses them for its own accounting;
//!   this client does not shape to them, and Hysteria's Brutal congestion
//!   controller is not reimplemented (the transport runs its own AIMD).
//! * UDP requires peer DATAGRAM support and an accepted session stream.
//!   One reader dispatches reassembled replies by server-assigned session ID.
//! * **`faketcp` and `wechat` obfs are refused**, not ignored. They are
//!   alternative encapsulations of the UDP socket underneath (a fake TCP
//!   stream, WeChat's UDP shape). A server expecting one drops plain QUIC in
//!   silence, so a config naming one is a hard error carrying the reason.
//! * Enabling `disable-mtu-discovery` fails configuration validation.

mod udp;

use super::UdpReplySink;
use super::quic_relay::{Associations, ControlReader, UdpRelay, skip_field, validate_udp};
use super::quic_session::{QuicSession, SessionCache};
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
pub use crate::engine::config::quic_options::hysteria::HysteriaConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};
use crate::protocol::quic::{
    ClientConfig as QuicClientConfig, ClientConnection, PacketObfs, QuicRecvStream, QuicSendStream,
    QuicStreamPair, XPlus,
};
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info};

/// First byte of the control stream.
const PROTOCOL_VERSION: u8 = 3;
/// Maximum number of message bytes to drain before application data.
const MAX_MESSAGE: usize = 8192;
/// Bound on a control-plane read (server hello, per-stream response).
///
/// The QUIC connection stays alive while a silent server withholds the
/// hello, and those reads happen under the connection mutex — an unbounded
/// read would park every subsequent relay behind it forever.
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
// v1 rejects zero rates. The wire unit is bytes per second, whereas the
// profile uses decimal megabits per second. This is a negotiation setting.
const DEFAULT_RATE_MBPS: u64 = 100;
const BYTES_PER_MEGABIT: u64 = 125_000;

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| Error::network("Hysteria connection deadline exceeded"))
}

pub struct HysteriaOutbound {
    tag: String,
    udp_enabled: bool,
    hy_config: HysteriaConfig,
    connection: SessionCache<HysteriaConnection>,
    #[cfg(test)]
    pub(super) fixture_root: Option<&'static [u8]>,
}

/// An authenticated Hysteria 1 connection plus the control stream that keeps
/// it alive. Every `relay_tcp` opens a fresh bi-stream on it.
struct HysteriaConnection {
    conn: Arc<ClientConnection>,
    // Both halves must stay open for the lifetime of the session.
    _control_send: QuicSendStream,
    control_recv: Mutex<QuicRecvStream>,
    udp: Associations,
    message: Mutex<u16>,
    network: u64,
}

impl Drop for HysteriaOutbound {
    fn drop(&mut self) {
        super::quic_relay::wipe_credential(&mut self.hy_config.auth);
        if let Some(secret) = &mut self.hy_config.obfs {
            super::quic_relay::wipe_credential(secret);
        }
    }
}

impl HysteriaOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let hy_config = HysteriaConfig::parse(&config)?;
        debug!(
            "Creating Hysteria outbound: server={}:{}, alpn={}, obfs={:?}, up={:?}, down={:?}",
            hy_config.server,
            hy_config.port,
            hy_config.alpn,
            hy_config.obfs.is_some(),
            hy_config.up_mbps,
            hy_config.down_mbps
        );

        Ok(Self {
            udp_enabled: crate::engine::config::proxy_options::flag(&config, "udp", true)?,
            tag: config.tag,
            hy_config,
            connection: SessionCache::default(),
            #[cfg(test)]
            fixture_root: None,
        })
    }

    /// The parsed settings, for introspection and tests.
    pub fn hy_config(&self) -> &HysteriaConfig {
        &self.hy_config
    }

    fn build_quic_config(&self, socket_addr: SocketAddr) -> QuicClientConfig {
        let server_name = self
            .hy_config
            .sni
            .clone()
            .unwrap_or_else(|| self.hy_config.server.clone());

        let mut cfg = QuicClientConfig::new(socket_addr, server_name);
        #[cfg(test)]
        {
            cfg.fixture_root = self.fixture_root;
        }
        cfg.alpn = vec![self.hy_config.alpn.clone()];
        cfg.skip_cert_verify = self.hy_config.skip_cert_verify;
        cfg.idle_timeout = Duration::from_secs(30);
        // The reference client keeps the connection alive at two fifths of the
        // idle timeout. Ten seconds holds a NAT mapping open with no
        // measurable traffic.
        cfg.keep_alive_interval = Some(Duration::from_secs(10));
        cfg.max_concurrent_bidi_streams = 0;
        cfg.max_concurrent_uni_streams = 0;
        if let Some(password) = &self.hy_config.obfs {
            cfg.obfs = Some(Arc::new(PacketObfs::XPlus(XPlus::new(password.as_bytes()))));
        }
        cfg
    }

    fn get_or_create_connection(&self, timeout: Duration) -> Result<Arc<HysteriaConnection>> {
        let end = Instant::now() + timeout.min(CONNECTION_TIMEOUT);
        self.connection.get_or_connect(end, || {
            let (conn, network) = super::quic_relay::dial(
                "Hysteria",
                &self.hy_config.server,
                self.hy_config.port,
                end,
                |addr| self.build_quic_config(addr),
            )?;
            let control = self
                .authenticate(&conn, end.min(Instant::now() + CONTROL_READ_TIMEOUT))
                .inspect_err(|_| conn.close())?;
            Ok(HysteriaConnection {
                conn,
                _control_send: control.0,
                control_recv: Mutex::new(control.1),
                udp: Associations::default(),
                message: Mutex::new(crate::engine::random::u16()),
                network,
            })
        })
    }

    fn udp_connection(
        &self,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<Arc<HysteriaConnection>> {
        if !self.supports_udp() {
            return Err(Error::config("Hysteria UDP disabled"));
        }
        validate_udp(target, data)?;
        self.get_or_create_connection(remaining(end)?)
    }

    fn authenticate(
        &self,
        conn: &ClientConnection,
        end: Instant,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        let (mut send, mut recv) = conn
            .open_bi_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open the control stream: {e}")))?;

        // Authenticate once before opening any request streams.
        let mut hello = encode_client_hello(
            self.hy_config.up_mbps.unwrap_or(DEFAULT_RATE_MBPS) * BYTES_PER_MEGABIT,
            self.hy_config.down_mbps.unwrap_or(DEFAULT_RATE_MBPS) * BYTES_PER_MEGABIT,
            self.hy_config.auth.as_bytes(),
        );
        let sent = send.send_control(&hello, end);
        crate::crypto::util::zeroize(&mut hello);
        sent.map_err(|e| Error::network(format!("Failed to send the client hello: {e}")))?;

        let (send_bps, recv_bps) = read_server_hello(&mut ControlReader(&mut recv, end))?;
        debug!("Hysteria auth accepted (server send={send_bps} B/s recv={recv_bps} B/s)");

        Ok((send, recv))
    }
}

impl OutboundProxy for HysteriaOutbound {
    fn connect(&self) -> Result<()> {
        let _conn = self.get_or_create_connection(CONNECTION_TIMEOUT)?;
        info!(
            "Hysteria outbound '{}' connected to {}:{}",
            self.tag, self.hy_config.server, self.hy_config.port
        );
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        self.connection.disconnect();
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.hy_config.server.clone(), self.hy_config.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + CONNECTION_TIMEOUT;
        self.udp_connection(target, data, end)?
            .exchange(target, data, end)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let end = Instant::now() + CONNECTION_TIMEOUT;
        self.udp_connection(target, data, end)?
            .submit(target, data, sink, end)
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let target = TargetAddr::from(&probe);
        let conn = self.get_or_create_connection(probe.remaining()?)?;
        let (send, recv) =
            conn.open_tcp_stream(&target, probe.remaining()?.min(CONTROL_READ_TIMEOUT))?;
        let pair = QuicStreamPair::new(send, recv);
        probe.finish_stream(probe.bound_stream(Box::new(pair)))
    }

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::RelayEntry for HysteriaOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        let conn = self.get_or_create_connection(remaining(end)?)?;
        super::tcp::check_cancelled(cancel)?;
        let (send, recv) =
            conn.open_tcp_stream(target, remaining(end)?.min(CONTROL_READ_TIMEOUT))?;
        Ok(Box::new(QuicStreamPair::new(send, recv)))
    }
}

impl QuicSession for HysteriaConnection {
    fn live(&self) -> bool {
        self.network == courierust::courierust_net::outbound::generation()
            && matches!(self.control_recv.lock().try_read(&mut [0]), Ok(None))
    }

    fn close(&self) {
        self.conn.close();
    }
}

impl HysteriaConnection {
    fn control_open(&self) -> bool {
        let live = self.live();
        if !live {
            self.close();
        }
        live
    }

    /// Open one bi-stream and negotiate a TCP target on it.
    fn open_tcp_stream(
        &self,
        target: &TargetAddr,
        timeout: Duration,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        let end = Instant::now() + timeout;
        let (mut send, mut recv) = self
            .conn
            .open_bi_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open a TCP stream: {e}")))?;

        let mut ip = [0; IP_TEXT];
        let host = host_bytes(target, &mut ip)?;
        if host.is_empty() || host.len() > 255 || target.port() == 0 {
            return Err(Error::protocol("Invalid Hysteria TCP destination"));
        }
        let request = encode_client_request(false, host, target.port());
        send.send_control(&request, end)
            .map_err(|e| Error::network(format!("Failed to send the TCP request: {e}")))?;

        read_server_response(
            &mut ControlReader(&mut recv, end),
            "Hysteria server rejected TCP",
        )?;
        Ok((send, recv))
    }
}

// ---------------------------------------------------------------------------
// Codecs
//
// Go's `struc` packs these structs with no padding, so every field lands at the
// offset its size implies: `bool` is one byte, a `string`/`[]byte` is preceded
// by the `u16` length its `sizeof=` tag names, and all integers are big-endian.
//
// Written by hand rather than derived, because the failure mode of a wrong
// layout is a silent server-side drop, and a hand-written codec is the only
// version a byte-exact test can pin down.
// ---------------------------------------------------------------------------

/// A `u16`-length-prefixed field's length.
///
/// The wire field is 16 bits, so a longer value cannot be expressed. Encoding
/// truncates at the ceiling rather than wrapping the length: a wrapped length
/// would place every following field at an offset the receiver does not
/// expect, while a truncated credential simply fails auth with a clear reason.
fn u16_len(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

/// `[u8 version][u64 send_bps][u64 recv_bps][u16 auth_len][auth]`
pub(crate) fn encode_client_hello(send_bps: u64, recv_bps: u64, auth: &[u8]) -> Vec<u8> {
    let auth = &auth[..auth.len().min(usize::from(u16::MAX))];
    let mut out = Vec::with_capacity(1 + 20 + auth.len());
    out.push(PROTOCOL_VERSION);
    out.extend_from_slice(&send_bps.to_be_bytes());
    out.extend_from_slice(&recv_bps.to_be_bytes());
    out.extend_from_slice(&u16_len(auth.len()).to_be_bytes());
    out.extend_from_slice(auth);
    out
}

const IP_TEXT: usize = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".len();

fn host_bytes<'a>(target: &'a TargetAddr, ip: &'a mut [u8; IP_TEXT]) -> Result<&'a [u8]> {
    match target {
        TargetAddr::Domain(host, _) => Ok(host.as_bytes()),
        TargetAddr::Ip(addr) => super::quic_relay::format_address(ip, addr.ip()),
    }
}

/// `[u8 udp][u16 host_len][host][u16 port]`
fn encode_client_request(udp: bool, host: &[u8], port: u16) -> Vec<u8> {
    let host = &host[..host.len().min(usize::from(u16::MAX))];
    let mut out = Vec::with_capacity(5 + host.len());
    out.push(u8::from(udp));
    out.extend_from_slice(&u16_len(host.len()).to_be_bytes());
    out.extend_from_slice(host);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn field<const N: usize>(reader: &mut impl std::io::Read) -> Result<[u8; N]> {
    let mut buf = [0; N];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn status(byte: u8) -> Result<bool> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::protocol("Invalid Hysteria response status")),
    }
}

fn skip_message(reader: &mut impl std::io::Read) -> Result<()> {
    let len = u16::from_be_bytes(field(reader)?);
    skip_field(reader, u64::from(len), MAX_MESSAGE)
}

// A refusal is final even if the peer closes before finishing the reason.
// The reason may contain echoed credentials. Never copy it into diagnostics.
fn read_server_hello(reader: &mut impl std::io::Read) -> Result<(u64, u64)> {
    if !status(field::<1>(reader)?[0])? {
        return Err(Error::auth("Hysteria authentication rejected"));
    }
    let send = u64::from_be_bytes(field(reader)?);
    let recv = u64::from_be_bytes(field(reader)?);
    if send == 0 || recv == 0 {
        return Err(Error::protocol("Invalid Hysteria server rates"));
    }
    skip_message(reader)?;
    Ok((send, recv))
}

/// `[u8 ok][u32 udp_session_id][u16 msg_len][msg]`
fn read_server_response(reader: &mut impl std::io::Read, denied: &'static str) -> Result<u32> {
    if !status(field::<1>(reader)?[0])? {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, denied).into());
    }
    let id = u32::from_be_bytes(field(reader)?);
    skip_message(reader)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(options: &[(&str, nextjson::Value)]) -> OutboundConfig {
        let mut map = HashMap::new();
        for (k, v) in options {
            map.insert((*k).to_string(), v.clone());
        }
        OutboundConfig {
            tag: "hy-test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Hysteria,
            server: Some("hy.example".to_string()),
            port: Some(443),
            options: map,
        }
    }

    fn string(value: &str) -> nextjson::Value {
        nextjson::Value::String(value.to_string())
    }

    fn build(options: &[(&str, nextjson::Value)]) -> Result<HysteriaConfig> {
        HysteriaOutbound::new(config(options)).map(|o| o.hy_config().clone())
    }

    fn number(value: u64) -> nextjson::Value {
        nextjson::Value::Number(nextjson::Number::from(value))
    }

    #[test]
    fn probe_budget_limits_lock_and_silent_quic_server() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut cfg = config(&[("auth", string("key")), ("sni", string("localhost"))]);
        cfg.server = Some("127.0.0.1".into());
        cfg.port = Some(peer.local_addr().unwrap().port());
        let proxy = HysteriaOutbound::new(cfg).unwrap();
        // The silent peer must receive a real Initial. Give the debug build
        // time to prepare the first flight and schedule the QUIC driver.
        for (locked, budget) in [
            (true, Duration::from_millis(180)),
            (false, Duration::from_secs(1)),
        ] {
            let start = Instant::now();
            let probe = || proxy.test_http_latency("https://target.invalid/", budget);
            let err = if locked {
                proxy
                    .connection
                    .get_or_connect(start + Duration::from_secs(2), || Err(probe().unwrap_err()))
                    .err()
                    .unwrap()
            } else {
                probe().unwrap_err()
            }
            .to_string();
            let elapsed = start.elapsed();
            assert!(
                err.contains(if locked {
                    "lock timed out"
                } else {
                    "handshake timeout"
                }),
                "{err}"
            );
            assert!(
                elapsed >= budget && elapsed < budget + Duration::from_secs(1),
                "{elapsed:?} for {budget:?}"
            );
            if locked {
                peer.set_nonblocking(true).unwrap();
                assert_eq!(
                    peer.recv(&mut [0; 4096]).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                peer.set_nonblocking(false).unwrap();
            }
        }
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert!(peer.recv(&mut [0; 4096]).unwrap() >= 1200);
        assert!(proxy.connection.current().is_none());
    }

    #[test]
    fn the_client_hello_is_the_documented_byte_layout() {
        let hello = encode_client_hello(1_000_000, 2_000_000, b"secret");
        assert_eq!(hello[0], PROTOCOL_VERSION);
        assert_eq!(&hello[1..9], &1_000_000u64.to_be_bytes());
        assert_eq!(&hello[9..17], &2_000_000u64.to_be_bytes());
        assert_eq!(&hello[17..19], &6u16.to_be_bytes(), "auth length");
        assert_eq!(&hello[19..], b"secret");
        assert_eq!(hello.len(), 1 + 8 + 8 + 2 + 6);
    }

    #[test]
    fn an_over_long_auth_is_truncated_to_the_length_field_not_wrapped() {
        let auth = vec![b'a'; usize::from(u16::MAX) + 10];
        let hello = encode_client_hello(0, 0, &auth);
        // The declared length and the bytes actually written must agree: a
        // wrapped length would misplace every following field.
        assert_eq!(&hello[17..19], &u16::MAX.to_be_bytes());
        assert_eq!(hello.len(), 19 + usize::from(u16::MAX));
    }

    #[test]
    fn a_tcp_request_carries_the_target_verbatim() {
        let request = encode_client_request(false, b"example.com", 443);
        assert_eq!(request[0], 0, "udp = false");
        assert_eq!(&request[1..3], &11u16.to_be_bytes());
        assert_eq!(&request[3..14], b"example.com");
        assert_eq!(&request[14..16], &443u16.to_be_bytes());
        assert_eq!(request.len(), 16);

        // An address literal goes out as text, exactly as the reference client
        // writes it: the host field has no type tag.
        let literal = encode_client_request(false, b"1.2.3.4", 53);
        assert_eq!(&literal[3..10], b"1.2.3.4");
        assert_eq!(&literal[10..12], &53u16.to_be_bytes());
    }

    #[test]
    fn udp_session_requests_encode_the_initial_target_and_allow_an_empty_host() {
        assert_eq!(encode_client_request(true, b"", 0), vec![1, 0, 0, 0, 0]);
        let mut storage = [0; IP_TEXT];
        let name = "x".repeat(255);
        let original = name.as_ptr();
        let domain = TargetAddr::Domain(name, 65535);
        let bytes = host_bytes(&domain, &mut storage).unwrap();
        assert_eq!(bytes.as_ptr(), original);
        let request = encode_client_request(true, bytes, domain.port());
        assert_eq!(&request[..3], &[1, 0, 255]);
        assert_eq!(&request[3..258], &[b'x'; 255]);
        assert_eq!(&request[258..], &[255, 255]);

        for ip in [
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let addr = TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), 53));
            assert_eq!(host_bytes(&addr, &mut storage).unwrap(), ip.as_bytes());
        }
    }

    #[test]
    fn the_auth_string_is_required_and_named_in_the_error() {
        let err = build(&[]).unwrap_err().to_string();
        assert!(err.contains("auth"), "{err}");
        assert!(build(&[("auth", string(""))]).is_err());
        assert!(build(&[("auth", string("x"))]).is_ok());
    }

    #[test]
    fn the_password_spelling_is_accepted_as_auth() {
        let cfg = build(&[("password", string("hunter2"))]).unwrap();
        assert_eq!(cfg.auth, "hunter2");
        assert!(!format!("{cfg:?}").contains("hunter2"));
        assert!(build(&[("password", string("first")), ("auth", string("second"))]).is_err());
        assert!(
            build(&[
                ("password", string("first")),
                ("disable-mtu-discovery", true.into())
            ])
            .is_err()
        );
    }

    #[test]
    fn the_default_alpn_is_hysteria_ones_own_not_hysteria_twos() {
        let cfg = build(&[("auth", string("x"))]).unwrap();
        assert_eq!(cfg.alpn, "hysteria");
        assert_ne!(cfg.alpn, "h3", "h3 is Hysteria 2's ALPN");
    }

    #[test]
    fn non_default_udp_encapsulations_are_refused_with_the_reason() {
        for mode in ["faketcp", "FakeTCP", "wechat"] {
            let err = build(&[("auth", string("x")), ("obfs", string(mode))])
                .unwrap_err()
                .to_string();
            assert!(err.contains("encapsulation"), "{mode}: {err}");
        }
        // The default obfuscator is accepted and kept as the XPlus key.
        let cfg = build(&[("auth", string("x")), ("obfs", string("secret"))]).unwrap();
        assert_eq!(cfg.obfs.as_deref(), Some("secret"));
        assert!(!format!("{cfg:?}").contains("secret"));
        // An empty obfs means "none", not "an empty password".
        let cfg = build(&[("auth", string("x")), ("obfs", string(""))]).unwrap();
        assert!(cfg.obfs.is_none());
    }

    #[test]
    fn up_and_down_accept_both_spellings() {
        let cfg = build(&[
            ("auth", string("x")),
            ("up", number(50)),
            ("down-mbps", number(200)),
        ])
        .unwrap();
        assert_eq!(cfg.up_mbps, Some(50));
        assert_eq!(cfg.down_mbps, Some(200));
        assert_eq!(build(&[("auth", string("x"))]).unwrap().up_mbps, None);
    }

    #[test]
    fn a_missing_endpoint_is_a_config_error() {
        let mut c = config(&[("auth", string("x"))]);
        c.server = None;
        assert!(HysteriaOutbound::new(c).is_err());
        let mut c = config(&[("auth", string("x"))]);
        c.port = None;
        assert!(HysteriaOutbound::new(c).is_err());
    }

    #[test]
    fn successful_responses_consume_exactly_the_bounded_message() {
        let mut hello = vec![1];
        hello.extend_from_slice(&1u64.to_be_bytes());
        hello.extend_from_slice(&2u64.to_be_bytes());
        hello.extend_from_slice(&[0, 0]);
        assert_eq!(read_server_hello(&mut &hello[..]).unwrap(), (1, 2));
        for len in [0, 1, 511, 512, 513, MAX_MESSAGE, MAX_MESSAGE + 1] {
            let mut wire = vec![1, 1, 2, 3, 4];
            wire.extend_from_slice(&(len as u16).to_be_bytes());
            wire.resize(7 + len, 0xff);
            assert!(read_server_response(&mut &wire[..wire.len() - 1], "denied").is_err());
            wire.push(42);
            let mut input = wire.as_slice();
            let result = read_server_response(&mut input, "denied");
            if len > MAX_MESSAGE {
                assert!(matches!(result, Err(Error::Protocol { .. })));
            } else {
                assert_eq!(result.unwrap(), 0x01020304);
                assert_eq!(input, [42]);
            }
        }
    }

    #[test]
    fn denied_control_streams_do_not_wait_for_or_echo_a_reason() {
        for bytes in [&b"\0"[..], b"\0\0\0\0\0\0\x06secret"] {
            let mut input = bytes;
            let error = read_server_hello(&mut input).unwrap_err();
            assert!(matches!(error, Error::Auth { username: None, .. }));
            assert!(!error.to_string().contains("secret"));
            assert_eq!(input, &bytes[1..]);
            input = bytes;
            let error = read_server_response(&mut input, "denied").unwrap_err();
            assert_eq!(input, &bytes[1..]);
            assert_eq!(
                error.io_cause().unwrap().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn udp_requires_explicit_server_success_and_respects_local_disable() {
        assert!(status(1).unwrap());
        assert!(!status(0).unwrap());
        assert!(status(2).is_err());
        assert!(
            HysteriaOutbound::new(config(&[("auth", string("x"))]))
                .unwrap()
                .supports_udp()
        );
        let out =
            HysteriaOutbound::new(config(&[("auth", string("x")), ("udp", false.into())])).unwrap();
        assert!(!out.supports_udp());
        let target = TargetAddr::Domain("dns.test".into(), 53);
        assert!(
            out.relay_udp_packet(&target, b"x")
                .unwrap_err()
                .to_string()
                .contains("disabled")
        );
        assert!(
            out.udp_submit(&target, b"x", &UdpReplySink::new(|_, _| panic!()))
                .is_err()
        );
        assert!(out.connection.current().is_none());
    }
}
