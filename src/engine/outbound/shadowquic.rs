//! ShadowQUIC over QUIC v1 with mandatory JLS v3 authentication.
//! Required options are `username`, `password` and `server-name` (alias `sni`).
//! `udp` enables datagram associations by default. The ALPN is h3.
//! [Wire format](https://github.com/spongebob888/shadowquic/blob/main/PROTOCOL.typ)

mod jls;
#[cfg(test)]
mod tests;
mod udp;

use super::{OutboundProxy, TargetAddr, TcpDialer, UdpReplySink, tcp::check_cancelled};
use crate::common::{CancellationToken, http_probe::HttpProbe, stream::BoxStream};
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::error::{Error, Result};
use crate::protocol::Address;
use crate::protocol::quic::{
    ClientConfig, ClientConnection, QuicClient, QuicError, QuicStreamPair,
};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(30);

pub struct ShadowQuicOutbound {
    tag: String,
    server: String,
    port: u16,
    sni: String,
    auth: Arc<jls::Jls>,
    udp: bool,
    session: Mutex<Option<Arc<Session>>>,
}

struct Session {
    connection: Arc<ClientConnection>,
    generation: u64,
    udp: udp::Associations,
}

impl Session {
    fn live(&self) -> bool {
        self.generation == generation() && !self.connection.is_closed()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close();
    }
}

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("ShadowQUIC deadline exceeded"))
}

fn transport_error(e: QuicError) -> Error {
    Error::network(format!("ShadowQUIC: {e}"))
}

fn encode_destination(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    if target.port() == 0
        || matches!(target, TargetAddr::Domain(name, _) if name.is_empty() || name.len() > 255 || name.contains(char::is_control) || name.contains(char::is_whitespace))
    {
        return Err(Error::protocol("invalid ShadowQUIC destination"));
    }
    Address::from(target)
        .write_to_vec(out)
        .map_err(|e| Error::protocol(e.to_string()))
}

fn tcp_request(target: &TargetAddr) -> Result<Vec<u8>> {
    let mut command = vec![0x01];
    encode_destination(target, &mut command)?;
    Ok(command)
}

impl ShadowQuicOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        if config.outbound_type != OutboundType::ShadowQuic {
            return Err(Error::config("Expected a ShadowQUIC outbound"));
        }
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let required = |name: &str| {
            config
                .options
                .get(name)
                .and_then(nextjson::Value::as_str)
                .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                .map(str::to_owned)
                .ok_or_else(|| Error::config(format!("ShadowQUIC requires a nonempty {name}")))
        };
        let auth = Arc::new(jls::Jls {
            username: required("username")?,
            password: required("password")?,
        });
        let sni = if config.options.contains_key("sni") {
            if config.options.contains_key("server-name") {
                return Err(Error::config("conflicting ShadowQUIC server names"));
            }
            required("sni")?
        } else {
            required("server-name")?
        };
        if !crate::common::domain::is_hostname(&sni) || sni.parse::<std::net::IpAddr>().is_ok() {
            return Err(Error::config("ShadowQUIC requires a DNS server name"));
        }
        let udp = match config.options.get("udp").map(nextjson::Value::as_bool) {
            None => true,
            Some(Some(enabled)) => enabled,
            Some(None) => return Err(Error::config("ShadowQUIC udp must be a boolean")),
        };
        let server = config
            .server
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Error::config("Missing ShadowQUIC server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Missing ShadowQUIC port"))?;
        Ok(Self {
            tag: config.tag,
            server,
            port,
            sni,
            auth,
            udp,
            session: Mutex::new(None),
        })
    }

    fn connect_until(&self, end: Instant) -> Result<Arc<Session>> {
        let mut slot = self
            .session
            .try_lock_until(end)
            .ok_or_else(|| Error::network("ShadowQUIC connection busy"))?;
        if let Some(session) = slot.as_ref().filter(|s| s.live()) {
            return Ok(session.clone());
        }
        if let Some(stale) = slot.take() {
            stale.connection.close();
        }
        let network = generation();
        let server = crate::common::socket::resolve_host(&self.server, self.port, remaining(end)?)
            .map_err(|e| Error::network(format!("ShadowQUIC server resolution: {e}")))?
            .into_iter()
            .next()
            .ok_or_else(|| Error::network("No address for ShadowQUIC server"))?;
        let mut config = ClientConfig::new(server, self.sni.clone());
        config.max_concurrent_bidi_streams = 0;
        config.max_concurrent_uni_streams = 0;
        config.handshake_timeout = config.handshake_timeout.min(remaining(end)?);
        let connection = QuicClient::with_hello_auth(config, self.auth.clone())
            .connect()
            .map_err(super::tcp::quic_setup_error)?;
        let session = Arc::new(Session {
            connection,
            generation: network,
            udp: udp::Associations::default(),
        });
        if !session.live() {
            return Err(Error::network(
                "ShadowQUIC connection expired during handshake",
            ));
        }
        *slot = Some(session.clone());
        Ok(session)
    }

    fn open_tcp(
        &self,
        target: &TargetAddr,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        let request = tcp_request(target)?;
        let session = self.connect_until(end)?;
        let (mut send, recv) = session
            .connection
            .open_bi_until(Some(end))
            .map_err(transport_error)?;
        if let Some(cancel) = cancel {
            check_cancelled(cancel)?;
        }
        send.send_control(&request, end)?;
        Ok(Box::new(QuicStreamPair::new(send, recv)))
    }

    fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        recipient: udp::Recipient,
        end: Instant,
    ) -> Result<()> {
        if !self.udp {
            return Err(Error::protocol("ShadowQUIC UDP disabled"));
        }
        let request = udp::request(target, data.len())?;
        self.connect_until(end)?
            .submit(target, request, data, recipient, end)
    }
}

impl super::RelayEntry for ShadowQuicOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        check_cancelled(cancel)?;
        self.open_tcp(target, end, Some(cancel))
    }
}

impl OutboundProxy for ShadowQuicOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn connect(&self) -> Result<()> {
        self.connect_until(Instant::now() + TIMEOUT).map(drop)
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(session) = self.session.lock().take() {
            session.connection.close();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    fn accepts_udp_domain(&self, require_ip_reply: bool) -> bool {
        self.udp && !require_ip_reply
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        sink.check_unaddressed(target)?;
        self.submit(
            target,
            data,
            udp::Recipient::stream(sink),
            Instant::now() + TIMEOUT,
        )
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + TIMEOUT;
        let (tx, rx) = mpsc::sync_channel(1);
        self.submit(target, data, udp::Recipient::One(tx, end), end)?;
        rx.recv_timeout(remaining(end)?)
            .map_err(|e| Error::network(format!("ShadowQUIC UDP response: {e}")))
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(test_url, timeout)?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let stream = self.open_tcp(&target, Instant::now() + probe.remaining()?, None)?;
        probe.finish_stream(probe.bound_stream(stream))
    }
}
