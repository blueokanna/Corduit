//! AnyTLS over verified TCP/TLS. Each lease carries one stream. Returning a
//! healthy lease preserves TLS state, frame boundaries and the stream sequence.
//! <https://github.com/anytls/anytls-go/blob/main/docs/protocol.md>

mod padding;
mod pool;
mod session;
#[cfg(test)]
mod tests;

use self::{pool::Pool, session::Session};
use super::{OutboundProxy, TargetAddr, TcpDialer, UdpReplySink, tcp, transport, uot};
use crate::common::stream::handshake::{Handshake, interrupt, left};
use crate::common::{
    CancellationToken,
    http_probe::HttpProbe,
    socket,
    stream::{BoxStream, SyncStream},
};
use crate::crypto::hash::Sha256;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::tls::{AdvancedTlsOptions, ClientConfig, TlsConnector, connect_advanced_tls};
use crate::protocol::Address;
use std::cell::{Cell, RefCell};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(30);
const CLOSE_BUDGET: Duration = Duration::from_millis(500);

pub struct AnyTlsOutbound {
    tag: String,
    server: String,
    port: u16,
    password: [u8; 32],
    tls: TlsConnector,
    advanced: AdvancedTlsOptions,
    pool: Arc<Pool>,
    udp: Option<uot::Client>,
}

impl AnyTlsOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let server = transport::server_name(
            config
                .server
                .as_deref()
                .ok_or_else(|| Error::config("Missing AnyTLS server"))?,
        )?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid AnyTLS port"))?;
        let password = config
            .options
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::config("AnyTLS requires a nonempty password"))?;
        let password = Sha256::digest(password.as_bytes());
        let (sni, skip_cert_verify, reality) = transport::tls_settings(&config, true)?;
        let sni = sni.unwrap_or_else(|| server.clone());
        if reality
            || !transport::flag(&config, "tls", true)?
            || !matches!(
                transport::Transport::parse(&config, &sni, false)?,
                transport::Transport::Tcp
            )
        {
            return Err(Error::config("AnyTLS requires TLS over TCP"));
        }
        let advanced = AdvancedTlsOptions::from_options(&config.options, &sni)?;
        let alpn = transport::Transport::Tcp.alpn(&config)?;
        if alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 4096 {
            return Err(Error::config("AnyTLS ALPN offer too large"));
        }
        let tls = TlsConnector::new(ClientConfig {
            server_name: Some(sni),
            alpn,
            skip_cert_verify,
            enable_sni: true,
        })
        .map_err(|e| Error::config(format!("AnyTLS TLS configuration: {e}")))?;
        let udp = uot::Client::from_config(&config, true)?;
        let pool = Pool::new(&config)?;
        Ok(Self {
            tag: config.tag,
            server,
            port,
            password,
            tls,
            advanced,
            pool,
            udp,
        })
    }

    fn udp(&self) -> Result<&uot::Client> {
        self.udp
            .as_ref()
            .ok_or_else(|| Error::config("AnyTLS UDP is disabled"))
    }

    fn fresh(&self, dial: pool::Dial, end: Instant, cancel: &CancellationToken) -> Result<Session> {
        dial.check()?;
        let tcp = socket::connect_host(&self.server, self.port, left(end)?)?;
        let registration = self.pool.register(&tcp, dial)?;
        let _guard = interrupt(&registration.socket, end, cancel)?;
        tcp::check_cancelled(cancel)?;
        tcp.set_read_timeout(Some(left(end)?))?;
        tcp.set_write_timeout(Some(left(end)?))?;
        let config = self.tls.config();
        let sni = config.server_name.as_deref().unwrap_or(&self.server);
        let mut io = if self.advanced.is_empty() {
            self.tls
                .connect(tcp, sni)
                .map_err(crate::engine::tls::handshake_error)?
        } else {
            connect_advanced_tls(
                tcp,
                sni,
                &config.alpn,
                config.skip_cert_verify,
                &self.advanced,
            )?
        };
        let scheme = self.pool.scheme.read().clone();
        registration.dial.check()?;
        let mut writer = Handshake { io: &mut *io, end };
        writer.write_all(&scheme.auth(&self.password)?)?;
        writer.flush()?;
        Ok(Session::new(registration, io, scheme))
    }

    fn open(
        &self,
        target: &TargetAddr,
        end: Instant,
        cancel: &CancellationToken,
        udp: bool,
    ) -> Result<BoxStream> {
        tcp::check_cancelled(cancel)?;
        // Only UoT v2 needs a request before SYNACK. For legacy UoT run the
        // ordinary AnyTLS negotiation before handing over any payload bytes.
        let defer_confirmation = udp && self.udp()?.has_connect_request();
        if (!udp && target.port() == 0)
            || matches!(target, TargetAddr::Domain(host, _) if host.is_empty() || host.len() > 255 || host.bytes().any(|b| b <= b' ' || b == 127))
        {
            return Err(Error::protocol("Invalid AnyTLS destination"));
        }
        let mut addr = Vec::new();
        Address::from(target)
            .write_to_vec(&mut addr)
            .map_err(|e| Error::protocol(e.to_string()))?;
        let dial = self.pool.begin_dial();
        let mut idle = self.pool.take(&dial, end)?;
        loop {
            let reused = idle.is_some();
            let mut session = match idle.take() {
                Some(session) => session,
                None => self.fresh(dial.clone(), end, cancel)?,
            };
            let guard = interrupt(&session.registration.socket, end, cancel)?;
            let opened = session.start(Some(&addr), end).and_then(|()| {
                if defer_confirmation {
                    Ok(())
                } else {
                    session.confirm(end)
                }
            });
            drop(guard);
            tcp::check_cancelled(cancel)?;
            if let Err(e) = opened {
                if e.kind() == ErrorKind::PermissionDenied {
                    return Err(e.into());
                }
                left(end)?;
                if e.kind() == ErrorKind::ConnectionRefused {
                    let _ = session.release(end.min(Instant::now() + CLOSE_BUDGET));
                } else if reused
                    && matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::BrokenPipe
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                            | ErrorKind::Other
                    )
                {
                    // No application bytes have been handed over. Replace a stale
                    // idle transport at most once, inside the original deadline.
                    continue;
                }
                return Err(e.into());
            }
            left(end)?;
            dial.check()?;
            return Ok(Box::new(Stream {
                session: RefCell::new(Some(session)),
                deferred: defer_confirmation.then_some(end),
                read_timeout: Cell::new(None),
                write_timeout: Cell::new(BUDGET),
            }));
        }
    }

    fn udp_stream(&self, target: &TargetAddr, end: Instant) -> Result<BoxStream> {
        self.open(target, end, &CancellationToken::new(), true)
    }
}

impl super::RelayEntry for AnyTlsOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.open(target, end, cancel, false)
    }
}

impl OutboundProxy for AnyTlsOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn connect(&self) -> Result<()> {
        let end = Instant::now() + BUDGET;
        let dial = self.pool.begin_dial();
        if let Some(session) = self.pool.take(&dial, end)? {
            return session.release(end).map_err(Error::from);
        }
        let mut session = self.fresh(dial, end, &CancellationToken::new())?;
        session.start(None, end)?;
        session.confirm(end)?;
        session.release(end)?;
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(udp) = &self.udp {
            udp.disconnect();
        }
        self.pool.disconnect();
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
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }
    fn supports_udp(&self) -> bool {
        self.udp.is_some()
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.udp()?
            .exchange(target, data, |peer, end| self.udp_stream(peer, end))
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.udp()?
            .submit(target, data, sink, |peer, end| self.udp_stream(peer, end))
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(test_url, timeout)?;
        let target = match probe.url.host.parse() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, probe.url.port)),
            Err(_) => TargetAddr::Domain(probe.url.host.clone(), probe.url.port),
        };
        let stream = self.open(
            &target,
            Instant::now() + probe.remaining()?.min(BUDGET),
            &CancellationToken::new(),
            false,
        )?;
        probe.finish_stream(probe.bound_stream(stream))
    }
}

struct Stream {
    session: RefCell<Option<Session>>,
    deferred: Option<Instant>,
    read_timeout: Cell<Option<Duration>>,
    write_timeout: Cell<Duration>,
}

impl Stream {
    fn close(&self) -> io::Result<()> {
        if let Some(session) = self.session.take()
            && self.deferred.is_none()
        {
            session.release(Instant::now() + self.write_timeout.get().min(CLOSE_BUDGET))?;
        }
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(session) = self.session.get_mut() else {
            return Ok(0);
        };
        loop {
            let end = Instant::now() + self.read_timeout.get().unwrap_or(BUDGET);
            match session.read(buf, end) {
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.read_timeout.get().is_some() {
                        return Err(e);
                    }
                }
                Err(e) => {
                    self.session.take();
                    return Err(e);
                }
                Ok(n) => return Ok(n),
            }
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut session = self.session.take().ok_or(ErrorKind::BrokenPipe)?;
        let end = Instant::now() + self.write_timeout.get();
        let n = session.push(buf, end)?;
        if let Some(deadline) = self.deferred.take()
            && let Err(error) = session.confirm(end.min(deadline))
        {
            if error.kind() == ErrorKind::ConnectionRefused {
                let _ = session.release(end.min(Instant::now() + CLOSE_BUDGET));
            }
            return Err(error);
        }
        self.session.replace(Some(session));
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Stream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how == Shutdown::Read {
            return Ok(());
        }
        self.close()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.session
            .borrow()
            .as_ref()?
            .registration
            .socket
            .peer_addr()
            .ok()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        check_timeout(timeout)?;
        self.read_timeout.set(timeout);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        check_timeout(timeout)?;
        self.write_timeout.set(timeout.unwrap_or(BUDGET));
        Ok(())
    }
}

fn check_timeout(timeout: Option<Duration>) -> io::Result<()> {
    if timeout.is_some_and(|t| t.is_zero() || Instant::now().checked_add(t).is_none()) {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}
