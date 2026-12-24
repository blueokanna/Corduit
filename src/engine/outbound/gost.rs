//! GOST Relay v1 CONNECT. UDP uses one destination per stream.
use super::{OutboundProxy, TargetAddr, TcpDialer, UdpReplySink, tcp, transport, uot};
use crate::common::CancellationToken;
use crate::common::http_probe::HttpProbe;
use crate::common::stream::handshake::{Handshake, cancel_handshake, left};
use crate::common::stream::{BoxStream, SyncStream};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::tls::{ClientConfig, TlsConnector};
use crate::protocol::Address;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FEATURES: usize = 8192;

#[cfg(test)]
mod tests;

pub struct GostRelayOutbound {
    tag: String,
    server: String,
    port: u16,
    auth: Vec<u8>,
    tls: Option<TlsConnector>,
    eager: bool,
    udp: Option<uot::Client>,
}

impl GostRelayOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let (Some(server), Some(port @ 1..)) = (&config.server, config.port) else {
            return Err(Error::config("GOST Relay requires a server and port"));
        };
        if server.is_empty() || server.contains(char::is_whitespace) {
            return Err(Error::config("Invalid GOST Relay server"));
        }
        let mut auth = vec![];
        match (
            config.options.get("username"),
            config.options.get("password"),
        ) {
            (None, None) => (),
            (Some(user), Some(password)) => {
                for value in [user, password] {
                    let s = value
                        .as_str()
                        .filter(|s| (1..=255).contains(&s.len()))
                        .ok_or_else(|| {
                            Error::config("GOST credentials must be strings of 1..255 bytes")
                        })?;
                    auth.push(s.len() as u8);
                    auth.extend_from_slice(s.as_bytes());
                }
            }
            _ => {
                return Err(Error::config(
                    "GOST Relay requires both username and password",
                ));
            }
        }
        let sni = config.options.get("sni");
        let tls = if transport::flag(&config, "tls", false)? {
            let name = match sni {
                None => server,
                Some(value) => value
                    .as_str()
                    .filter(|s| {
                        !s.is_empty()
                            && !s.contains(char::is_whitespace)
                            && !s.contains(char::is_control)
                    })
                    .ok_or_else(|| Error::config("Invalid GOST TLS server name"))?,
            };
            Some(
                TlsConnector::new(ClientConfig {
                    server_name: Some(name.into()),
                    alpn: vec![],
                    skip_cert_verify: false,
                    enable_sni: true,
                })
                .map_err(|_| Error::config("Invalid GOST TLS configuration"))?,
            )
        } else {
            if sni.is_some() {
                return Err(Error::config("GOST Relay SNI requires TLS"));
            }
            None
        };
        Ok(Self {
            eager: transport::flag(&config, "nodelay", false)?,
            udp: transport::flag(&config, "udp", true)?.then(uot::Client::length_prefixed),
            tag: config.tag,
            server: server.clone(),
            port,
            auth,
            tls,
        })
    }

    fn request(&self, target: &TargetAddr, udp: bool) -> Result<Vec<u8>> {
        if target.port() == 0
            || matches!(target, TargetAddr::Domain(name, _) if name.is_empty() || name.bytes().any(|b| b <= 32 || b == 127))
        {
            return Err(Error::protocol("Invalid GOST destination"));
        }
        let addr = Address::from(target);
        let mut bytes = Vec::with_capacity(15 + self.auth.len() + addr.serialized_len());
        // The legacy UDP flag and the network feature agree on older and newer peers.
        bytes.extend_from_slice(&[1, if udp { 0x81 } else { 1 }, 0, 0]);
        if udp {
            bytes.extend_from_slice(&[4, 0, 2, 0, 1]);
        }
        if !self.auth.is_empty() {
            bytes.push(1);
            bytes.extend_from_slice(&(self.auth.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&self.auth);
        }
        bytes.push(2);
        bytes.extend_from_slice(&(addr.serialized_len() as u16).to_be_bytes());
        addr.write_to_vec(&mut bytes)
            .map_err(|e| Error::protocol(e.to_string()))?;
        let len = bytes.len() - 4;
        bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        Ok(bytes)
    }

    fn transport(
        &self,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<(BoxStream, Option<Arc<std::net::TcpStream>>)> {
        if let Some(token) = cancel {
            tcp::check_cancelled(token)?;
        }
        let tcp = crate::common::socket::connect_host(&self.server, self.port, left(end)?)?;
        let guard = cancel.map(|c| cancel_handshake(&tcp, c)).transpose()?;
        tcp.set_read_timeout(Some(left(end)?))?;
        tcp.set_write_timeout(Some(left(end)?))?;
        let stream = match &self.tls {
            Some(tls) => tls
                .connect(tcp, &self.server)
                .map_err(crate::engine::tls::handshake_error)?,
            None => Box::new(tcp) as BoxStream,
        };
        Ok((stream, guard))
    }

    fn open(
        &self,
        target: &TargetAddr,
        udp: bool,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        let request = self.request(target, udp)?;
        let (mut stream, _guard) = self.transport(end, cancel)?;
        let mut handshake = Handshake {
            io: &mut *stream,
            end,
        };
        handshake.write_all(&request)?;
        handshake.flush()?;
        let mut response = Response::default();
        if self.eager {
            response.consume(&mut handshake)?;
        }
        if let Some(token) = cancel {
            tcp::check_cancelled(token)?;
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if self.eager {
            return Ok(stream);
        }
        // GOST peers can coalesce their status with the first downstream bytes.
        Ok(Box::new(PendingResponse {
            stream,
            response,
            end,
            read_timeout: std::cell::Cell::new(None),
        }))
    }

    fn udp(&self) -> Result<&uot::Client> {
        self.udp
            .as_ref()
            .ok_or_else(|| Error::config("GOST Relay UDP disabled"))
    }
}

#[derive(Default)]
struct Response {
    header: [u8; 4],
    offset: usize,
    features: Vec<u8>,
    ready: bool,
}

impl Response {
    fn consume(&mut self, stream: &mut impl Read) -> io::Result<()> {
        fn take(stream: &mut impl Read, dst: &mut [u8]) -> io::Result<usize> {
            match stream.read(dst)? {
                0 => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Incomplete GOST response",
                )),
                n => Ok(n),
            }
        }
        while self.offset < 4 {
            self.offset += take(stream, &mut self.header[self.offset..])?;
        }
        let [version, status, hi, lo] = self.header;
        let len = u16::from_be_bytes([hi, lo]) as usize;
        if version != 1 || len > MAX_FEATURES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid GOST response header",
            ));
        }
        if status != 0 {
            let kind = match status {
                2 | 3 => io::ErrorKind::PermissionDenied,
                4 => io::ErrorKind::TimedOut,
                6 => io::ErrorKind::HostUnreachable,
                7 => io::ErrorKind::NetworkUnreachable,
                _ => io::ErrorKind::ConnectionRefused,
            };
            return Err(io::Error::new(
                kind,
                format!("GOST CONNECT rejected with status {status}"),
            ));
        }
        self.features.resize(len, 0);
        while self.offset < 4 + len {
            self.offset += take(stream, &mut self.features[self.offset - 4..])?;
        }
        let mut rest = self.features.as_slice();
        while !rest.is_empty() {
            let [_, hi, lo, body @ ..] = rest else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Truncated GOST feature",
                ));
            };
            rest = body
                .get(u16::from_be_bytes([*hi, *lo]) as usize..)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid GOST feature length")
                })?;
        }
        self.features = Vec::new();
        self.ready = true;
        Ok(())
    }
}

struct PendingResponse {
    stream: BoxStream,
    response: Response,
    end: Instant,
    read_timeout: std::cell::Cell<Option<Duration>>,
}

impl Read for PendingResponse {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !self.response.ready {
            if Instant::now() >= self.end {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "GOST response deadline expired",
                ));
            }
            let timeout = self.read_timeout.get();
            let end = timeout
                .and_then(|duration| Instant::now().checked_add(duration))
                .map_or(self.end, |poll| poll.min(self.end));
            let result = self.response.consume(&mut Handshake {
                io: &mut *self.stream,
                end,
            });
            self.stream.set_read_timeout(timeout)?;
            result?;
        }
        self.stream.read(dst)
    }
}
impl Write for PendingResponse {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
impl SyncStream for PendingResponse {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.stream.shutdown(how)
    }
    fn finish_write(&mut self) -> io::Result<()> {
        self.stream.finish_write()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(t)?;
        self.read_timeout.set(t);
        Ok(())
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(t)
    }
}
impl super::RelayEntry for GostRelayOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.open(
            target,
            false,
            end.min(Instant::now() + TIMEOUT),
            Some(cancel),
        )
    }
}
impl OutboundProxy for GostRelayOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tag(&self) -> &str {
        &self.tag
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }
    fn connect(&self) -> Result<()> {
        self.transport(Instant::now() + TIMEOUT, None).map(drop)
    }
    fn disconnect(&self) -> Result<()> {
        if let Some(client) = &self.udp {
            client.disconnect();
        }
        Ok(())
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
    fn supports_udp(&self) -> bool {
        self.udp.is_some()
    }
    fn accepts_udp_domain(&self, require_ip_reply: bool) -> bool {
        self.supports_udp() && !require_ip_reply
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(url, timeout.min(TIMEOUT))?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let io = self.open(&target, false, Instant::now() + probe.remaining()?, None)?;
        probe.finish_stream(probe.bound_stream(io))
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.udp()?
            .exchange(target, data, |addr, end| self.open(addr, true, end, None))
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.udp()?.submit(target, data, sink, |addr, end| {
            self.open(addr, true, end, None)
        })
    }
}
