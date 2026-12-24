//! GOST Relay v1 CONNECT. UDP uses one destination per stream.
use super::{OutboundProxy, TargetAddr, TcpDialer, UdpReplySink, tcp, uot};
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

struct Request(Vec<u8>);

impl Drop for Request {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.0);
    }
}

impl Drop for GostRelayOutbound {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.auth);
    }
}

impl GostRelayOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let options = crate::engine::config::proxy_options::GostRelayOptions::parse(&config)?;
        let tls = options
            .tls_name
            .map(|name| {
                TlsConnector::new(ClientConfig {
                    server_name: Some(name.to_owned()),
                    alpn: vec![],
                    skip_cert_verify: false,
                    enable_sni: true,
                })
                .map_err(|_| Error::config("Invalid GOST TLS configuration"))
            })
            .transpose()?;
        let mut auth = Vec::new();
        if let Some((user, password)) = options.credentials {
            auth.reserve_exact(user.len() + password.len() + 2);
            for value in [user, password] {
                auth.push(value.len() as u8);
                auth.extend_from_slice(value.as_bytes());
            }
        }
        Ok(Self {
            eager: options.eager,
            udp: options.udp.then(uot::Client::length_prefixed),
            server: options.server.to_owned(),
            port: options.port,
            auth,
            tls,
            tag: config.tag,
        })
    }

    fn request(&self, target: &TargetAddr, udp: bool) -> Result<Request> {
        if target.port() == 0
            || matches!(target, TargetAddr::Domain(name, _) if name.is_empty() || name.len() > 255 || name.bytes().any(|b| b <= 32 || b == 127))
        {
            return Err(Error::protocol("Invalid GOST destination"));
        }
        let addr = Address::from(target);
        let mut request = Request(Vec::with_capacity(
            15 + self.auth.len() + addr.serialized_len(),
        ));
        let bytes = &mut request.0;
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
        addr.write_to_vec(bytes)
            .map_err(|e| Error::protocol(e.to_string()))?;
        let len = bytes.len() - 4;
        bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        Ok(request)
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
        let (stream, _guard) = self.transport(end, cancel)?;
        self.establish(stream, request, end, cancel)
    }

    fn establish(
        &self,
        mut stream: BoxStream,
        request: Request,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        let mut handshake = Handshake {
            io: &mut *stream,
            end,
        };
        handshake.write_all(&request.0)?;
        drop(request);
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
    fn enable_tcp_keepalive(&self) {
        self.stream.enable_tcp_keepalive();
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
impl super::StreamHandshake for GostRelayOutbound {
    fn accepts_target(&self, _: &TargetAddr) -> bool {
        self.tls.is_none()
    }

    fn tunnel_over(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        if self.tls.is_some() {
            return Err(Error::config(
                "GOST over TLS requires the first relay position",
            ));
        }
        self.establish(
            stream,
            self.request(target, false)?,
            end.min(Instant::now() + TIMEOUT),
            None,
        )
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
        Some(if self.tls.is_some() {
            super::TcpHop::Entry(self)
        } else {
            super::TcpHop::Stream(self)
        })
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
