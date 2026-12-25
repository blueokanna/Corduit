//! One authenticated Mieru v3 session per TCP stream or UDP association.
//! The opening payload is an RFC 1928 request, with no SOCKS method negotiation.

use super::{OutboundProxy, TargetAddr, TcpDialer, UdpReplySink, tcp};
use crate::common::http_probe::HttpProbe;
use crate::common::stream::handshake::{Handshake, cancel_handshake, left};
use crate::common::stream::{BoxStream, SyncStream};
use crate::common::{CancellationToken, socket};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::protocol::Address;
use crate::protocol::mieru::LowEntropyMode;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;
mod udp;
mod wire;

const TIMEOUT: Duration = Duration::from_secs(30);

pub struct MieruOutbound {
    tag: String,
    server: String,
    port: u16,
    credentials: wire::Credentials,
    low_entropy: Option<(LowEntropyMode, u8)>,
    udp: Option<udp::Client>,
}

impl MieruOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let options = crate::engine::config::proxy_options::MieruOptions::parse(&config)?;
        Ok(Self {
            server: options.server.to_owned(),
            port: options.port,
            credentials: wire::Credentials::new(options.username, options.password),
            low_entropy: options.low_entropy,
            udp: options.udp.then(udp::Client::new),
            tag: config.tag,
        })
    }

    fn open(&self, request: &[u8], end: Instant, cancel: &CancellationToken) -> Result<Tunnel> {
        tcp::check_cancelled(cancel)?;
        let socket = socket::connect_host(&self.server, self.port, left(end)?)?;
        let _guard = cancel_handshake(&socket, cancel)?;
        tcp::check_cancelled(cancel)?;
        let tunnel = self.establish(socket, request, end)?;
        tcp::check_cancelled(cancel)?;
        Ok(tunnel)
    }

    fn establish<S: SyncStream>(
        &self,
        mut socket: S,
        request: &[u8],
        end: Instant,
    ) -> Result<Tunnel<S>> {
        let (sender, receiver) = wire::start(
            &mut Handshake {
                io: &mut socket,
                end,
            },
            &self.credentials,
            request,
            self.low_entropy,
        )?;
        let mut tunnel = Tunnel {
            socket,
            sender,
            receiver,
            deadline: Some(end),
        };
        if !request.is_empty() {
            read_reply(&mut tunnel)?;
        }
        Ok(tunnel)
    }

    fn connect_target(
        &self,
        target: &TargetAddr,
        end: Instant,
        cancel: &CancellationToken,
    ) -> Result<Tunnel> {
        self.open(&connect_request(target)?, end, cancel)
    }

    fn udp(&self) -> Result<&udp::Client> {
        self.udp
            .as_ref()
            .ok_or_else(|| Error::config("Mieru UDP disabled"))
    }
}

fn connect_request(target: &TargetAddr) -> Result<Vec<u8>> {
    let mut request = vec![5, 1, 0];
    append_target(&mut request, target)?;
    Ok(request)
}

fn append_target(output: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    if target.port() == 0
        || matches!(target, TargetAddr::Domain(host, _) if host.is_empty()
        || host.len() > 255 || host.bytes().any(|b| b <= b' ' || b == 127))
    {
        return Err(Error::protocol("Invalid Mieru destination"));
    }
    Address::from(target)
        .write_to_vec(output)
        .map_err(|e| Error::protocol(e.to_string()))
}

fn read_reply(input: &mut impl Read) -> Result<()> {
    let mut head = [0; 3];
    input.read_exact(&mut head)?;
    if head != [5, 0, 0] {
        return Err(Error::protocol(format!(
            "Invalid or rejected Mieru SOCKS reply (status {})",
            head[1]
        )));
    }
    let bound = Address::read_from_reader(input).map_err(|e| Error::protocol(e.to_string()))?;
    if matches!(bound, Address::Domain(name, _) if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 127))
    {
        return Err(Error::protocol("Invalid Mieru bound address"));
    }
    Ok(())
}

impl super::RelayEntry for MieruOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.connect_target(target, end, cancel)?.into_stream()
    }
}

impl super::StreamHandshake for MieruOutbound {
    fn tunnel_over(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.establish(stream, &connect_request(target)?, end)?
            .into_stream()
    }
}

impl OutboundProxy for MieruOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Stream(self))
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn connect(&self) -> Result<()> {
        let mut tunnel = self.open(&[], Instant::now() + TIMEOUT, &CancellationToken::new())?;
        tunnel.finish_write()?;
        Ok(())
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

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.udp.is_some()
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.udp()?.exchange(self, target, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.udp()?.submit(self, target, data, sink)
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(test_url, timeout)?;
        let target = TargetAddr::from(&probe);
        let end = Instant::now() + probe.remaining()?;
        let tunnel = self.connect_target(&target, end, &CancellationToken::new())?;
        probe.finish_stream(Box::new(tunnel))
    }
}

struct Tunnel<S = TcpStream> {
    socket: S,
    sender: wire::Sender,
    receiver: wire::Receiver,
    deadline: Option<Instant>,
}

impl<S: SyncStream + 'static> Tunnel<S> {
    fn into_stream(mut self) -> Result<BoxStream> {
        self.socket.set_read_timeout(None)?;
        self.socket.set_write_timeout(None)?;
        self.deadline = None;
        Ok(Box::new(self))
    }
}

impl<S: SyncStream> Read for Tunnel<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let result = match self.deadline {
            Some(end) => self.receiver.read(
                &mut Handshake {
                    io: &mut self.socket,
                    end,
                },
                buf,
            ),
            None => self.receiver.read(&mut self.socket, buf),
        };
        if let Err(e) = &result {
            if !matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                let _ = self.socket.shutdown(Shutdown::Both);
            }
        } else if self.receiver.close_requested() {
            self.finish_write()?;
        }
        result
    }
}

impl<S: SyncStream> Write for Tunnel<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = match self.deadline {
            Some(end) => self.sender.write(
                &mut Handshake {
                    io: &mut self.socket,
                    end,
                },
                buf,
            ),
            None => self.sender.write(&mut self.socket, buf),
        };
        if result.is_err() {
            let _ = self.socket.shutdown(Shutdown::Both);
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl<S: SyncStream> SyncStream for Tunnel<S> {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.socket.shutdown(how)
    }

    fn finish_write(&mut self) -> io::Result<()> {
        let reply = self.receiver.close_requested();
        if let Some(end) = self.deadline {
            self.socket.set_write_timeout(Some(left(end)?))?;
        }
        self.sender.close(&mut self.socket, reply)?;
        self.receiver.expect_close_response();
        Ok(())
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.socket.peer_addr()
    }

    fn enable_tcp_keepalive(&self) {
        self.socket.enable_tcp_keepalive();
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(timeout)
    }
}
