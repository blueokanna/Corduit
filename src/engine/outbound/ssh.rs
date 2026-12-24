//! SSH-2 TCP forwarding. Each dial authenticates a fresh transport and opens a
//! single RFC 4254 `direct-tcpip` channel. Destination names resolve remotely.
//!
//! Set `server`, `port`, `username`, and `host-key` (OpenSSH `SHA256:...` or
//! `ssh-ed25519 ...`). Supply exactly one `password` or `private-key` (inline
//! unencrypted OpenSSH Ed25519). Only the native password and signed publickey
//! methods are supported. No agent, local key files or known-hosts fallback.
//!
//! The peer must offer curve25519-sha256, ssh-ed25519, aes128-gcm@openssh.com
//! and no compression. Server rekeys recheck the pin and preserve the original
//! session ID. Keys expire after one hour or 1 GiB per direction.

mod auth;
mod channel;
mod kex;
mod packet;
#[cfg(test)]
mod tests;

use super::{OutboundProxy, TargetAddr, TcpDialer, tcp};
use crate::common::CancellationToken;
use crate::common::http_probe::HttpProbe;
use crate::common::stream::handshake::left;
use crate::common::stream::{BoxStream, StreamHandle};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use auth::Credential;
use channel::Channel;
use kex::Transport;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HANDSHAKE: Duration = Duration::from_secs(30);

pub struct SshOutbound {
    tag: String,
    server: String,
    port: u16,
    username: String,
    pin: [u8; 32],
    credential: Credential,
}

impl SshOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .filter(|s| valid_host(s))
            .ok_or_else(|| Error::config("Invalid SSH server"))?;
        let port = config
            .port
            .filter(|&p| p != 0)
            .ok_or_else(|| Error::config("Invalid SSH port"))?;
        let option = |name: &str| {
            config
                .options
                .get(name)
                .map(|value| {
                    value
                        .as_str()
                        .ok_or_else(|| Error::config(format!("SSH {name} must be a string")))
                })
                .transpose()
        };
        let username = option("username")?
            .filter(|s| (1..=255).contains(&s.len()) && !s.contains('\0'))
            .ok_or_else(|| Error::config("SSH username must be 1..=255 bytes without NUL"))?
            .to_owned();
        let pin = auth::parse_pin(
            option("host-key")?.ok_or_else(|| Error::config("SSH host-key pin required"))?,
        )?;
        let credential = Credential::parse(option("password")?, option("private-key")?)?;
        if config
            .options
            .get("udp")
            .is_some_and(|v| v.as_bool() != Some(false))
        {
            return Err(Error::config("SSH direct-tcpip does not support UDP"));
        }
        Ok(Self {
            tag: config.tag,
            server,
            port,
            username,
            pin,
            credential,
        })
    }

    fn login(
        &self,
        cancel: &CancellationToken,
        end: Instant,
    ) -> Result<(Arc<TcpStream>, Transport)> {
        tcp::check_cancelled(cancel)?;
        let socket = Arc::new(crate::common::socket::connect_host(
            &self.server,
            self.port,
            left(end)?,
        )?);
        let weak = Arc::downgrade(&socket);
        cancel.on_cancel(move || {
            if let Some(socket) = weak.upgrade() {
                let _ = socket.shutdown_shared(Shutdown::Both);
            }
        });
        tcp::check_cancelled(cancel)?;
        socket.set_nodelay(true)?;
        let mut io = Timed {
            socket: &socket,
            end,
        };
        let mut transport = Transport::start(&mut io, self.pin)?;
        transport.authenticate(&mut io, &self.username, &self.credential)?;
        Ok((socket, transport))
    }

    fn open(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
        probe: bool,
    ) -> Result<BoxStream> {
        if target.port() == 0 || matches!(target, TargetAddr::Domain(host, _) if !valid_host(host))
        {
            return Err(Error::config("Invalid SSH direct-tcpip target"));
        }
        let (socket, transport) = self.login(cancel, end)?;
        let stream = Channel::open(socket, transport, target, end, probe.then_some(end))?;
        tcp::check_cancelled(cancel)?;
        left(end)?;
        Ok(Box::new(stream))
    }
}

fn valid_host(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

impl super::RelayEntry for SshOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.open(cancel, target, end, false)
    }
}

impl OutboundProxy for SshOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn connect(&self) -> Result<()> {
        self.login(&CancellationToken::new(), Instant::now() + HANDSHAKE)
            .map(drop)
    }

    fn disconnect(&self) -> Result<()> {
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

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(url, timeout.min(HANDSHAKE))?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let end = Instant::now() + probe.remaining()?;
        probe.finish_stream(self.open(&CancellationToken::new(), &target, end, true)?)
    }
}

// Read and write deadlines are independent, even when both share the socket.
struct Timed<'a> {
    socket: &'a TcpStream,
    end: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(left(self.end)?))?;
        self.socket.read(buf)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(left(self.end)?))?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
