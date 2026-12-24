use super::config::Proto;
use super::remaining;
use crate::common::driver_wake::transient;
use crate::common::socket;
use crate::engine::error::{Error, Result};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_FRAME: usize = 4096;
const SETUP_POLL: Duration = Duration::from_millis(100);
pub(super) const POLL: Duration = Duration::from_millis(5);

enum Socket {
    Tcp(Arc<TcpStream>),
    Udp(UdpSocket),
}

pub(super) struct Transport {
    socket: Socket,
    input: Vec<u8>,
    used: usize,
    end: usize,
}

impl Transport {
    pub(super) fn connect(proto: Proto, endpoint: SocketAddr, deadline: Instant) -> Result<Self> {
        let timeout = remaining(deadline)?;
        let socket = match proto {
            Proto::Tcp => {
                let tcp = socket::connect(&endpoint, timeout.min(Duration::from_secs(10)))?;
                tcp.set_nodelay(true)?;
                Socket::Tcp(Arc::new(tcp))
            }
            Proto::Udp => {
                let udp =
                    socket::udp_bind_for(([0; 4], 0).into(), SETUP_POLL, Some(endpoint.ip()))?;
                udp.connect(endpoint)?;
                Socket::Udp(udp)
            }
        };
        let timeout = remaining(deadline)?;
        let write = Some(timeout.min(Duration::from_secs(5)));
        match &socket {
            Socket::Tcp(s) => s.set_write_timeout(write)?,
            Socket::Udp(s) => s.set_write_timeout(write)?,
        }
        let transport = Self {
            socket,
            input: vec![0; MAX_FRAME + 2],
            used: 0,
            end: 2,
        };
        transport.read_timeout(timeout.min(SETUP_POLL))?;
        Ok(transport)
    }

    pub(super) fn udp(&self) -> bool {
        matches!(self.socket, Socket::Udp(_))
    }

    pub(super) fn read_timeout(&self, delay: Duration) -> io::Result<()> {
        match &self.socket {
            Socket::Tcp(s) => s.set_read_timeout(Some(delay)),
            Socket::Udp(s) => s.set_read_timeout(Some(delay)),
        }
    }

    pub(super) fn readable(&self, link: &super::IpLink, delay: Duration) -> io::Result<bool> {
        match &self.socket {
            #[cfg(any(unix, windows))]
            Socket::Tcp(s) => link
                .wake
                .stream_readable(&crate::common::stream::PollSource(s.clone()), delay),
            #[cfg(any(
                test,
                feature = "quic",
                feature = "wireguard",
                feature = "ikev2",
                feature = "tailscale"
            ))]
            Socket::Udp(s) => link.wake.readable(s, delay),
            #[allow(unreachable_patterns)]
            _ => Ok(true),
        }
    }

    pub(super) fn send(&self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() || packet.len() > MAX_FRAME {
            return Err(Error::protocol("Invalid OpenVPN packet length"));
        }
        match &self.socket {
            Socket::Tcp(tcp) => {
                let mut frame = Vec::with_capacity(packet.len() + 2);
                frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                frame.extend_from_slice(packet);
                tcp.as_ref().write_all(&frame)?;
            }
            Socket::Udp(udp) => {
                if udp.send(packet)? != packet.len() {
                    return Err(Error::network("Short OpenVPN datagram write"));
                }
            }
        }
        Ok(())
    }

    pub(super) fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match &self.socket {
            Socket::Udp(udp) => match udp.recv(&mut self.input) {
                Ok(n) if (1..=MAX_FRAME).contains(&n) => Ok(Some(self.input[..n].to_vec())),
                Ok(_) => Ok(None),
                Err(e) if transient(&e) => Ok(None),
                #[cfg(windows)]
                Err(e) if e.raw_os_error() == Some(10040) => Ok(None), // WSAEMSGSIZE
                Err(e) => Err(e.into()),
            },
            Socket::Tcp(tcp) => {
                // A timeout may split either the length word or the body. Never
                // consume bytes belonging to the following frame.
                match tcp.as_ref().read(&mut self.input[self.used..self.end]) {
                    Ok(0) => return Err(Error::network("OpenVPN transport closed")),
                    Ok(n) => self.used += n,
                    Err(e) if transient(&e) => return Ok(None),
                    Err(e) => return Err(e.into()),
                }
                if self.used != self.end {
                    return Ok(None);
                }
                if self.end == 2 {
                    let n = u16::from_be_bytes([self.input[0], self.input[1]]) as usize;
                    if !(1..=MAX_FRAME).contains(&n) {
                        return Err(Error::protocol("Invalid OpenVPN TCP frame length"));
                    }
                    self.end += n;
                    return Ok(None);
                }
                let packet = self.input[2..self.end].to_vec();
                self.used = 0;
                self.end = 2;
                Ok(Some(packet))
            }
        }
    }
}
