//! QUIC control reads, UDP reassembly and response dispatch for Hysteria and TUIC.
use super::TargetAddr;
use crate::engine::error::{Error, Result};
use std::time::{Duration, Instant};

mod associations;
mod fragments;
pub(super) use associations::{Associations, Packet, UdpRelay, validate_udp};
pub(super) use fragments::Fragments;

/// Hysteria v1 writes an IP literal, v2 writes a host and port. Format once
/// per message so fragments can reuse the same bytes without a String.
#[cfg(any(feature = "hysteria", feature = "hysteria2"))]
pub(super) fn format_address(buf: &mut [u8], value: impl std::fmt::Display) -> Result<&[u8]> {
    use std::io::Write;
    let mut tail = &mut *buf;
    write!(tail, "{value}").map_err(|_| Error::protocol("Hysteria address too long"))?;
    let remaining = tail.len();
    Ok(&buf[..buf.len() - remaining])
}

pub(super) fn dial(
    protocol: &str,
    server: &str,
    port: u16,
    end: Instant,
    configure: impl FnOnce(std::net::SocketAddr) -> crate::protocol::quic::ClientConfig,
) -> Result<(std::sync::Arc<crate::protocol::quic::ClientConnection>, u64)> {
    let network = crate::common::socket::transport::begin_dial();
    let addr = crate::common::socket::resolve_host(server, port, remaining(end)?)
        .map_err(|e| {
            Error::network(format!(
                "Failed to resolve {protocol} server {server}:{port}: {e}"
            ))
        })?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::network(format!(
                "No addresses found for {protocol} server {server}:{port}"
            ))
        })?;
    let mut config = configure(addr);
    config.handshake_timeout = config.handshake_timeout.min(remaining(end)?);
    let connection = crate::protocol::quic::QuicClient::new(config)
        .connect()
        .map_err(super::tcp::quic_setup_error)?;
    if network != courierust::courierust_net::outbound::generation() {
        connection.close();
        return Err(Error::network(format!(
            "Network changed during {protocol} handshake"
        )));
    }
    Ok((connection, network))
}

pub(super) fn wipe_credential(value: &mut String) {
    crate::crypto::util::zeroize(&mut std::mem::take(value).into_bytes());
}

/// All fields of a handshake share the original absolute deadline. The QUIC
/// reader parks internally and checks the deadline on each wakeup.
pub(super) struct ControlReader<'a>(
    pub &'a mut crate::protocol::quic::QuicRecvStream,
    pub Instant,
);

impl std::io::Read for ControlReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read_with_deadline(buf, self.1)
    }
}

#[cfg(any(feature = "hysteria", feature = "hysteria2"))]
pub(super) fn skip_field(reader: &mut impl std::io::Read, len: u64, limit: usize) -> Result<()> {
    if len > limit as u64 {
        return Err(Error::protocol("Hysteria response field too large"));
    }
    let mut left = len as usize;
    let mut scratch = [0; 512];
    while left != 0 {
        let take = left.min(scratch.len());
        reader.read_exact(&mut scratch[..take])?;
        left -= take;
    }
    Ok(())
}

pub(super) fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("QUIC relay timed out"))
}
