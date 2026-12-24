//! QUIC control reads, UDP reassembly and response dispatch for Hysteria and TUIC.
use super::TargetAddr;
use crate::engine::error::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

mod associations;
pub(super) use associations::{Associations, Packet, UdpRelay, validate_udp};

pub(super) fn dial(
    protocol: &str,
    server: &str,
    port: u16,
    end: Instant,
    configure: impl FnOnce(std::net::SocketAddr) -> crate::protocol::quic::ClientConfig,
) -> Result<(std::sync::Arc<crate::protocol::quic::ClientConnection>, u64)> {
    let network = courierust::courierust_net::outbound::generation();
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

struct Pending {
    count: u8,
    target: Option<TargetAddr>,
    parts: BTreeMap<u8, Vec<u8>>,
    since: Instant,
    size: usize,
}

#[derive(Default)]
pub(super) struct Fragments(HashMap<(u32, u16), Pending>);

impl Fragments {
    fn expire(&mut self, now: Instant) {
        self.0
            .retain(|_, p| now.duration_since(p.since) < Duration::from_secs(10));
    }

    // At most 64 incomplete UDP payloads, each capped at 65535 bytes.
    pub(super) fn add(
        &mut self,
        key: (u32, u16),
        index: u8,
        count: u8,
        target: Option<TargetAddr>,
        payload: Vec<u8>,
    ) -> Option<(TargetAddr, Vec<u8>)> {
        if index >= count || (index == 0 && target.is_none()) {
            return None;
        }
        let now = Instant::now();
        self.expire(now);
        if self.0.len() >= 64 && !self.0.contains_key(&key) {
            return None;
        }
        let pending = self.0.entry(key).or_insert_with(|| Pending {
            count,
            target: None,
            parts: BTreeMap::new(),
            since: now,
            size: 0,
        });
        if pending.count != count
            || pending.parts.contains_key(&index)
            || pending.size + payload.len() > 65535
        {
            return None;
        }
        if let Some(addr) = target {
            if pending.target.as_ref().is_some_and(|old| *old != addr) {
                return None;
            }
            pending.target = Some(addr);
        }
        pending.size += payload.len();
        pending.parts.insert(index, payload);
        if pending.parts.len() != count as usize {
            return None;
        }
        let complete = self.0.remove(&key)?;
        let mut data = Vec::with_capacity(complete.size);
        for part in complete.parts.into_values() {
            data.extend(part);
        }
        Some((complete.target?, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragments_preserve_identity_order_and_limits() {
        let mut a = Fragments::default();
        let addr = TargetAddr::Domain("a.example".into(), 443);
        for packet in 0..64 {
            assert!(a.add((1, packet), 1, 2, None, vec![packet as u8]).is_none());
        }
        assert!(a.add((1, 65), 1, 2, None, vec![0]).is_none());
        assert!(a.add((1, 2), 1, 2, None, vec![99]).is_none());
        assert!(a.add((1, 2), 0, 3, Some(addr.clone()), vec![0]).is_none());
        assert!(
            a.add((1, 2), 0, 2, Some(addr.clone()), vec![0; 65535])
                .is_none()
        );
        assert_eq!(
            a.add((1, 2), 0, 2, Some(addr.clone()), vec![1]).unwrap(),
            (addr, vec![1, 2])
        );
        for p in a.0.values_mut() {
            p.since -= Duration::from_secs(11);
        }
        assert!(a.add((2, 1), 1, 2, None, vec![0]).is_none());
        assert_eq!(a.0.len(), 1);
    }
}
