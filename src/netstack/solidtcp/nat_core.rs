//! Platform-independent NAT table for SolidTCP.
//!
//! This implementation is intended for firmware and single-owner packet
//! loops. It deliberately has no locks, threads, atomics, or operating-system
//! socket types. The caller supplies a monotonic millisecond timestamp to
//! make expiration deterministic on any target.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::SocketAddr;
use core::time::Duration;

use super::error::{Result, SolidTcpError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatState {
    Active,
    Establishing,
    Closing,
    Closed,
}

#[derive(Debug, Clone)]
pub struct NatEntry {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub local_port: u16,
    pub created: u64,
    pub last_active: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub state: NatState,
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatKey {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

impl NatKey {
    pub const fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        Self { src, dst }
    }
}

#[derive(Debug, Clone)]
pub struct NatConfig {
    pub max_entries: usize,
    pub tcp_timeout: Duration,
    pub udp_timeout: Duration,
    pub port_start: u16,
    pub port_end: u16,
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            max_entries: 65_536,
            tcp_timeout: Duration::from_secs(300),
            udp_timeout: Duration::from_secs(60),
            port_start: 10_000,
            port_end: 60_000,
        }
    }
}

impl NatConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0 {
            return Err(SolidTcpError::Unsupported(
                "NAT max_entries must be greater than zero".into(),
            ));
        }
        if self.port_end <= self.port_start {
            return Err(SolidTcpError::Unsupported(
                "NAT port_end must be greater than port_start".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
struct Record {
    key: NatKey,
    protocol: Protocol,
    entry: NatEntry,
}

#[derive(Debug, Clone)]
pub struct NatTable {
    records: Vec<Record>,
    config: NatConfig,
    next_port: u16,
}

impl Default for NatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NatTable {
    pub fn new() -> Self {
        Self::with_config(NatConfig::default())
    }

    pub fn with_config(config: NatConfig) -> Self {
        Self::try_with_config(config).expect("invalid NAT configuration")
    }

    pub fn try_with_config(config: NatConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            next_port: config.port_start,
            records: Vec::new(),
            config,
        })
    }

    pub fn config(&self) -> &NatConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    fn find(&self, protocol: Protocol, key: NatKey) -> Option<usize> {
        self.records
            .iter()
            .position(|record| record.protocol == protocol && record.key == key)
    }

    fn port_in_use(&self, protocol: Protocol, port: u16) -> bool {
        self.records
            .iter()
            .any(|record| record.protocol == protocol && record.entry.local_port == port)
    }

    fn alloc_port(&mut self, protocol: Protocol) -> Option<u16> {
        let range = self.config.port_end.checked_sub(self.config.port_start)?;
        for _ in 0..range {
            let port = self.next_port;
            self.next_port = if port + 1 >= self.config.port_end {
                self.config.port_start
            } else {
                port + 1
            };
            if !self.port_in_use(protocol, port) {
                return Some(port);
            }
        }
        None
    }

    fn insert(
        &mut self,
        protocol: Protocol,
        src: SocketAddr,
        dst: SocketAddr,
        domain: Option<String>,
        now_ms: u64,
        state: NatState,
    ) -> Result<NatEntry> {
        let key = NatKey::new(src, dst);
        if let Some(index) = self.find(protocol, key) {
            return Ok(self.records[index].entry.clone());
        }
        if self.records.len() >= self.config.max_entries {
            return Err(SolidTcpError::NatTableFull(self.config.max_entries));
        }
        let local_port = self
            .alloc_port(protocol)
            .ok_or(SolidTcpError::NatTableFull(self.config.max_entries))?;
        let entry = NatEntry {
            src,
            dst,
            local_port,
            created: now_ms,
            last_active: now_ms,
            bytes_tx: 0,
            bytes_rx: 0,
            state,
            domain,
        };
        self.records.push(Record {
            key,
            protocol,
            entry: entry.clone(),
        });
        Ok(entry)
    }

    pub fn insert_tcp(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        domain: Option<String>,
        now_ms: u64,
    ) -> Result<NatEntry> {
        self.insert(
            Protocol::Tcp,
            src,
            dst,
            domain,
            now_ms,
            NatState::Establishing,
        )
    }

    pub fn insert_udp(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        domain: Option<String>,
        now_ms: u64,
    ) -> Result<NatEntry> {
        self.insert(Protocol::Udp, src, dst, domain, now_ms, NatState::Active)
    }

    pub fn get_tcp(&self, src: SocketAddr, dst: SocketAddr) -> Option<NatEntry> {
        self.find(Protocol::Tcp, NatKey::new(src, dst))
            .map(|index| self.records[index].entry.clone())
    }

    pub fn get_udp(&self, src: SocketAddr, dst: SocketAddr) -> Option<NatEntry> {
        self.find(Protocol::Udp, NatKey::new(src, dst))
            .map(|index| self.records[index].entry.clone())
    }

    pub fn update_tcp_state(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        state: NatState,
        now_ms: u64,
    ) {
        if let Some(index) = self.find(Protocol::Tcp, NatKey::new(src, dst)) {
            self.records[index].entry.state = state;
            self.records[index].entry.last_active = now_ms;
        }
    }

    pub fn remove_tcp(&mut self, src: SocketAddr, dst: SocketAddr) {
        self.remove(Protocol::Tcp, NatKey::new(src, dst));
    }

    pub fn remove_udp(&mut self, src: SocketAddr, dst: SocketAddr) {
        self.remove(Protocol::Udp, NatKey::new(src, dst));
    }

    fn remove(&mut self, protocol: Protocol, key: NatKey) {
        if let Some(index) = self.find(protocol, key) {
            self.records.swap_remove(index);
        }
    }

    pub fn cleanup(&mut self, now_ms: u64) {
        let tcp_timeout = self.config.tcp_timeout.as_millis() as u64;
        let udp_timeout = self.config.udp_timeout.as_millis() as u64;
        self.records.retain(|record| {
            let timeout = match record.protocol {
                Protocol::Tcp => tcp_timeout,
                Protocol::Udp => udp_timeout,
            };
            record.entry.state != NatState::Closed
                && now_ms.saturating_sub(record.entry.last_active) <= timeout
        });
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn config() -> NatConfig {
        NatConfig {
            max_entries: 2,
            tcp_timeout: Duration::from_millis(10),
            udp_timeout: Duration::from_millis(5),
            port_start: 20_000,
            port_end: 20_003,
        }
    }

    #[test]
    fn allocates_distinct_ports_and_reuses_existing_flow() {
        let mut table = NatTable::with_config(config());
        let first = table.insert_tcp(addr(1000), addr(443), None, 1).unwrap();
        let same = table.insert_tcp(addr(1000), addr(443), None, 2).unwrap();
        assert_eq!(first.local_port, same.local_port);
        let second = table.insert_tcp(addr(1001), addr(443), None, 3).unwrap();
        assert_ne!(first.local_port, second.local_port);
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn cleanup_uses_protocol_timeout_and_closed_state() {
        let mut table = NatTable::with_config(config());
        table.insert_tcp(addr(1000), addr(443), None, 0).unwrap();
        table.insert_udp(addr(1001), addr(53), None, 0).unwrap();
        table.update_tcp_state(addr(1000), addr(443), NatState::Closed, 1);
        table.cleanup(6);
        assert!(table.is_empty());
    }

    #[test]
    fn full_table_rejects_new_entries_without_replacing_live_flows() {
        let mut table = NatTable::with_config(config());
        table.insert_tcp(addr(1000), addr(443), None, 0).unwrap();
        table.insert_udp(addr(1001), addr(53), None, 0).unwrap();
        let error = table.insert_udp(addr(1002), addr(53), None, 0).unwrap_err();
        assert!(matches!(error, SolidTcpError::NatTableFull(2)));
        assert!(table.get_tcp(addr(1000), addr(443)).is_some());
    }

    #[test]
    fn invalid_configuration_is_rejected_by_constructor() {
        let mut config = config();
        config.port_end = config.port_start;
        assert!(NatTable::try_with_config(config).is_err());
    }
}
