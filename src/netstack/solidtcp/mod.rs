//! Corduit SolidTCP - High-performance user-space TCP/IP stack
//!
//! This module provides a complete user-space TCP/IP stack implementation
//! based on smoltcp, designed for transparent proxy (tun2socks) functionality.
//!
//! # Features
//!
//! - Full TCP state machine with proper connection handling
//! - UDP session management with NAT support
//! - DNS interception with Fake-IP support
//! - A bounded proxy-connection budget with backpressure
//! - Traffic statistics and monitoring
//!
//! The stack is fully synchronous: packet processing runs inline on the
//! caller thread and long-lived relays run on dedicated OS threads. There is
//! no async runtime dependency.
//!
//! # Architecture
//!
//! ```text
//! +-------------------------------------------------------------+
//! |                   Application Layer                         |
//! | (HTTP, HTTPS, DNS, etc.)                                    |
//! +-------------------------------------------------------------+
//!                              |
//!                              v
//! +-------------------------------------------------------------+
//! |                   SolidTCP Stack                            |
//! | +-------------+ +-------------+ +-------------+             |
//! | |TCP Manager  | |UDP Manager  | |DNS Handler  |             |
//! | +-------------+ +-------------+ +-------------+             |
//! |          |             |              |                     |
//! |          +-------------+--------------+                     |
//! |                        |                                    |
//! | +-----------------------------------------------------+    |
//! | |             Packet Processor                        |    |
//! | | (IP parsing, checksum, fragmentation)               |    |
//! | +-----------------------------------------------------+    |
//! +-------------------------------------------------------------+
//!                              |
//!                              v
//! +-------------------------------------------------------------+
//! |                   TUN Device                                |
//! | (Virtual network interface)                                 |
//! +-------------------------------------------------------------+
//! ```

#[cfg(feature = "std")]
pub mod device;
#[cfg(feature = "std")]
pub mod dns;
pub mod error;
#[cfg(feature = "std")]
mod fragment;
#[cfg(feature = "std")]
pub mod nat;
#[cfg(not(feature = "std"))]
#[path = "nat_core.rs"]
pub mod nat;
pub mod packet;
#[cfg(feature = "solidtcp-core")]
pub mod portable;
#[cfg(any(feature = "std", feature = "solidtcp-core"))]
pub mod receive;
#[cfg(any(feature = "std", feature = "solidtcp-core"))]
pub mod send;
#[cfg(feature = "std")]
pub mod stack;
#[cfg(feature = "std")]
pub mod stats;
#[cfg(feature = "std")]
pub mod tcp;
#[cfg(feature = "std")]
pub mod udp;

// Re-exports for convenience
#[cfg(feature = "std")]
pub use device::{DeviceConfig, DeviceStats, VirtualDevice};
#[cfg(feature = "std")]
pub use dns::{
    ClientDnsMode, ClientDnsSettings, DnsHandler, DnsQuery, DnsVerdict, FakeIpConfig, FakeIpPool,
    HOSTS_TTL_SECS, REAL_ANSWER_TTL_SECS,
};
pub use error::{Result, SolidTcpError};
#[cfg(feature = "std")]
pub use nat::{NatConfig, NatEntry, NatKey, NatState, NatTable};
pub use packet::{
    PacketBuilder, PacketParser, ParsedPacket, TcpFlags, build_ipv4_tcp, build_ipv4_udp,
    build_ipv6_tcp, build_ipv6_udp, build_tcp, build_udp, parse_packet,
};
#[cfg(feature = "std")]
pub use stack::{SolidStack, StackBuilder, StackConfig};
#[cfg(feature = "std")]
pub use stats::{ConnectionStats, StackStats, StatsSnapshot};
#[cfg(feature = "std")]
pub use tcp::{TcpAction, TcpConfig, TcpConnection, TcpManager, TcpState};
#[cfg(feature = "std")]
pub use udp::{UdpConfig, UdpManager, UdpSession, UdpSessionState};

// Android/OHOS-specific exports for socket protection
#[cfg(all(feature = "std", any(target_os = "android", target_env = "ohos")))]
pub use stack::{
    clear_protect_callback, has_protect_callback, protect_socket, set_protect_callback,
};

/// Prelude module for common imports
pub mod prelude {
    pub use crate::netstack::solidtcp::error::{Result, SolidTcpError};
    pub use crate::netstack::solidtcp::packet::{PacketBuilder, PacketParser};
    #[cfg(feature = "std")]
    pub use crate::netstack::solidtcp::stack::{SolidStack, StackBuilder, StackConfig};
    #[cfg(feature = "std")]
    pub use crate::netstack::solidtcp::stats::StackStats;
}
