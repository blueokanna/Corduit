//! DNS integration for the engine, independent listener, TUN and physical network.
//!
//! [RecurseX](https://crates.io/crates/recurse-x) handles UDP, TCP, DoT, DoH,
//! DoH3, DoQ and MASQUE, DNSSEC validation, the wire codec, cache and snapshots.
//! [`engine_resolver`] compiles upstream groups and trust policy before the first
//! lookup, adds country filtering and keeps cache files separate by role and policy.
//! [`trusted`] records physical resolvers before desktop capture. [`server`] owns
//! the paired UDP/TCP listener. Synthetic TUN addresses belong to the packet stack.
//!
//! Named upstreams use explicit bootstrap addresses first, then literal addresses
//! from the default and fallback groups. DNSSEC requires a literal bootstrap when
//! a hostname needs resolution. A policy miss never starts a recursive walk.

pub use crate::common::{bogon, domain as pattern};
mod aliases;
pub(crate) use aliases::Aliases;
pub mod engine_resolver;
mod persistence;
pub(crate) mod physical;
pub use persistence::DnsPersistence;
pub use recurse_x::config::DnssecTrustAnchorJson as DnssecTrustAnchor;
pub mod server;
pub(crate) mod system;
pub use crate::common::socket::transport;
pub mod trusted;
pub mod upstream;

// RecurseX *is* the DNS engine, so its vocabulary is re-exported rather than
// duplicated: a second `RecordType` enum next to `RrType` would be a second
// implementation of "which record types exist", and the two would drift.
pub use pattern::{normalize_suffix, suffix_matches};
pub use recurse_x::{HeaderFlags, Message, Name, Question, RData, Rcode, Record, RrClass, RrType};
pub use server::DnsServer;
pub use upstream::{Upstream, UpstreamProtocol};
