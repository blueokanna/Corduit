//! # NAT traversal
//!
//! [`stun`] encodes binding requests and decodes mapped addresses. [`ice`]
//! authenticates candidate checks. [`turn`] manages UDP allocations, permissions
//! and indications. These modules support `no_std + alloc`. The host supplies
//! sockets, timers, fresh transaction IDs and the expected server address.
//!
//! ## UDP reachability
//!
//! [RFC 4787] distinguishes the mapping of an internal endpoint to a public
//! address and port from the filtering of incoming packets. The table assumes
//! that both networks permit UDP. Either peer's firewall can still block it.
//!
//! | Mapping | Filtering | Implication for a direct path |
//! |---|---|---|
//! | Endpoint-independent | Endpoint-independent | A peer can probe the mapped endpoint while the mapping is live. |
//! | Endpoint-independent | Address-dependent | Send to the peer's IP address to allow replies from that address. |
//! | Endpoint-independent | Address-and-port-dependent | Send to the peer's exact IP address and port to allow replies. |
//! | Address-dependent | Any | A different destination IP may receive a different mapping. |
//! | Address-and-port-dependent | Any | Even a different port at the same IP may receive a different mapping. |
//!
//! With `std`, `discover` measures NAT behaviour and estimates a port stride.
//! The standalone `punch` helper sends authenticated UDP probes to the supplied
//! candidates. The caller must agree on roles and a session secret with the
//! peer. The helper does not attempt TCP simultaneous open. Mappings that vary
//! with the destination can make a STUN observation unusable for another peer.
//! A predicted port only helps when the allocator is sufficiently predictable.
//!
//! ## Private Mesh
//!
//! With `tailscale`, Corduit's private Mesh driver exchanges candidates using
//! its configured roster. It promotes a direct path only after receiving an
//! authenticated ICE response from the candidate for the pending transaction.
//! WireGuard authenticates the application traffic independently.
//!
//! Direct UDP is the default and requires a reachable initial contact. An
//! explicitly configured DERP region can carry traffic and coordinate checks
//! for a direct path. Forced TURN uses a separate UDP relay configuration and
//! fixed peer endpoints. Both relay modes require reachable servers.
//!
//! [RFC 4787]: https://www.rfc-editor.org/rfc/rfc4787

pub mod error;
pub mod ice;
pub mod stun;
pub mod turn;

#[cfg(feature = "std")]
pub mod discover;
#[cfg(feature = "std")]
pub mod punch;

pub use error::NatError;
pub use stun::{Attribute, Message, MessageClass, Method, TransactionId};
