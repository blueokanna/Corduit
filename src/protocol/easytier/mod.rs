//! Native EasyTier peer protocol support.
//!
//! * [`proto`] — peer-manager framing, handshake messages, OSPF route
//!   information and the RPC envelope.
//! * [`crypto`] — SipHash-1-3 network key derivation and packet payload
//!   encryption (AES-128-GCM by default, matching EasyTier's defaults).

pub mod crypto;
pub mod noise;
pub mod proto;
#[cfg(feature = "std")]
pub mod secure;
