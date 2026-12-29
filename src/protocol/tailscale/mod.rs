//! Native Tailscale client protocol support.
//!
//! * [`key`] provides typed Curve25519 key encodings and helpers.
//! * [`map`] tracks network map (MapResponse) state and decodes streaming frames.
//! * [`nacl_box`] implements the NaCl `crypto_box` used by DERP.
//! * [`mesh`] implements Corduit's private roster signalling, contact lookup
//!   and timers for upgrading a relayed path to direct UDP.
//!
//! The `tailscale` feature adds the `noise` transport adapter for ts2021,
//! the `control` client for HTTP upgrade, key discovery, registration and map
//! requests, and the `derp` relay client for NAT-restricted peers.

#[cfg(feature = "tailscale")]
pub mod control;
#[cfg(feature = "tailscale")]
pub mod derp;
#[cfg(any(feature = "tailscale-core", feature = "tailscale"))]
pub mod disco;
#[cfg(feature = "tailscale")]
pub(crate) mod filter;
#[cfg(feature = "tailscale")]
pub mod h2;
pub mod key;
#[cfg(any(feature = "std", feature = "tailscale-core"))]
pub mod map;
#[cfg(any(feature = "tailscale-core", feature = "tailscale"))]
pub mod mesh;
#[cfg(all(test, feature = "tailscale"))]
pub(crate) mod mock;
pub mod nacl_box;
#[cfg(feature = "tailscale")]
pub mod noise;
#[cfg(any(feature = "tailscale-core", feature = "tailscale"))]
pub mod noise_core;
