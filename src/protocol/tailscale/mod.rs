//! Native Tailscale client protocol support.
//!
//! * [`key`] 鈥?typed Curve25519 key encodings and helpers.
//! * [`noise`] 鈥?ts2021 control transport (`Noise_IK_25519_ChaChaPoly_BLAKE2s`).
//! * [`map`] 鈥?network map (MapResponse) state and streaming frame decoder.
//! * [`box`] 鈥?NaCl `crypto_box` used by DERP relay framing.
//! * [`control`] 鈥?control plane HTTP upgrade, `/key`, register and map calls.
//! * [`derp`] 鈥?DERP relay client for NAT-restricted peers.

#[cfg(feature = "tailscale")]
pub mod control;
#[cfg(feature = "tailscale")]
pub mod derp;
#[cfg(any(feature = "tailscale-core", feature = "tailscale"))]
pub mod disco;
#[cfg(feature = "tailscale")]
pub mod h2;
pub mod key;
#[cfg(any(feature = "std", feature = "tailscale-core"))]
pub mod map;
#[cfg(all(test, feature = "tailscale"))]
pub(crate) mod mock;
pub mod nacl_box;
#[cfg(feature = "tailscale")]
pub mod noise;
#[cfg(any(feature = "tailscale-core", feature = "tailscale"))]
pub mod noise_core;
