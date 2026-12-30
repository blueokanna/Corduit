//! # Corduit Protocol
//!
//! Native, in-repo implementations of the wire protocols and transports used by
//! the Corduit engine — no third-party protocol forks, one version, tested
//! together with the rest of the workspace.
//!
//! ## Modules
//!
//! | Module | Purpose |
//! |---|---|
//! | [`address`] | SOCKS-style address encoding/decoding (`Address`, `AddressType`) |
//! | `quic` | QUIC v1 client transport on courierust codecs (TLS 1.3-over-QUIC) — feature `quic` |
//! | `tls13` | `ClientHello` generation (`tls13-core`) and the TLS 1.3 client (`tls13`) |
//! | `reality` | REALITY wire helpers (`reality-core`) and the client (`reality`) |
//! | `tls` | TLS client/server layers over courierust — feature `tls` |
//! | `ws` | WebSocket (RFC 6455) transport over any `SyncStream`, client and server — feature `std` |
//! | `wireguard-core` | Portable WireGuard handshake and authenticated transport core |
//! | `wireguard` | WireGuard handshake & data-path primitives plus the desktop session layer — feature `wireguard` |
//! | `tailscale-core` | Portable Tailscale key, Disco, netmap and ts2021 Noise codecs and private Mesh signalling |
//! | `tailscale` | Tailscale control client, private Mesh and DERP relay connections |
//! | `easytier-core` | Portable EasyTier framing, protobuf messages and packet crypto |
//! | `ikev2` | Bounded IKEv2 packet and security-association codecs — feature `ikev2` |
//!
//! Feature-gated modules are marked with the corresponding crate feature
//! (`tls`, `wireguard-core`, `wireguard`, `quic`, `tls13`, `reality`) or with `std`, which the
//! WebSocket transport needs for its sockets and timeouts.
//!
//! ## Quick start
//!
//! ```rust
//! use corduit::protocol::address::{Address, AddressType};
//!
//! let addr = Address::from_domain("example.com", 443);
//! assert_eq!(addr.address_type(), AddressType::Domain);
//!
//! let mut buf = Vec::new();
//! addr.write_to_vec(&mut buf);
//! let (decoded, _consumed) = Address::read_from(&buf).expect("valid address");
//! assert_eq!(addr, decoded);
//! ```

/// String-based codec for unit-variant enums whose JSON form is a plain string
/// (e.g. `"mode": "gun"`), preserving the existing config spelling.
///
/// nextjson's derived enum codec is externally tagged (`{"gun": null}`);
/// protocol configs spell these values as strings, so the enums below get an
/// explicit string codec instead of the derive.
#[macro_export]
macro_rules! impl_protocol_enum {
    ($ty:ident { $($variant:ident => $canonical:literal $(| $alias:literal)*),+ $(,)? }) => {
        impl ::nextjson::NsonSchema for $ty {
            const SCHEMA: ::nextjson::TypeSchema = ::nextjson::TypeSchema::Str;
        }
        impl ::nextjson::NsonSerialize for $ty {
            fn nextencode<E: ::nextjson::FormatEncoder>(
                &self,
                e: &mut E,
            ) -> ::core::result::Result<(), E::Error> {
                let name = match self {
                    $($ty::$variant => $canonical,)+
                };
                e.write_str(name)
            }
        }
        impl<'de> ::nextjson::NsonDeserialize<'de> for $ty {
            fn nextdecode_into<D: ::nextjson::FormatDecoder<'de>>(
                d: &mut D,
                out: &mut ::nextjson::DecodeSlot<Self>,
            ) -> ::core::result::Result<(), D::Error> {
                let s = d.string()?;
                let value = match s.as_ref() {
                    $($canonical $(| $alias)* => $ty::$variant,)+
                    other => {
                        return Err(::nextjson::Error::custom(
                            format!("invalid {} value: {other}", stringify!($ty)),
                        )
                        .into());
                    }
                };
                out.write(value);
                Ok(())
            }
        }
    };
}

pub mod address;
#[cfg(all(feature = "std", feature = "tls"))]
pub mod cert;
#[cfg(any(feature = "ip-tunnel", feature = "cstp-core"))]
pub mod cstp;
pub mod error;
#[cfg(any(feature = "ip-tunnel", feature = "gpst-core"))]
pub mod gpst;
#[cfg(any(feature = "std", feature = "mieru-core"))]
pub mod mieru;
pub mod mschap;
#[cfg(any(feature = "std", feature = "naive-core"))]
pub mod naive;
#[cfg(feature = "std")]
pub mod obfs;
#[cfg(feature = "std")]
pub(crate) mod packetaddr;
#[cfg(any(
    feature = "ikev2-core",
    feature = "ikev2",
    feature = "sstp-core",
    feature = "sstp",
    feature = "easytier-core",
    feature = "easytier",
    feature = "tailscale-core",
    feature = "tailscale"
))]
pub mod random;
#[cfg(any(feature = "std", feature = "wireguard-core", feature = "wireguard"))]
mod replay;
#[cfg(feature = "std")]
pub(crate) mod salts;
#[cfg(feature = "std")]
pub(crate) mod shadowsocks;
#[cfg(feature = "std")]
pub(crate) mod snell;
#[cfg(any(feature = "std", feature = "snell-core"))]
pub mod snell_v6;
#[cfg(any(feature = "std", feature = "sudoku-core"))]
pub mod sudoku;
#[cfg(feature = "ip-tunnel")]
pub(crate) mod tsubasa;
pub mod uot;

#[cfg(all(feature = "std", feature = "quic"))]
pub mod quic;
#[cfg(feature = "reality-core")]
pub mod reality;
#[cfg(all(feature = "std", feature = "tls"))]
pub mod tls;
#[cfg(feature = "tls13-core")]
pub mod tls13;

#[cfg(any(feature = "easytier-core", feature = "easytier"))]
pub mod easytier;
#[cfg(any(feature = "ikev2-core", feature = "ikev2"))]
pub mod ikev2;
#[cfg(feature = "shadowtls-core")]
pub mod shadowtls;
#[cfg(any(feature = "sstp-core", feature = "sstp"))]
pub mod sstp;
#[cfg(any(feature = "tailscale-core", feature = "tailscale"))]
pub mod tailscale;
#[cfg(feature = "std")]
pub(crate) mod vless;
#[cfg(any(feature = "wireguard-core", feature = "wireguard"))]
pub mod wireguard;
#[cfg(feature = "std")]
pub mod ws;

pub use address::{Address, AddressType};
pub use error::{ProtocolError, Result};
