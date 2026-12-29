//! Shared minimal utilities for Corduit.
//!
//! This module carries a deliberately small surface area. It exists to
//! serve the parts of the engine (engine, dns, netstack, rpc) that need
//! common primitives, without forcing a heavyweight dependency on any
//! single layer:
//!
//! * `exec` — the synchronous scheduler: a typed layer over courierust's
//!   work-stealing `courierust::courierust_pool::ThreadPool`
//!   plus session admission control.
//! * `socket` — blocking socket primitives: timeout-bounded connect,
//!   hostname resolution, one-shot UDP exchange.
//! * `stream` — the canonical `SyncStream` trait and the bidirectional
//!   `stream::relay` that backs every proxy connection.
//! * `timer` — a single-threaded timer wheel whose callbacks run on the
//!   pool (health checks, provider refresh).
//! * `cancel` — `CancellationToken`, the synchronous cancellation
//!   primitive (a shared atomic + condition variable, no futures).
//! * [`url`] — a dependency-free, RFC 3986-subset URL parser covering
//!   `scheme://[userinfo@]host[:port][/path][?query][#fragment]`.
//! * `http` — an HTTP client built on `courierust` (replacing `hyper` +
//!   `rustls`): GET with timeout, redirect following, optional HTTP proxy,
//!   bounded bodies.
//! * `listener` — the accept loop and connection budget shared by the
//!   in-process servers, on top of courierust's per-connection engine.
//! * `roots` — system root-certificate loading for courierust's TLS stack
//!   (Windows cert store, Linux bundle, Android cacerts).
//! * `throttle` — `LogThrottle`, for conditions that are expected but can
//!   repeat thousands of times per second.
//!
//! # The synchronous model
//!
//! Corduit has **no async runtime**. Concurrency is layered:
//!
//! 1. Short tasks can use courierust's work-stealing pool (`exec`). Blocking
//!    DNS lookups reuse separate workers with an idle timeout.
//! 2. Unix and Windows use socket readiness for plain TCP relays. DIRECT
//!    tunnels can share a worker. Blocking transports use an upload worker.
//! 3. Each listener runs one accept thread and limits the number of live
//!    sessions, including those transferred to shared workers (`listener`).
//!
//! # Safety
//!
//! Platform calls and hardware intrinsics are isolated in small modules:
//! `roots` (reading the Windows certificate store requires calling the
//! Win32 API directly), the socket pin in `socket` (binding a socket to an
//! interface needs `setsockopt`), `readiness` (`poll` and `WSAPoll`),
//! `stream::tcp::splice` (Linux TCP transfers), the Windows socket
//! notification and segment-size queries in `stream::tcp::pool`, and the two
//! instruction back ends inside [`crypto`](crate::crypto) (the AES rounds
//! and the GHASH carry-less multiply — AES-NI / ARMv8 AES / PCLMULQDQ /
//! PMULL have no safe form; each sits behind a safe wrapper that consults
//! the runtime detection). Every unsafe call is spelled out and justified at
//! its site. The rest of this module stays under `deny(unsafe_code)`.

#![deny(unsafe_code)]

#[cfg(feature = "std")]
pub mod bogon;
#[cfg(feature = "std")]
pub mod domain;
#[cfg(feature = "std")]
pub mod error;
#[cfg(feature = "std")]
pub mod zstd;

pub mod url;

#[cfg(feature = "std")]
pub use crate::signal::cancel;
#[cfg(feature = "std")]
mod budget;
#[cfg(feature = "std")]
pub mod clock;
#[cfg(feature = "std")]
pub(crate) mod datagram;
#[cfg(any(feature = "quic", feature = "ip-tunnel", feature = "tls-mitm"))]
pub(crate) mod driver_wake;
#[cfg(feature = "std")]
pub mod exec;
#[cfg(feature = "std")]
pub mod http;
#[cfg(feature = "std")]
pub(crate) mod http_probe;
#[cfg(feature = "std")]
pub(crate) mod json_map;
#[cfg(feature = "std")]
pub mod listener;
#[cfg(feature = "std")]
pub mod lru;
#[cfg(not(feature = "std"))]
#[path = "lru_core.rs"]
pub mod lru;
#[cfg(all(feature = "std", any(unix, windows)))]
pub(crate) mod readiness;
#[cfg(feature = "std")]
pub mod roots;
#[cfg(feature = "std")]
pub mod shared_socket;
#[cfg(feature = "std")]
pub mod socket;
#[cfg(feature = "std")]
pub mod stream;
#[cfg(feature = "std")]
pub mod sync;
#[cfg(feature = "std")]
pub mod text;
#[cfg(feature = "std")]
pub mod throttle;
#[cfg(feature = "std")]
pub mod timer;

#[cfg(feature = "std")]
pub use cancel::CancellationToken;
#[cfg(feature = "std")]
pub use http::{HttpClient, HttpError, HttpResponse};
#[cfg(feature = "std")]
pub use socket::{connect, connect_host, udp_exchange};
#[cfg(feature = "std")]
pub use stream::{BoxStream, PrefixedStream, RelayStats, SyncStream, relay};
#[cfg(feature = "std")]
pub use throttle::LogThrottle;
pub use url::{Url, UrlError};

#[cfg(feature = "std")]
pub(crate) use crate::signal::drop_panic_payload;
