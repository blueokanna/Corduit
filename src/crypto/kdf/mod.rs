//! Key derivation functions.

mod argon2;
mod hkdf;

#[cfg(feature = "ip-tunnel")]
pub(crate) use argon2::argon2id_cancellable;
pub use argon2::{Argon2Error, Argon2idParams, argon2id};
pub use hkdf::{Hkdf, HkdfError};
