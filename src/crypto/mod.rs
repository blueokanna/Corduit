//! # corduit-crypto
//!
//! `no_std` cryptographic primitives for the Corduit proxy engine. Every
//! algorithm here is implemented from scratch against the published
//! specification (RFC 1321 / RFC 6234 / FIPS 180-4 / FIPS 202 /
//! RFC 7693 / BLAKE3 spec / RFC 8439 / NIST SP 800-38D / RFC 5869 / RFC 7748).
//! The one codec that is *not* reimplemented is base64: it comes from
//! `courierust_crypto`, so the workspace holds a single implementation of
//! the bit packing (see [`codec`]).
//!
//! ## Design
//!
//! * **`no_std` first** — the core of every primitive works on fixed-size
//!   buffers/arrays and needs no allocator. The `alloc` feature only gates
//!   ergonomic `Vec`-returning helpers.
//! * **No data-dependent branches in the primitives** — MAC comparisons,
//!   GHASH and X25519 field arithmetic avoid both branches and indexing;
//!   AES is table-driven in software (no branches, but a table indexed by
//!   data — the standard portable trade-off) and table-free on any CPU
//!   with the AES instructions.
//! * **Hardware AES and GHASH where the CPU has it** — the `stream` AES
//!   rounds are replaced at runtime by AES-NI (x86/x86_64) or the ARMv8 AES
//!   instructions (aarch64), and AES-GCM's GHASH multiplies by `PCLMULQDQ`
//!   / `PMULL` (see the `ghash_hw` back end inside `aead`), so GCM, CFB128,
//!   CTR, CBC and VMess's raw ECB blocks all accelerate together; the
//!   software rounds remain the portable fallback (and the only key
//!   schedule).
//! * **Small surface** — one trait per concern (`Digest`, `Aead`, `Mac`),
//!   concrete types for everything else. No trait-object indirection in the
//!   hot paths.
//!
//! ## Modules
//!
//! | module        | contents |
//! |---------------|----------|
//! | [`hash`]      | MD5, SHA-1, SHA-2, SHA-3, BLAKE2, BLAKE3 |
//! | [`mac`]       | HMAC, keyed BLAKE2s |
//! | [`stream`]    | ChaCha20 (RFC 8439 and the original 64-bit-nonce shape), Salsa20, RC4, AES, and the CFB128 / CTR / CBC modes |
//! | [`aead`]      | ChaCha20-Poly1305, AES-GCM |
//! | [`kdf`]       | HKDF, Argon2id |
//! | [`checksum`]  | CRC-32 and Adler-32 (integrity shaping only — never a MAC) |
//! | [`dh`]        | X25519 |
//! | [`codec`]     | hex, and the base64 entry points over courierust's codec |
//! | [`rng`]       | ChaCha-based deterministic CSPRNG |
//! | [`uuid`]      | RFC 4122 UUID |
//!
//! ## Security notes
//!
//! * This crate performs **no** OS-level entropy gathering. Seeding a
//!   CSPRNG is the caller's responsibility (use the platform RNG, e.g.
//!   `getrandom` in std contexts).
//! * The classic hashes (MD5, SHA-1) are implemented for protocol
//!   compatibility (Shadowsocks/VMess key derivation) and are **not** a
//!   substitute for collision-resistant hashing.
//! * Authenticated decryption always verifies the tag before releasing any
//!   plaintext; never unwrap a message without checking the result.

// `unsafe` stays denied, with two audited exceptions: the hardware AES back
// end in `stream::aes_hw` (AES-NI / ARMv8 AES) and the GHASH carry-less
// multiply in `aead::ghash_hw` (PCLMULQDQ / PMULL), both listed with the
// crate's other audited sites in [`crate::common`].
#![deny(unsafe_code)]
#![warn(missing_docs)]
#![allow(clippy::needless_range_loop)]

pub mod aead;
pub mod age;
pub mod checksum;
pub mod codec;
/// DES single-block cipher for MS-CHAPv2 interoperability only.
pub mod des;
pub mod dh;
pub mod digest;
pub mod hash;
pub mod kdf;
/// Message authentication codes (HMAC, keyed BLAKE2s, Poly1305).
pub mod mac;
pub mod rng;
pub mod stream;
pub mod util;
pub mod uuid;

pub use aead::Aead;

/// Convenience re-export: `crate::crypto::digest::Digest`.
pub use digest::Digest;

/// Output buffer size able to hold the largest digest this crate produces
/// (SHA-512 / BLAKE2b-512 = 64 bytes).
pub const MAX_DIGEST_LEN: usize = 64;

/// Largest block size used by any MD-style hash here (SHA-512 / BLAKE2b).
pub const MAX_BLOCK_LEN: usize = 128;

/// Error returned when a key/IV/nonce has an invalid length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength;

impl core::fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid key or nonce length")
    }
}
