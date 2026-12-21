//! Entropy boundary for protocol cores.
//!
//! Operating-system builds use the existing system RNG. A `no_std` target must
//! provide entropy through its platform integration before operations that need
//! fresh nonces or private keys are enabled. Returning an error is deliberate
//! and prevents an accidental deterministic fallback from becoming a security
//! vulnerability.

#[cfg(any(feature = "std", not(test)))]
use crate::protocol::error::ProtocolError;
use crate::protocol::error::Result;

/// Entropy source supplied by a board or operating-system adapter.
pub trait EntropySource {
    /// Fill the buffer with fresh unpredictable bytes.
    fn fill_bytes(&mut self, bytes: &mut [u8]) -> Result<()>;
}

#[cfg(feature = "std")]
/// Operating-system entropy adapter used by desktop protocol sessions.
#[derive(Default)]
pub struct SystemEntropy;

#[cfg(feature = "std")]
impl EntropySource for SystemEntropy {
    fn fill_bytes(&mut self, bytes: &mut [u8]) -> Result<()> {
        getrandom::fill(bytes).map_err(|_| ProtocolError::Crypto("RNG failed".into()))
    }
}

pub(crate) fn fill(bytes: &mut [u8]) -> Result<()> {
    #[cfg(feature = "std")]
    {
        SystemEntropy.fill_bytes(bytes)
    }

    #[cfg(all(test, not(feature = "std")))]
    {
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = 0x5a_u8.wrapping_add(index as u8);
        }
        Ok(())
    }

    #[cfg(all(not(test), not(feature = "std")))]
    {
        let _ = bytes;
        Err(ProtocolError::Crypto(
            "no_std entropy source is not configured".into(),
        ))
    }
}
