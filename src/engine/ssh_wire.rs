//! RFC 4251 fields shared by OpenSSH key import and the SSH transport.
use std::io;

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (value, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("Truncated SSH field"))?;
        self.0 = rest;
        Ok(value)
    }

    pub fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn uint(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn string(&mut self) -> io::Result<&'a [u8]> {
        let n = self.uint()?;
        self.take(n as usize)
    }

    pub fn end(self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("Trailing SSH fields"))
        }
    }
}

pub(super) const ED25519: &[u8] = b"ssh-ed25519";

pub(super) fn public_key(blob: &[u8]) -> io::Result<&[u8]> {
    let mut fields = Fields(blob);
    let algorithm = fields.string()?;
    let key = fields.string()?;
    fields.end()?;
    if algorithm != ED25519 || key.len() != 32 {
        return Err(invalid("Expected an SSH Ed25519 public key"));
    }
    Ok(key)
}
