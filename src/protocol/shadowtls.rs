//! ShadowTLS v2 handshake authentication and application record framing.

use crate::crypto::{hash::Sha1, mac::Hmac};

pub const V2_TAG_LEN: usize = 8;
pub const V2_RECORD_LIMIT: usize = 16 * 1024;

/// Hash the bytes received from the handshake backend, including TLS headers.
/// The result prefixes the first application record from the client.
pub struct V2HandshakeMac(Hmac<Sha1>);

impl V2HandshakeMac {
    pub fn new(password: &[u8]) -> Self {
        Self(Hmac::new(password))
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub fn finish(self) -> [u8; V2_TAG_LEN] {
        let mut digest = [0; 64];
        self.0.finalize_into(&mut digest);
        let mut tag = [0; V2_TAG_LEN];
        tag.copy_from_slice(&digest[..V2_TAG_LEN]);
        tag
    }
}

/// `len` includes the eight-byte tag on the first client record.
pub fn v2_record_header(len: usize) -> Option<[u8; 5]> {
    (len <= V2_RECORD_LIMIT).then(|| {
        let [hi, lo] = (len as u16).to_be_bytes();
        [0x17, 0x03, 0x03, hi, lo]
    })
}

pub fn v2_record_len(header: [u8; 5]) -> Option<usize> {
    let [kind, major, minor, hi, lo] = header;
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    (kind == 0x17 && major == 0x03 && minor == 0x03 && len <= V2_RECORD_LIMIT).then_some(len)
}
