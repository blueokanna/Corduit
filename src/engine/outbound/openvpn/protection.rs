//! Static-key protection of OpenVPN control packets, outside the TLS stream.
//! <https://build.openvpn.net/doxygen/group__tls__crypt.html>
use super::config::pem;
use super::replay::Window;
use crate::crypto::Digest;
use crate::crypto::hash::{Sha1, Sha256, Sha384, Sha512};
use crate::crypto::mac::Hmac;
use crate::crypto::stream::Ctr;
use crate::crypto::util::{ct_eq, zeroize};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const HEADER: usize = 9;
const PID: usize = 8;
const BEGIN: &str = "-----BEGIN OpenVPN Static key V1-----";
const END: &str = "-----END OpenVPN Static key V1-----";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    AuthSha1,
    AuthSha256,
    AuthSha384,
    AuthSha512,
    Crypt,
}

impl Mode {
    fn size(self) -> usize {
        match self {
            Self::AuthSha1 => 20,
            Self::AuthSha256 | Self::Crypt => 32,
            Self::AuthSha384 => 48,
            Self::AuthSha512 => 64,
        }
    }

    fn tag(self, slot: &[u8], header: &[u8], pid: &[u8], body: &[u8], out: &mut [u8]) {
        fn compute<H: Digest>(slot: &[u8], parts: [&[u8]; 3], out: &mut [u8]) {
            let mut mac = Hmac::<H>::new(&slot[64..64 + H::OUTPUT_LEN]);
            for part in parts {
                mac.update(part);
            }
            mac.finalize_into(out);
        }
        // tls-auth moves the long packet ID before the opcode for the MAC.
        let auth = [pid, header, body];
        match self {
            Self::AuthSha1 => compute::<Sha1>(slot, auth, out),
            Self::AuthSha256 => compute::<Sha256>(slot, auth, out),
            Self::AuthSha384 => compute::<Sha384>(slot, auth, out),
            Self::AuthSha512 => compute::<Sha512>(slot, auth, out),
            Self::Crypt => compute::<Sha256>(slot, [header, pid, body], out),
        }
    }
}

pub(super) struct Keys {
    slots: [[u8; 128]; 2],
    mode: Mode,
    tx: usize,
    rx: usize,
}

impl Drop for Keys {
    fn drop(&mut self) {
        zeroize(self.slots.as_flattened_mut());
    }
}

impl Keys {
    pub(super) fn parse(config: &OutboundConfig) -> Result<Option<Arc<Self>>> {
        let opts = &config.options;
        let direction = opts.get("key-direction");
        let digest = opts.get("auth");
        let (value, mode, tx, rx) = match (opts.get("tls-auth"), opts.get("tls-crypt")) {
            (Some(_), Some(_)) => {
                return Err(Error::config(
                    "OpenVPN tls-auth and tls-crypt are mutually exclusive",
                ));
            }
            (None, _) if direction.is_some() || digest.is_some() => {
                return Err(Error::config(
                    "OpenVPN auth and key-direction require tls-auth",
                ));
            }
            (None, None) => return Ok(None),
            (None, Some(value)) => (value, Mode::Crypt, 1, 0),
            (Some(value), None) => {
                let (tx, rx) = match direction {
                    None => (0, 0),
                    Some(v) if v.as_u64() == Some(0) || v.as_str() == Some("0") => (0, 1),
                    Some(v) if v.as_u64() == Some(1) || v.as_str() == Some("1") => (1, 0),
                    _ => return Err(Error::config("Invalid OpenVPN key-direction")),
                };
                let mode = match digest
                    .map(|v| v.as_str().unwrap_or_default().to_ascii_uppercase())
                    .as_deref()
                {
                    None | Some("SHA1") => Mode::AuthSha1,
                    Some("SHA256") => Mode::AuthSha256,
                    Some("SHA384") => Mode::AuthSha384,
                    Some("SHA512") => Mode::AuthSha512,
                    _ => return Err(Error::config("Unsupported OpenVPN tls-auth digest")),
                };
                (value, mode, tx, rx)
            }
        };
        let text = value
            .as_str()
            .filter(|v| !v.is_empty() && !v.contains('\0'))
            .ok_or_else(|| Error::config("Invalid OpenVPN control key"))?;
        let text = pem(text)?;
        let mut keys = Arc::new(Self {
            slots: [[0; 128]; 2],
            mode,
            tx,
            rx,
        });
        let result = Arc::get_mut(&mut keys).unwrap().load(&text);
        zeroize(&mut text.into_bytes());
        result?;
        Ok(Some(keys))
    }

    fn load(&mut self, text: &str) -> Result<()> {
        let invalid = || Error::config("Expected one 2048-bit OpenVPN Static key V1");
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        if lines.next() != Some(BEGIN) {
            return Err(invalid());
        }
        let mut dst = self.slots.as_flattened_mut().iter_mut();
        let mut high = None;
        while let Some(line) = lines.next() {
            if line == END {
                if high.is_some() || dst.len() != 0 || lines.next().is_some() {
                    return Err(invalid());
                }
                return Ok(());
            }
            for c in line.chars() {
                let nibble = c.to_digit(16).ok_or_else(invalid)? as u8;
                if let Some(upper) = high.take() {
                    *dst.next().ok_or_else(invalid)? = (upper << 4) | nibble;
                } else {
                    high = Some(nibble);
                }
            }
        }
        Err(invalid())
    }
}

#[derive(Default)]
struct Sequence {
    epoch: u32,
    window: Window,
}

impl Sequence {
    fn accept(&mut self, pid: &[u8; PID]) -> bool {
        let id = u32::from_be_bytes(pid[..4].try_into().unwrap());
        let epoch = u32::from_be_bytes(pid[4..].try_into().unwrap());
        if epoch < self.epoch || epoch == 0 {
            return false;
        }
        let prior = if epoch == self.epoch {
            self.window
        } else {
            Window::default()
        };
        let Some(window) = prior.accepting(id) else {
            return false;
        };
        self.window = window;
        self.epoch = epoch;
        true
    }
}

pub(super) struct Protection {
    keys: Arc<Keys>,
    epoch: u32,
    sent: u32,
    incoming: Sequence,
    resets: Sequence,
}

impl Protection {
    pub(super) fn new(keys: Arc<Keys>) -> Result<Self> {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|t| u32::try_from(t.as_secs()).ok())
            .filter(|&t| t != 0)
            .ok_or_else(|| Error::network("Invalid clock for OpenVPN control protection"))?;
        Ok(Self {
            keys,
            epoch,
            sent: 0,
            incoming: Sequence::default(),
            resets: Sequence::default(),
        })
    }

    #[cfg(test)]
    pub(super) fn peer(config: &OutboundConfig) -> Self {
        let mut keys = Keys::parse(config).unwrap().unwrap();
        let key = Arc::get_mut(&mut keys).unwrap();
        std::mem::swap(&mut key.tx, &mut key.rx);
        Self::new(keys).unwrap()
    }

    pub(super) fn seal(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        let (header, body) = packet
            .split_at_checked(HEADER)
            .ok_or_else(|| Error::protocol("Truncated OpenVPN control header"))?;
        self.sent = self
            .sent
            .checked_add(1)
            .ok_or_else(|| Error::protocol("OpenVPN control packet ID exhausted"))?;
        let mut pid = [0; PID];
        pid[..4].copy_from_slice(&self.sent.to_be_bytes());
        pid[4..].copy_from_slice(&self.epoch.to_be_bytes());
        let slot = &self.keys.slots[self.keys.tx];
        let mode = self.keys.mode;
        let mut tag = [0; 64];
        let tag = &mut tag[..mode.size()];
        mode.tag(slot, header, &pid, body, tag);
        let mut out = Vec::with_capacity(packet.len() + PID + tag.len());
        out.extend_from_slice(header);
        if mode == Mode::Crypt {
            out.extend_from_slice(&pid);
            out.extend_from_slice(tag);
            let start = out.len();
            out.extend_from_slice(body);
            crypt(slot, tag, &mut out[start..]);
        } else {
            out.extend_from_slice(tag);
            out.extend_from_slice(&pid);
            out.extend_from_slice(body);
        }
        Ok(out)
    }

    pub(super) fn authenticate(&self, packet: &mut Vec<u8>) -> Option<[u8; PID]> {
        let mode = self.keys.mode;
        let offset = HEADER + PID + mode.size();
        if packet.len() <= offset {
            return None;
        }
        let (prefix, body) = packet.split_at_mut(offset);
        let (header, fields) = prefix.split_at(HEADER);
        let slot = &self.keys.slots[self.keys.rx];
        let (pid, tag) = if mode == Mode::Crypt {
            let (pid, tag) = fields.split_at(PID);
            crypt(slot, tag, body);
            (pid, tag)
        } else {
            let (tag, pid) = fields.split_at(mode.size());
            (pid, tag)
        };
        let mut expected = [0; 64];
        let expected = &mut expected[..tag.len()];
        mode.tag(slot, header, pid, body, expected);
        if !ct_eq(tag, expected) {
            zeroize(body);
            return None;
        }
        let pid = pid.try_into().ok()?;
        packet.drain(HEADER..offset);
        Some(pid)
    }

    pub(super) fn accept(&mut self, pid: &[u8; PID], reset: bool) -> bool {
        // A stateless server reset can use its own early-negotiation packet IDs.
        let sequence = if reset {
            &mut self.resets
        } else {
            &mut self.incoming
        };
        sequence.accept(pid)
    }
}

fn crypt(slot: &[u8], tag: &[u8], data: &mut [u8]) {
    Ctr::new(&slot[..32], &tag[..16])
        .expect("fixed AES-256-CTR parameters")
        .apply_keystream(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::codec::hex_encode;

    fn layer(mode: Mode, tx: usize) -> Protection {
        let keys = Keys {
            slots: std::array::from_fn(|slot| std::array::from_fn(|i| (128 * slot + i) as u8)),
            mode,
            tx,
            rx: 1 - tx,
        };
        let mut layer = Protection::new(Arc::new(keys)).unwrap();
        layer.epoch = 1_700_000_000;
        layer
    }

    #[test]
    fn independent_control_vectors_and_tamper_rejection() {
        // Node crypto HMAC and AES-256-CTR, static key bytes 00 through ff.
        let reset = [0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0];
        for (mode, tx, vector) in [
            (
                Mode::AuthSha1,
                0,
                "380102030405060708a8ee943911816c5ed98bc04842a3ab3b2b5f4143000000016553f1000000000000",
            ),
            (
                Mode::AuthSha256,
                1,
                "38010203040506070836e2743ae2126dc34c9572c48b7858d8d8dcf58e82b4b59ba48c2eaa8bdf5d3a000000016553f1000000000000",
            ),
            (
                Mode::AuthSha384,
                0,
                "380102030405060708b3ab0f69e9e1b6f860b84060c0ad2a0b2945045c30147c269ec1e1826f96ca8f508c54b77f8b49e488162b1b4702534c000000016553f1000000000000",
            ),
            (
                Mode::AuthSha512,
                1,
                "38010203040506070850360d16f3b38aa292e9cea05c6584ebc51c27ce666337064e02336722ab12ab410c55425f28f0d9b9866464c6e8f26cd59de1c37734d8384170f07a8561c1ee000000016553f1000000000000",
            ),
            (
                Mode::Crypt,
                1,
                "380102030405060708000000016553f100e2fcfd945f4c4d4a65fe3f138b0c4bafa2f10f7a4e77594fca76f3a4cad2f5e60bc4ff7777",
            ),
        ] {
            let mut sender = layer(mode, tx);
            let mut receiver = layer(mode, 1 - tx);
            let mut packet = sender.seal(&reset).unwrap();
            assert_eq!(hex_encode(&packet), vector);
            assert!(sender.authenticate(&mut packet.clone()).is_none());
            for i in 0..packet.len() {
                let mut bad = packet.clone();
                bad[i] ^= 1;
                assert!(receiver.authenticate(&mut bad).is_none());
                assert!(receiver.authenticate(&mut packet[..i].to_vec()).is_none());
            }
            let pid = receiver.authenticate(&mut packet).unwrap();
            assert_eq!(packet, reset);
            assert!(receiver.accept(&pid, true));
            assert!(!receiver.accept(&pid, true));
            sender.sent = u32::MAX;
            assert!(sender.seal(&reset).is_err());
        }
    }

    #[test]
    fn stateless_reset_and_control_ids_have_independent_authenticated_windows() {
        let mut receiver = layer(Mode::Crypt, 1);
        let pid = |id: u32, epoch: u32| ((u64::from(id) << 32) | u64::from(epoch)).to_be_bytes();
        assert!(receiver.accept(&pid(0x0f00_0001, 100), true));
        assert!(receiver.accept(&pid(2, 100), false));
        assert!(receiver.accept(&pid(1, 100), false));
        assert!(!receiver.accept(&pid(2, 100), false));
        assert!(!receiver.accept(&pid(0, 101), false));
        assert!(receiver.accept(&pid(3, 100), false));
        assert!(receiver.accept(&pid(1, 101), false));
        assert!(!receiver.accept(&pid(4, 100), false));
    }
}
