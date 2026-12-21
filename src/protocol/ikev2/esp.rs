//! ESP (RFC 4303) transport for IKEv2 Child SAs. Supports AES-GCM,
//! ChaCha20-Poly1305 and AES-CBC + HMAC-SHA2 in tunnel mode.

use alloc::vec::Vec;

use crate::crypto::util::ct_eq;
use crate::protocol::error::{ProtocolError, Result};
use crate::protocol::random::EntropySource;

use super::params::{Encryption, Integrity, Suite, aead_open, aead_seal, cbc_decrypt, cbc_encrypt};

/// Outer protocol identifier for ESP (IP protocol 50).
pub const IP_PROTO_ESP: u8 = 50;
/// Next-header value inside tunnel-mode ESP for an IPv4 inner packet.
pub const IP_PROTO_IPV4: u8 = 4;
/// Next-header value inside tunnel-mode ESP for an IPv6 inner packet.
pub const IP_PROTO_IPV6: u8 = 41;

/// Directional ESP keys derived from a Child SA KEYMAT.
#[derive(Clone)]
pub struct EspKeys {
    pub encryption: Encryption,
    pub integrity: Option<Integrity>,
    /// Sender key material (initiator -> responder), includes AEAD salt.
    pub send_enc: Vec<u8>,
    /// Receiver key material (responder -> initiator), includes AEAD salt.
    pub recv_enc: Vec<u8>,
    pub send_integ: Vec<u8>,
    pub recv_integ: Vec<u8>,
}

impl EspKeys {
    /// Keys for the Child SA initiator: transmit with `ei/ai`, receive with
    /// `er/ar`.
    pub fn from_child(suite: &Suite, keys: &super::params::ChildKeys) -> Self {
        Self {
            encryption: suite.encryption,
            integrity: suite.integrity,
            send_enc: keys.ei.clone(),
            recv_enc: keys.er.clone(),
            send_integ: keys.ai.clone(),
            recv_integ: keys.ar.clone(),
        }
    }

    /// Keys for the Child SA responder: transmit with `er/ar`, receive with
    /// `ei/ai`.
    pub fn responder(suite: &Suite, keys: &super::params::ChildKeys) -> Self {
        Self {
            encryption: suite.encryption,
            integrity: suite.integrity,
            send_enc: keys.er.clone(),
            recv_enc: keys.ei.clone(),
            send_integ: keys.ar.clone(),
            recv_integ: keys.ai.clone(),
        }
    }
}

/// 2048-packet anti-replay window for inbound ESP packets.
struct ReplayWindow {
    highest: u64,
    bits: [u64; 32],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: 0,
            bits: [0; 32],
        }
    }

    fn accepts(&self, seq: u64) -> bool {
        if seq == 0 || seq >= (1u64 << 31) {
            return false;
        }
        if seq > self.highest {
            return true;
        }
        let distance = self.highest - seq;
        if distance >= 2048 {
            return false;
        }
        let distance = (self.highest - seq) as usize;
        self.bits[distance / 64] & (1u64 << (distance % 64)) == 0
    }

    fn commit(&mut self, seq: u64) {
        if seq > self.highest {
            let shift = (seq - self.highest) as usize;
            if shift >= 2048 {
                self.bits = [0; 32];
            } else {
                let word_shift = shift / 64;
                let bit_shift = shift % 64;
                let old = self.bits;
                let mut shifted = [0u64; 32];
                for index in (0..32).rev() {
                    if index < word_shift {
                        continue;
                    }
                    let source = index - word_shift;
                    shifted[index] |= old[source] << bit_shift;
                    if bit_shift != 0 && source > 0 {
                        shifted[index] |= old[source - 1] >> (64 - bit_shift);
                    }
                }
                self.bits = shifted;
            }
            self.highest = seq;
            self.bits[0] |= 1;
        } else {
            let distance = (self.highest - seq) as usize;
            self.bits[distance / 64] |= 1u64 << (distance % 64);
        }
    }
}

/// One active ESP Child SA. `local_spi` is the SPI this endpoint selected
/// (used to match inbound packets); `remote_spi` is the peer's SPI placed in
/// outbound ESP headers.
pub struct EspSa {
    pub local_spi: u32,
    pub remote_spi: u32,
    keys: EspKeys,
    send_sequence: u64,
    replay: ReplayWindow,
}

impl EspSa {
    pub fn new(local_spi: u32, remote_spi: u32, keys: EspKeys) -> Self {
        Self {
            local_spi,
            remote_spi,
            keys,
            send_sequence: 0,
            replay: ReplayWindow::new(),
        }
    }

    fn next_sequence(&mut self) -> Result<u64> {
        self.send_sequence = self
            .send_sequence
            .checked_add(1)
            .filter(|seq| *seq < u32::MAX as u64)
            .ok_or_else(|| ProtocolError::Protocol("ESP sequence number exhausted".into()))?;
        Ok(self.send_sequence)
    }

    /// Encapsulate and authenticate one inner IP packet (tunnel mode).
    pub fn seal(&mut self, inner_ip: &[u8]) -> Result<Vec<u8>> {
        self.seal_with_fill(inner_ip, &mut |bytes| crate::protocol::random::fill(bytes))
    }

    /// Encapsulate one packet with caller-provided board entropy.
    pub fn seal_with_rng<R: EntropySource>(
        &mut self,
        inner_ip: &[u8],
        random: &mut R,
    ) -> Result<Vec<u8>> {
        self.seal_with_fill(inner_ip, &mut |bytes| random.fill_bytes(bytes))
    }

    fn seal_with_fill(
        &mut self,
        inner_ip: &[u8],
        fill: &mut impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        validate_inner_packet(inner_ip)?;
        let next_header = if inner_ip[0] >> 4 == 4 {
            IP_PROTO_IPV4
        } else {
            IP_PROTO_IPV6
        };
        let seq = self.next_sequence()?;
        let enc = self.keys.encryption;
        let mut spi_seq = Vec::with_capacity(8);
        spi_seq.extend_from_slice(&self.remote_spi.to_be_bytes());
        spi_seq.extend_from_slice(&(seq as u32).to_be_bytes());
        if enc.is_aead() {
            let block = 4usize.max(enc.block_size());
            let unpadded = inner_ip.len() + 2;
            let pad_len = (block - (unpadded % block)) % block;
            let mut plaintext = Vec::with_capacity(unpadded + pad_len);
            plaintext.extend_from_slice(inner_ip);
            for i in 0..pad_len {
                plaintext.push((i + 1) as u8);
            }
            plaintext.push(pad_len as u8);
            plaintext.push(next_header);
            let mut iv = [0u8; 8];
            fill(&mut iv)?;
            let sealed = aead_seal(enc, &self.keys.send_enc, &iv, &plaintext, &spi_seq)?;
            let mut packet = Vec::with_capacity(8 + 8 + sealed.len());
            packet.extend_from_slice(&spi_seq);
            packet.extend_from_slice(&iv);
            packet.extend_from_slice(&sealed);
            Ok(packet)
        } else {
            let integ = self.keys.integrity.ok_or_else(|| {
                ProtocolError::Protocol("CBC ESP SA missing integrity algorithm".into())
            })?;
            let block = enc.block_size();
            let unpadded = inner_ip.len() + 2;
            let pad_len = (block - (unpadded % block)) % block;
            let mut plaintext = Vec::with_capacity(unpadded + pad_len);
            plaintext.extend_from_slice(inner_ip);
            for i in 0..pad_len {
                plaintext.push((i + 1) as u8);
            }
            plaintext.push(pad_len as u8);
            plaintext.push(next_header);
            let mut iv = [0u8; 16];
            fill(&mut iv)?;
            cbc_encrypt(enc, &self.keys.send_enc, &iv, &mut plaintext)?;
            let mut packet = Vec::with_capacity(8 + 16 + plaintext.len() + integ.mac_len());
            packet.extend_from_slice(&spi_seq);
            packet.extend_from_slice(&iv);
            packet.extend_from_slice(&plaintext);
            let mac = integ.mac(&self.keys.send_integ, &packet);
            packet.extend_from_slice(&mac);
            Ok(packet)
        }
    }

    /// Authenticate and decapsulate one inbound ESP packet.
    pub fn open(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() < 16 {
            return Err(ProtocolError::Protocol("truncated ESP packet".into()));
        }
        let spi = u32::from_be_bytes(packet[..4].try_into().unwrap());
        if spi != self.local_spi {
            return Err(ProtocolError::Protocol("ESP packet has wrong SPI".into()));
        }
        let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap()) as u64;
        if !self.replay.accepts(seq) {
            return Err(ProtocolError::Protocol(
                "ESP packet outside replay window".into(),
            ));
        }
        let enc = self.keys.encryption;
        let mut plaintext = if enc.is_aead() {
            if packet.len() < 8 + 8 + enc.tag_len() + 2 {
                return Err(ProtocolError::Protocol("truncated ESP AEAD packet".into()));
            }
            aead_open(
                enc,
                &self.keys.recv_enc,
                &packet[8..16],
                &packet[16..],
                &packet[..8],
            )?
        } else {
            let integ = self.keys.integrity.ok_or_else(|| {
                ProtocolError::Protocol("CBC ESP SA missing integrity algorithm".into())
            })?;
            let mac_len = integ.mac_len();
            if packet.len() < 8 + 16 + mac_len + 2 {
                return Err(ProtocolError::Protocol("truncated ESP CBC packet".into()));
            }
            let mac_offset = packet.len() - mac_len;
            let expected = integ.mac(&self.keys.recv_integ, &packet[..mac_offset]);
            if !ct_eq(&expected, &packet[mac_offset..]) {
                return Err(ProtocolError::AuthFailed);
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&packet[8..24]);
            let mut cipher = packet[24..mac_offset].to_vec();
            cbc_decrypt(enc, &self.keys.recv_enc, &iv, &mut cipher)?;
            cipher
        };
        if plaintext.len() < 2 {
            return Err(ProtocolError::Protocol("ESP plaintext too short".into()));
        }
        let next_header = plaintext.pop().unwrap();
        let pad_len = plaintext.pop().unwrap() as usize;
        if pad_len + 2 > plaintext.len() {
            return Err(ProtocolError::Protocol("invalid ESP padding".into()));
        }
        plaintext.truncate(plaintext.len() - pad_len);
        if next_header != IP_PROTO_IPV4 && next_header != IP_PROTO_IPV6 {
            return Err(ProtocolError::Protocol(format!(
                "unexpected ESP next header {next_header}"
            )));
        }
        let version = plaintext.first().map(|b| b >> 4).unwrap_or(0);
        if (next_header == IP_PROTO_IPV4 && version != 4)
            || (next_header == IP_PROTO_IPV6 && version != 6)
        {
            return Err(ProtocolError::Protocol(
                "ESP inner IP version does not match next header".into(),
            ));
        }
        validate_inner_packet(&plaintext)?;
        // Only mutate the replay window after all checks succeed.
        self.replay.commit(seq);
        Ok(plaintext)
    }
}

/// Ensure `inner_ip` is non-empty and has a plausible IP header length.
pub fn validate_inner_packet(packet: &[u8]) -> Result<()> {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => Ok(()),
        Some(6) if packet.len() >= 40 => Ok(()),
        _ => Err(ProtocolError::Protocol("invalid inner IP packet".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ikev2::params::{ChildKeys, Prf};

    fn test_keys(suite: &Suite) -> (EspKeys, EspKeys) {
        let enc = suite.encryption.key_material_len();
        let integ = suite.integrity.map_or(0, |i| i.key_len());
        let child = ChildKeys {
            ei: vec![1u8; enc],
            er: vec![2u8; enc],
            ai: vec![3u8; integ],
            ar: vec![4u8; integ],
        };
        (
            EspKeys::from_child(suite, &child),
            EspKeys::responder(suite, &child),
        )
    }

    fn sample_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 20 + 16];
        packet[0] = 0x45;
        packet[2] = 0;
        packet[3] = 36;
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet
    }

    #[test]
    fn esp_round_trip_all_suites_and_replay_rejection() {
        let suites = [
            Suite {
                encryption: Encryption::AesGcm128,
                prf: Prf::HmacSha256,
                integrity: None,
                dh_group: Some(31),
            },
            Suite {
                encryption: Encryption::AesGcm256,
                prf: Prf::HmacSha256,
                integrity: None,
                dh_group: Some(31),
            },
            Suite {
                encryption: Encryption::ChaCha20Poly1305,
                prf: Prf::HmacSha256,
                integrity: None,
                dh_group: Some(31),
            },
            Suite {
                encryption: Encryption::AesCbc256,
                prf: Prf::HmacSha256,
                integrity: Some(Integrity::HmacSha256_128),
                dh_group: Some(14),
            },
        ];
        let inner = sample_packet();
        for suite in suites {
            let (client_keys, server_keys) = test_keys(&suite);
            let client_spi = 0xaaaa_bbbbu32;
            let server_spi = 0x1122_3344u32;
            let mut client = EspSa::new(client_spi, server_spi, client_keys);
            let mut server = EspSa::new(server_spi, client_spi, server_keys);
            let sealed = client.seal(&inner).unwrap();
            assert_eq!(&sealed[..4], &server_spi.to_be_bytes());
            let opened = server.open(&sealed).unwrap();
            assert_eq!(opened, inner);
            assert!(server.open(&sealed).is_err(), "replay must be rejected");

            let reply = server.seal(&inner).unwrap();
            assert_eq!(&reply[..4], &client_spi.to_be_bytes());
            assert_eq!(client.open(&reply).unwrap(), inner);

            let mut tampered = sealed.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            tampered[4..8].copy_from_slice(&2u32.to_be_bytes());
            assert!(server.open(&tampered).is_err());
        }
    }
}
