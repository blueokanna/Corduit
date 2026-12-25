//! Client-side cookie challenge (WireGuard protocol, DoS mitigation).
use super::{
    MSG_TYPE_COOKIE_REPLY, WireGuardError, WireGuardTunnel,
    crypto::{hash, mac},
};
use crate::crypto::aead::{Aead, ChaCha20Poly1305};
use crate::crypto::stream::ChaCha20;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(crate) struct HandshakeFlight {
    cookie: Option<([u8; 16], Instant)>,
    pending: Option<(u32, [u8; 16])>,
}

fn cipher(peer: &[u8; 32], nonce: &[u8; 24]) -> (ChaCha20Poly1305, [u8; 12]) {
    let key = hash(&[b"cookie--".as_slice(), peer].concat());
    let subkey = ChaCha20::hchacha20(&key, nonce[..16].try_into().unwrap());
    let mut iv = [0; 12];
    iv[4..].copy_from_slice(&nonce[16..]);
    (ChaCha20Poly1305::new(&subkey), iv)
}

impl HandshakeFlight {
    pub(crate) fn begin(
        &mut self,
        tunnel: &mut WireGuardTunnel,
        wire_type: u32,
    ) -> Result<Vec<u8>, WireGuardError> {
        let mut init = tunnel.initiate_handshake()?;
        if wire_type != 1 {
            super::amnezia::set_initiation_type(&mut init, wire_type, &tunnel.peer_public_key)?;
        }
        self.pending = Some((
            u32::from_le_bytes(init[4..8].try_into().unwrap()),
            init[116..132].try_into().unwrap(),
        ));
        if let Some((cookie, when)) = self.cookie {
            if when.elapsed() < Duration::from_secs(115) {
                let tag = mac(&cookie, &init[..132])?;
                init[132..].copy_from_slice(&tag);
            } else {
                self.cookie = None;
            }
        }
        Ok(init)
    }

    /// Accept one immediate retry per timer flight. An old or unauthenticated
    /// reply cannot advance the timer or replace the outstanding handshake.
    pub(crate) fn retry(
        &mut self,
        tunnel: &mut WireGuardTunnel,
        packet: &[u8],
        wire_type: u32,
    ) -> Result<Option<Vec<u8>>, WireGuardError> {
        let Some((index, aad)) = self.pending else {
            return Ok(None);
        };
        if packet.len() != 64
            || packet[..4] != [MSG_TYPE_COOKIE_REPLY, 0, 0, 0]
            || packet[4..8] != index.to_le_bytes()
            || tunnel
                .handshake_state
                .as_ref()
                .is_none_or(|s| s.local_index != index)
        {
            return Ok(None);
        }
        let (cipher, iv) = cipher(&tunnel.peer_public_key, packet[8..32].try_into().unwrap());
        let Ok(value) = cipher.decrypt(&iv, &packet[32..], &aad) else {
            return Ok(None);
        };
        self.cookie = Some((
            value
                .try_into()
                .map_err(|_| WireGuardError::InvalidPacket)?,
            Instant::now(),
        ));
        let retry = self.begin(tunnel, wire_type)?;
        self.pending = None;
        Ok(Some(retry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wireguard::{HandshakeInitiation, HandshakeState, generate_keypair};

    #[test]
    fn hchacha20_draft_vector() {
        // draft-irtf-cfrg-xchacha-03, section 2.2.1
        let key = std::array::from_fn(|i| i as u8);
        let input = [
            0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27,
        ];
        let expected = crate::crypto::codec::hex_decode(
            b"82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
        )
        .unwrap();
        assert_eq!(ChaCha20::hchacha20(&key, &input).as_slice(), expected);
    }

    #[test]
    fn only_a_bound_cookie_retries_the_handshake_and_mac2_expires() {
        let (private, public) = generate_keypair().unwrap();
        let mut client = WireGuardTunnel::new(
            generate_keypair().unwrap().0,
            public,
            None,
            "127.0.0.1:51820".parse().unwrap(),
        );
        let mut flight = HandshakeFlight::default();
        let init = flight.begin(&mut client, 1).unwrap();
        let nonce = [0x51; 24];
        let cookie = [0x39; 16];
        let (c, iv) = cipher(&public, &nonce);
        let sealed = c.encrypt(&iv, &cookie, &init[116..132]).unwrap();
        let mut response = [&[3, 0, 0, 0][..], &init[4..8], &nonce, &sealed].concat();
        for i in [0, 4, 8, 32, 63] {
            response[i] ^= 1;
            assert!(flight.retry(&mut client, &response, 1).unwrap().is_none());
            response[i] ^= 1;
        }
        let retry = flight.retry(&mut client, &response, 1).unwrap().unwrap();
        assert!(flight.retry(&mut client, &response, 1).unwrap().is_none());
        assert_ne!(init[8..40], retry[8..40]);
        assert_eq!(retry[132..], mac(&cookie, &retry[..132]).unwrap());
        let mut peer = HandshakeState::new_responder(private, public, None).unwrap();
        peer.process_initiation(&HandshakeInitiation::from_bytes(&retry).unwrap())
            .unwrap();
        client
            .process_handshake_response(&peer.create_response().unwrap().0.to_bytes())
            .unwrap();
        flight.cookie.as_mut().unwrap().1 -= Duration::from_secs(116);
        assert_eq!(flight.begin(&mut client, 1).unwrap()[132..], [0; 16]);
    }
}
