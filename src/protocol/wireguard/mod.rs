mod cookie;
mod crypto;
mod handshake;

pub(crate) use cookie::HandshakeFlight;

pub use crypto::{
    KEEPALIVE_TIMEOUT, REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME, REKEY_AFTER_MESSAGES,
    REKEY_AFTER_TIME, REKEY_TIMEOUT, aead_decrypt, aead_encrypt, generate_keypair,
    public_key_from_private,
};
pub use handshake::{
    HandshakeInitiation, HandshakeResponse, HandshakeState, MSG_TYPE_COOKIE_REPLY,
    MSG_TYPE_HANDSHAKE_INIT, MSG_TYPE_HANDSHAKE_RESP, MSG_TYPE_TRANSPORT, TransportKeys,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WireGuardError {
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Handshake error: {0}")]
    Handshake(String),
    #[error("Network error: {0}")]
    Network(String),
    #[error("Invalid configuration")]
    InvalidConfig,
    #[error("Peer not found")]
    PeerNotFound,
    #[error("Session not established")]
    NoSession,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Invalid packet")]
    InvalidPacket,
    #[error("Replayed or out-of-order packet rejected")]
    ReplayDetected,
}

/// Number of distinct nonces kept in the receive replay window.
const REPLAY_WINDOW_SIZE: u64 = 2048;
// The oldest and newest partial words must never share a slot.
const REPLAY_WORDS: usize = (REPLAY_WINDOW_SIZE / 64 + 1) as usize;

/// Receive-side replay filter (WireGuard "counter mode").
///
/// Tracks the highest authenticated nonce seen plus a window of recently
/// accepted nonces so that a captured transport packet cannot be replayed,
/// while still tolerating the out-of-order delivery UDP can produce.
struct ReplayFilter {
    highest: u64,
    bits: [u64; REPLAY_WORDS],
}

impl ReplayFilter {
    fn new() -> Self {
        Self {
            highest: 0,
            bits: [0; REPLAY_WORDS],
        }
    }

    /// Atomically validate and record a packet nonce.
    ///
    /// Returns `true` when `nonce` is fresh (never seen, within the replay
    /// window); returns `false` for duplicates, nonces too old to accept, and
    /// nonces at or above `REJECT_AFTER_MESSAGES`. The caller must reject the
    /// packet when this returns `false`.
    fn check_and_record(&mut self, nonce: u64) -> bool {
        if nonce >= REJECT_AFTER_MESSAGES
            || self.highest.saturating_sub(nonce) >= REPLAY_WINDOW_SIZE
        {
            return false;
        }
        let word = nonce / 64;
        let slot = |i: u64| (i % REPLAY_WORDS as u64) as usize;
        if nonce > self.highest {
            let advanced = word - self.highest / 64;
            for i in 0..advanced.min(REPLAY_WORDS as u64) {
                self.bits[slot(word - i)] = 0;
            }
            self.highest = nonce;
        }
        let entry = &mut self.bits[slot(word)];
        let bit = 1 << (nonce % 64);
        let fresh = *entry & bit == 0;
        *entry |= bit;
        fresh
    }
}

pub struct WireguardSession {
    pub transport_keys: TransportKeys,
    pub send_nonce: AtomicU64,
    recv_filter: Mutex<ReplayFilter>,
    pub created_at: std::time::Instant,
    pub last_sent: std::sync::atomic::AtomicU64,
    pub last_received: std::sync::atomic::AtomicU64,
}

impl WireguardSession {
    pub fn new(keys: TransportKeys) -> Self {
        Self {
            transport_keys: keys,
            send_nonce: AtomicU64::new(0),
            recv_filter: Mutex::new(ReplayFilter::new()),
            created_at: std::time::Instant::now(),
            last_sent: std::sync::atomic::AtomicU64::new(0),
            last_received: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn encrypt_packet(&self, plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        if self.is_expired() {
            return Err(WireGuardError::NoSession);
        }
        let nonce = self
            .send_nonce
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REJECT_AFTER_MESSAGES).then(|| n + 1)
            })
            .map_err(|_| WireGuardError::NoSession)?;

        let ciphertext = aead_encrypt(&self.transport_keys.send_key, nonce, plaintext, &[]);

        let mut packet = Vec::with_capacity(16 + ciphertext.len());
        packet.push(MSG_TYPE_TRANSPORT);
        packet.extend_from_slice(&[0u8; 3]);
        packet.extend_from_slice(&self.transport_keys.recv_index.to_le_bytes());
        packet.extend_from_slice(&nonce.to_le_bytes());
        packet.extend_from_slice(&ciphertext);

        self.last_sent.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            Ordering::SeqCst,
        );

        Ok(packet)
    }

    pub fn decrypt_packet(&self, packet: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        if self.is_expired() {
            return Err(WireGuardError::NoSession);
        }
        if packet.len() < 32 || packet[..4] != [MSG_TYPE_TRANSPORT, 0, 0, 0] {
            return Err(WireGuardError::InvalidPacket);
        }

        let receiver_index = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        if receiver_index != self.transport_keys.send_index {
            return Err(WireGuardError::InvalidPacket);
        }

        let nonce = u64::from_le_bytes([
            packet[8], packet[9], packet[10], packet[11], packet[12], packet[13], packet[14],
            packet[15],
        ]);

        let ciphertext = &packet[16..];
        let plaintext = aead_decrypt(&self.transport_keys.recv_key, nonce, ciphertext, &[])
            .ok_or(WireGuardError::DecryptionFailed)?;

        {
            let mut filter = self
                .recv_filter
                .lock()
                .map_err(|_| WireGuardError::Crypto("replay filter poisoned".to_string()))?;
            if !filter.check_and_record(nonce) {
                return Err(WireGuardError::ReplayDetected);
            }
        }

        self.last_received.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            Ordering::SeqCst,
        );

        Ok(plaintext)
    }

    pub fn needs_rekey(&self) -> bool {
        let nonce = self.send_nonce.load(Ordering::SeqCst);
        if nonce >= REKEY_AFTER_MESSAGES {
            return true;
        }

        let elapsed = self.created_at.elapsed().as_secs();
        elapsed >= REKEY_AFTER_TIME
    }

    pub fn is_expired(&self) -> bool {
        let nonce = self.send_nonce.load(Ordering::SeqCst);
        if nonce >= REJECT_AFTER_MESSAGES {
            return true;
        }

        let elapsed = self.created_at.elapsed().as_secs();
        elapsed >= REJECT_AFTER_TIME
    }

    pub fn create_keepalive(&self) -> Result<Vec<u8>, WireGuardError> {
        self.encrypt_packet(&[])
    }
}

pub struct WireGuardTunnel {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub session: Option<Arc<WireguardSession>>,
    pub handshake_state: Option<HandshakeState>,
}

impl WireGuardTunnel {
    pub fn new(
        private_key: [u8; 32],
        peer_public_key: [u8; 32],
        preshared_key: Option<[u8; 32]>,
        endpoint: SocketAddr,
    ) -> Self {
        let public_key = public_key_from_private(&private_key);

        Self {
            private_key,
            public_key,
            peer_public_key,
            preshared_key,
            endpoint,
            session: None,
            handshake_state: None,
        }
    }

    pub fn initiate_handshake(&mut self) -> Result<Vec<u8>, WireGuardError> {
        let mut state = HandshakeState::new_initiator(
            self.private_key,
            self.public_key,
            self.peer_public_key,
            self.preshared_key,
        );

        let init = state.create_initiation()?;
        let bytes = init.to_bytes();

        self.handshake_state = Some(state);

        Ok(bytes)
    }

    pub fn process_handshake_response(&mut self, data: &[u8]) -> Result<(), WireGuardError> {
        let response = HandshakeResponse::from_bytes(data)?;

        let state = self
            .handshake_state
            .as_mut()
            .ok_or(WireGuardError::Handshake(
                "No handshake in progress".to_string(),
            ))?;

        let keys = state.consume_response(&response)?;

        self.session = Some(Arc::new(WireguardSession::new(keys)));
        self.handshake_state = None;

        Ok(())
    }

    pub fn encrypt_packet(&self, plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let session = self.session.as_ref().ok_or(WireGuardError::NoSession)?;
        session.encrypt_packet(plaintext)
    }

    pub fn decrypt_packet(&self, packet: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let session = self.session.as_ref().ok_or(WireGuardError::NoSession)?;
        session.decrypt_packet(packet)
    }

    pub fn create_keepalive(&self) -> Result<Vec<u8>, WireGuardError> {
        let session = self.session.as_ref().ok_or(WireGuardError::NoSession)?;
        session.create_keepalive()
    }

    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    pub fn needs_rekey(&self) -> bool {
        self.session
            .as_ref()
            .map(|s| s.needs_rekey())
            .unwrap_or(true)
    }

    pub fn is_session_expired(&self) -> bool {
        self.session
            .as_ref()
            .map(|s| s.is_expired())
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tunnel_handshake() {
        let (client_priv, client_pub) = generate_keypair();
        let (server_priv, server_pub) = generate_keypair();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();

        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();

        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();
        let mut server_state = HandshakeState::new_responder(server_priv, server_pub, None);
        let remote_pub = server_state.process_initiation(&init).unwrap();
        assert_eq!(remote_pub, client_pub);

        let (response, _server_keys) = server_state.create_response().unwrap();
        let response_bytes = response.to_bytes();

        client_tunnel
            .process_handshake_response(&response_bytes)
            .unwrap();

        assert!(client_tunnel.has_session());
    }

    #[test]
    fn test_tunnel_encrypt_decrypt() {
        let (client_priv, _client_pub) = generate_keypair();
        let (server_priv, server_pub) = generate_keypair();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();

        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();
        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();

        let mut server_state = HandshakeState::new_responder(server_priv, server_pub, None);
        server_state.process_initiation(&init).unwrap();
        let (response, server_keys) = server_state.create_response().unwrap();

        client_tunnel
            .process_handshake_response(&response.to_bytes())
            .unwrap();

        let server_session = WireguardSession::new(TransportKeys {
            send_key: server_keys.send_key,
            recv_key: server_keys.recv_key,
            send_index: server_keys.send_index,
            recv_index: server_keys.recv_index,
        });

        let plaintext = b"Hello, WireGuard!";
        let encrypted = client_tunnel.encrypt_packet(plaintext).unwrap();
        let decrypted = server_session.decrypt_packet(&encrypted).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());

        let server_plaintext = b"Hello from server!";
        let server_encrypted = server_session.encrypt_packet(server_plaintext).unwrap();
        let server_decrypted = client_tunnel.decrypt_packet(&server_encrypted).unwrap();

        assert_eq!(server_plaintext.as_slice(), server_decrypted.as_slice());
    }

    #[test]
    fn test_replay_filter_rejects_duplicates() {
        let (client_priv, _client_pub) = generate_keypair();
        let (server_priv, server_pub) = generate_keypair();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();
        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();

        let mut server_state = HandshakeState::new_responder(server_priv, server_pub, None);
        server_state.process_initiation(&init).unwrap();
        let (response, server_keys) = server_state.create_response().unwrap();

        client_tunnel
            .process_handshake_response(&response.to_bytes())
            .unwrap();

        let server_session = WireguardSession::new(TransportKeys {
            send_key: server_keys.send_key,
            recv_key: server_keys.recv_key,
            send_index: server_keys.send_index,
            recv_index: server_keys.recv_index,
        });

        let first = client_tunnel.encrypt_packet(b"first").unwrap();
        assert_eq!(server_session.decrypt_packet(&first).unwrap(), b"first");

        // Replaying the identical captured packet must be rejected.
        assert!(matches!(
            server_session.decrypt_packet(&first),
            Err(WireGuardError::ReplayDetected)
        ));
    }

    #[test]
    fn test_replay_filter_allows_out_of_order() {
        let mut filter = ReplayFilter::new();
        assert!(filter.check_and_record(100));
        // Lower nonce inside the window is fresh (out-of-order delivery).
        assert!(filter.check_and_record(99));
        // Duplicate is rejected.
        assert!(!filter.check_and_record(99));
        // Higher nonce advances the window.
        assert!(filter.check_and_record(150));
        // A nonce that slid out of the window is rejected.
        assert!(!filter.check_and_record(100));
        // Reject-after threshold is never accepted.
        assert!(!filter.check_and_record(REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn replay_bitmap_wraps_without_forgetting_partial_words() {
        let mut filter = ReplayFilter::new();
        assert!(std::mem::size_of::<ReplayFilter>() <= 280);
        let mut seen = std::collections::HashSet::new();
        let mut high = 0;
        for n in (0..12000u64)
            .step_by(7)
            .chain([1 << 40, REJECT_AFTER_MESSAGES - 1])
        {
            for offset in [0, 1, 63, 64, 2047, 2048, 4096, 0] {
                let v = n.saturating_sub(offset);
                high = high.max(v);
                assert_eq!(
                    filter.check_and_record(v),
                    high - v < REPLAY_WINDOW_SIZE && seen.insert(v),
                    "{n}/{v}"
                );
            }
        }
    }

    #[test]
    fn test_keepalive() {
        let (client_priv, _) = generate_keypair();
        let (server_priv, server_pub) = generate_keypair();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();

        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();
        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();

        let mut server_state = HandshakeState::new_responder(server_priv, server_pub, None);
        server_state.process_initiation(&init).unwrap();
        let (response, server_keys) = server_state.create_response().unwrap();

        client_tunnel
            .process_handshake_response(&response.to_bytes())
            .unwrap();

        let keepalive = client_tunnel.create_keepalive().unwrap();

        let server_session = WireguardSession::new(TransportKeys {
            send_key: server_keys.send_key,
            recv_key: server_keys.recv_key,
            send_index: server_keys.send_index,
            recv_index: server_keys.recv_index,
        });

        let decrypted = server_session.decrypt_packet(&keepalive).unwrap();
        assert!(decrypted.is_empty());
    }
}
