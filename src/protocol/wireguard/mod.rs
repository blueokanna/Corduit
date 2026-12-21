#[cfg(feature = "std")]
mod cookie;
mod crypto;
mod handshake;

#[cfg(feature = "std")]
pub(crate) use cookie::HandshakeFlight;

use crate::crypto::aead::{AeadInPlace, ChaCha20Poly1305};
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "std")]
pub use crypto::timestamp;
pub use crypto::{
    KEEPALIVE_TIMEOUT, REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME, REKEY_AFTER_MESSAGES,
    REKEY_AFTER_TIME, REKEY_TIMEOUT, RandomSource, aead_decrypt, aead_encrypt,
    generate_keypair_with, public_key_from_private, timestamp_from_unix,
};
#[cfg(any(feature = "std", test))]
pub use crypto::{SystemRandom, generate_keypair};
pub use handshake::{
    HandshakeInitiation, HandshakeResponse, HandshakeState, MSG_TYPE_COOKIE_REPLY,
    MSG_TYPE_HANDSHAKE_INIT, MSG_TYPE_HANDSHAKE_RESP, MSG_TYPE_TRANSPORT, TransportKeys,
};
#[cfg(feature = "std")]
use std::net::SocketAddr;
#[cfg(feature = "std")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "std")]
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

fn encrypt_transport_in_place(
    key: &[u8; 32],
    receiver_index: u32,
    nonce: u64,
    packet: &mut Vec<u8>,
) -> Result<(), WireGuardError> {
    let plaintext_len = packet.len();
    packet.reserve(32);
    packet.resize(plaintext_len + 32, 0);
    packet.copy_within(..plaintext_len, 16);
    packet[..4].copy_from_slice(&[MSG_TYPE_TRANSPORT, 0, 0, 0]);
    packet[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    packet[8..16].copy_from_slice(&nonce.to_le_bytes());
    let mut wire_nonce = [0u8; 12];
    wire_nonce[4..].copy_from_slice(&nonce.to_le_bytes());
    let mut tag = [0u8; 16];
    ChaCha20Poly1305::new(key)
        .encrypt_in_place_detached(
            &wire_nonce,
            &[],
            &mut packet[16..16 + plaintext_len],
            &mut tag,
        )
        .map_err(|_| WireGuardError::Crypto("WireGuard AEAD encryption failed".into()))?;
    packet[16 + plaintext_len..].copy_from_slice(&tag);
    Ok(())
}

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

#[cfg(feature = "std")]
pub struct WireguardSession {
    pub transport_keys: TransportKeys,
    pub send_nonce: AtomicU64,
    recv_filter: Mutex<ReplayFilter>,
    pub created_at: std::time::Instant,
    pub last_sent: std::sync::atomic::AtomicU64,
    pub last_received: std::sync::atomic::AtomicU64,
}

#[cfg(feature = "std")]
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
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REJECT_AFTER_MESSAGES).then(|| n + 1)
            })
            .map_err(|_| WireGuardError::NoSession)?;

        let mut packet = plaintext.to_vec();
        encrypt_transport_in_place(
            &self.transport_keys.send_key,
            self.transport_keys.recv_index,
            nonce,
            &mut packet,
        )?;

        self.last_sent.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::SeqCst,
        );

        Ok(packet)
    }

    /// Encrypt a transport packet in the caller's buffer.
    pub fn encrypt_packet_in_place(&self, packet: &mut Vec<u8>) -> Result<(), WireGuardError> {
        if self.is_expired() {
            return Err(WireGuardError::NoSession);
        }
        let nonce = self
            .send_nonce
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REJECT_AFTER_MESSAGES).then(|| n + 1)
            })
            .map_err(|_| WireGuardError::NoSession)?;
        encrypt_transport_in_place(
            &self.transport_keys.send_key,
            self.transport_keys.recv_index,
            nonce,
            packet,
        )?;
        self.last_sent.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::SeqCst,
        );
        Ok(())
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
                .unwrap_or_default()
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

/// Portable authenticated WireGuard transport state.
///
/// A firmware integration owns this value and calls the methods with a
/// monotonic Unix-relative seconds counter. The core deliberately uses `&mut`
/// access so interrupt or task synchronization remains the board's explicit
/// responsibility.
#[cfg(not(feature = "std"))]
pub struct WireguardSession {
    /// Keys and peer indices produced by the Noise handshake.
    pub transport_keys: TransportKeys,
    /// Next outgoing transport nonce.
    pub send_nonce: u64,
    recv_filter: ReplayFilter,
    /// Creation time supplied by the caller, in seconds.
    pub created_at: u64,
    /// Last outgoing packet time supplied by the caller, in seconds.
    pub last_sent: u64,
    /// Last incoming packet time supplied by the caller, in seconds.
    pub last_received: u64,
}

#[cfg(not(feature = "std"))]
impl WireguardSession {
    /// Create a session with a zero creation timestamp.
    pub fn new(keys: TransportKeys) -> Self {
        Self::new_at(keys, 0)
    }

    /// Create a session at the caller's monotonic seconds timestamp.
    pub fn new_at(keys: TransportKeys, now: u64) -> Self {
        Self {
            transport_keys: keys,
            send_nonce: 0,
            recv_filter: ReplayFilter::new(),
            created_at: now,
            last_sent: now,
            last_received: now,
        }
    }

    /// Encrypt one transport packet and advance the outgoing nonce.
    pub fn encrypt_packet(
        &mut self,
        plaintext: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, WireGuardError> {
        if self.is_expired(now) || self.send_nonce >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::NoSession);
        }
        let nonce = self.send_nonce;
        self.send_nonce = self
            .send_nonce
            .checked_add(1)
            .ok_or(WireGuardError::NoSession)?;
        let mut packet = plaintext.to_vec();
        encrypt_transport_in_place(
            &self.transport_keys.send_key,
            self.transport_keys.recv_index,
            nonce,
            &mut packet,
        )?;
        self.last_sent = now;
        Ok(packet)
    }

    /// Encrypt a transport packet in the caller's buffer.
    pub fn encrypt_packet_in_place(
        &mut self,
        packet: &mut Vec<u8>,
        now: u64,
    ) -> Result<(), WireGuardError> {
        if self.is_expired(now) || self.send_nonce >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::NoSession);
        }
        let nonce = self.send_nonce;
        self.send_nonce = self
            .send_nonce
            .checked_add(1)
            .ok_or(WireGuardError::NoSession)?;
        encrypt_transport_in_place(
            &self.transport_keys.send_key,
            self.transport_keys.recv_index,
            nonce,
            packet,
        )?;
        self.last_sent = now;
        Ok(())
    }

    /// Authenticate and decrypt one transport packet.
    pub fn decrypt_packet(&mut self, packet: &[u8], now: u64) -> Result<Vec<u8>, WireGuardError> {
        if self.is_expired(now) {
            return Err(WireGuardError::NoSession);
        }
        if packet.len() < 32 || packet[..4] != [MSG_TYPE_TRANSPORT, 0, 0, 0] {
            return Err(WireGuardError::InvalidPacket);
        }
        let receiver_index = u32::from_le_bytes(packet[4..8].try_into().unwrap());
        if receiver_index != self.transport_keys.send_index {
            return Err(WireGuardError::InvalidPacket);
        }
        let nonce = u64::from_le_bytes(packet[8..16].try_into().unwrap());
        let plaintext = aead_decrypt(&self.transport_keys.recv_key, nonce, &packet[16..], &[])
            .ok_or(WireGuardError::DecryptionFailed)?;
        if !self.recv_filter.check_and_record(nonce) {
            return Err(WireGuardError::ReplayDetected);
        }
        self.last_received = now;
        Ok(plaintext)
    }

    /// Return whether the message or time rekey threshold has been reached.
    pub fn needs_rekey(&self, now: u64) -> bool {
        self.send_nonce >= REKEY_AFTER_MESSAGES
            || now.saturating_sub(self.created_at) >= REKEY_AFTER_TIME
    }

    /// Return whether this association must reject new traffic.
    pub fn is_expired(&self, now: u64) -> bool {
        self.send_nonce >= REJECT_AFTER_MESSAGES
            || now.saturating_sub(self.created_at) >= REJECT_AFTER_TIME
    }

    /// Encrypt an empty keepalive packet.
    pub fn create_keepalive(&mut self, now: u64) -> Result<Vec<u8>, WireGuardError> {
        self.encrypt_packet(&[], now)
    }
}

#[cfg(feature = "std")]
pub struct WireGuardTunnel {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub session: Option<Arc<WireguardSession>>,
    pub handshake_state: Option<HandshakeState>,
}

#[cfg(feature = "std")]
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
        )?;

        let init = state.create_initiation(timestamp()?)?;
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

    pub fn encrypt_packet_in_place(&self, packet: &mut Vec<u8>) -> Result<(), WireGuardError> {
        let session = self.session.as_ref().ok_or(WireGuardError::NoSession)?;
        session.encrypt_packet_in_place(packet)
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

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn test_tunnel_handshake() {
        let (client_priv, client_pub) = generate_keypair().unwrap();
        let (server_priv, server_pub) = generate_keypair().unwrap();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();

        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();

        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();
        let mut server_state =
            HandshakeState::new_responder(server_priv, server_pub, None).unwrap();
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
        let (client_priv, _client_pub) = generate_keypair().unwrap();
        let (server_priv, server_pub) = generate_keypair().unwrap();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();

        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();
        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();

        let mut server_state =
            HandshakeState::new_responder(server_priv, server_pub, None).unwrap();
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
        let (client_priv, _client_pub) = generate_keypair().unwrap();
        let (server_priv, server_pub) = generate_keypair().unwrap();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();
        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();

        let mut server_state =
            HandshakeState::new_responder(server_priv, server_pub, None).unwrap();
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
        let (client_priv, _) = generate_keypair().unwrap();
        let (server_priv, server_pub) = generate_keypair().unwrap();

        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();

        let mut client_tunnel = WireGuardTunnel::new(client_priv, server_pub, None, endpoint);

        let init_packet = client_tunnel.initiate_handshake().unwrap();
        let init = HandshakeInitiation::from_bytes(&init_packet).unwrap();

        let mut server_state =
            HandshakeState::new_responder(server_priv, server_pub, None).unwrap();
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

#[cfg(all(test, not(feature = "std")))]
mod core_tests {
    use super::*;

    fn paired_sessions() -> (WireguardSession, WireguardSession) {
        let client = TransportKeys {
            send_key: [1; 32],
            recv_key: [2; 32],
            send_index: 11,
            recv_index: 22,
        };
        let server = TransportKeys {
            send_key: [2; 32],
            recv_key: [1; 32],
            send_index: 22,
            recv_index: 11,
        };
        (
            WireguardSession::new_at(client, 100),
            WireguardSession::new_at(server, 100),
        )
    }

    #[test]
    fn portable_transport_round_trip_and_replay_protection() {
        let (mut client, mut server) = paired_sessions();
        let packet = client.encrypt_packet(b"portable wireguard", 101).unwrap();
        assert_eq!(
            server.decrypt_packet(&packet, 101).unwrap(),
            b"portable wireguard"
        );
        assert!(matches!(
            server.decrypt_packet(&packet, 101),
            Err(WireGuardError::ReplayDetected)
        ));
    }

    #[test]
    fn portable_transport_rejects_wrong_receiver_index() {
        let (mut client, mut server) = paired_sessions();
        let mut packet = client.encrypt_packet(b"x", 101).unwrap();
        packet[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            server.decrypt_packet(&packet, 101),
            Err(WireGuardError::InvalidPacket)
        ));
    }
}
