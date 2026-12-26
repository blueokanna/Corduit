//! The public QUIC client facade: [`QuicClient`] establishes a connection
//! and hands out [`ClientConnection`] / stream handles.
//!
//! Everything is synchronous: `connect` blocks until the TLS 1.3-over-QUIC
//! handshake completes (bounded by the configured handshake timeout), and
//! stream/datagram operations block with bounded waits.

use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::config::ClientConfig;
use super::datagram::ReceivedDatagram;
use super::error::{QuicError, Result};
use super::stream::{QuicRecvStream, QuicSendStream};
use super::transport::QuicConn;

/// How long a connection-level wait parks before re-checking state.
const CONN_POLL: Duration = Duration::from_millis(50);

/// A QUIC client endpoint that maintains (and reuses) one connection to its
/// configured server.
pub struct QuicClient {
    config: ClientConfig,
    hello_auth: Option<Arc<dyn super::HelloAuth>>,
    conn: Mutex<Option<Arc<ClientConnection>>>,
}

impl QuicClient {
    /// Create a client for the given configuration.
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            hello_auth: None,
            conn: Mutex::new(None),
        }
    }

    pub(crate) fn with_hello_auth(config: ClientConfig, auth: Arc<dyn super::HelloAuth>) -> Self {
        Self {
            hello_auth: Some(auth),
            ..Self::new(config)
        }
    }

    /// The configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Establish (or reuse) the connection. Blocks until the TLS
    /// 1.3-over-QUIC handshake completes or the handshake timeout elapses.
    pub fn connect(&self) -> Result<Arc<ClientConnection>> {
        {
            let guard = self.conn.lock();
            if let Some(c) = guard.as_ref()
                && !c.is_closed()
            {
                return Ok(c.clone());
            }
        }

        let client = self.connect_dedicated(None, &[])?;
        *self.conn.lock() = Some(client.clone());
        Ok(client)
    }

    /// A tunnel owns this connection exclusively, including during TLS setup.
    /// Cancellation must never close a pooled connection shared by other callers.
    pub(crate) fn connect_dedicated(
        &self,
        cancel: Option<&crate::common::CancellationToken>,
        pins: &[[u8; 32]],
    ) -> Result<Arc<ClientConnection>> {
        if cancel.is_some_and(|token| token.is_cancelled()) {
            return Err(QuicError::Closed);
        }
        let deadline = Instant::now()
            .checked_add(self.config.handshake_timeout)
            .ok_or_else(|| {
                QuicError::InvalidConfig("handshake timeout exceeds clock range".into())
            })?;

        // The UDP socket retains the route binding chosen at creation.
        let network = crate::common::socket::transport::begin_dial();
        let local = self.config.local_addr.unwrap_or_else(|| {
            if self.config.server_addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            }
        });
        let udp = crate::common::socket::udp_bind_for(
            local,
            CONN_POLL,
            Some(self.config.server_addr.ip()),
        )
        .map_err(|e| QuicError::Io(format!("bind outbound UDP: {e}")))?;
        udp.connect(self.config.server_addr)
            .map_err(|e| QuicError::Io(format!("connect UDP: {e}")))?;

        let conn = QuicConn::start(
            udp,
            self.config.server_addr,
            self.config.clone(),
            self.hello_auth.clone(),
            network,
        )?;
        Self::establish(conn, cancel, pins, deadline)
    }

    pub(crate) fn connect_tunnel(
        config: ClientConfig,
        tunnel: super::Tunnel,
        roots: courierust::courierust_tls::RootStore,
        cancel: &crate::common::CancellationToken,
        deadline: Instant,
    ) -> Result<Arc<ClientConnection>> {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            return Err(QuicError::Closed);
        }
        let network = crate::common::socket::transport::begin_dial();
        let conn = QuicConn::start_tunnel(tunnel, config, roots, network)?;
        Self::establish(conn, Some(cancel), &[], deadline)
    }

    fn establish(
        conn: Arc<QuicConn>,
        cancel: Option<&crate::common::CancellationToken>,
        pins: &[[u8; 32]],
        deadline: Instant,
    ) -> Result<Arc<ClientConnection>> {
        // A dedicated connection remains cancellable during payload I/O. A
        // failed attempt or retired tunnel must release its hook immediately.
        let registration = cancel.and_then(|token| {
            let weak = Arc::downgrade(&conn);
            token.on_cancel_scoped(move || {
                if let Some(connection) = weak.upgrade() {
                    connection.close(&mut connection.lock(), None);
                }
            })
        });
        let client = Arc::new(ClientConnection {
            conn,
            _registration: registration,
        });

        // A peer can send packets without completing the handshake. Limit
        // total elapsed time independently of the transport idle timer.
        if let Err(error) = client.wait_handshake(deadline) {
            client.close();
            return Err(error);
        }
        // Verify before the caller can send HTTP/3 SETTINGS or credentials.
        if !pins.is_empty() {
            let matches = crate::protocol::cert::matches_spki(
                client.conn.lock().tls.peer_certificate(),
                pins,
            );
            if !matches {
                client.close();
                return Err(QuicError::Certificate(
                    "TLS server public key mismatch".into(),
                ));
            }
        }

        Ok(client)
    }

    /// The current connection, if any.
    pub fn connection(&self) -> Option<Arc<ClientConnection>> {
        self.conn.lock().clone()
    }

    /// Close the connection, if any.
    pub fn close(&self) {
        if let Some(c) = self.conn.lock().take() {
            c.close();
        }
    }
}

/// A live QUIC connection to the server.
pub struct ClientConnection {
    conn: Arc<QuicConn>,
    _registration: Option<crate::common::cancel::CancelRegistration>,
}

impl ClientConnection {
    fn wait_handshake(&self, deadline: Instant) -> Result<()> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(QuicError::Timeout);
            }
            {
                let st = self.conn.lock();
                if let Some(e) = &st.closed {
                    return Err(e.clone());
                }
                if st.handshake_complete {
                    return Ok(());
                }
            }
            self.conn.handshake.wait(left.min(CONN_POLL));
        }
    }

    /// Whether the connection has closed.
    pub fn is_closed(&self) -> bool {
        let st = self.conn.lock();
        st.closed.is_some()
    }

    pub(crate) fn supports_datagrams(&self) -> bool {
        self.conn
            .lock()
            .tls
            .peer_tp
            .as_ref()
            .is_some_and(|tp| tp.max_datagram_frame_size > 0)
    }

    pub(crate) fn try_accept_uni(&self) -> Result<Option<QuicRecvStream>> {
        let mut st = self.conn.lock();
        if let Some(error) = &st.closed {
            return Err(error.clone());
        }
        Ok(self
            .conn
            .accept_uni_ready(&mut st)
            .map(|id| QuicRecvStream::new(self.conn.clone(), id)))
    }

    pub(crate) fn try_datagram(&self) -> Result<Option<ReceivedDatagram>> {
        let mut st = self.conn.lock();
        if let Some(error) = &st.closed {
            return Err(error.clone());
        }
        Ok(self.conn.pop_datagram(&mut st))
    }

    // HTTP/3 needs to service streams and QUIC DATAGRAMs on the same reader.
    pub(crate) fn input_ready(&self) -> Arc<crate::common::sync::Notify> {
        self.conn.streams_notify_handle()
    }

    /// The remote address.
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    /// The current RTT estimate.
    pub fn rtt(&self) -> Duration {
        let st = self.conn.lock();
        self.conn.smoothed_rtt(&st)
    }

    /// Open a bidirectional stream (client-initiated).
    pub fn open_bi(&self) -> Result<(QuicSendStream, QuicRecvStream)> {
        self.open_bi_until(None)
    }

    pub(crate) fn open_bi_until(
        &self,
        deadline: Option<Instant>,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        let id = loop {
            let poll = deadline.map_or(CONN_POLL, |end| {
                end.saturating_duration_since(Instant::now()).min(CONN_POLL)
            });
            if poll.is_zero() {
                return Err(QuicError::Io(
                    "timed out waiting for bidirectional stream credit".into(),
                ));
            }
            {
                let mut st = self.conn.lock();
                if let Some(e) = &st.closed {
                    return Err(e.clone());
                }
                if self.conn.can_open(&st, false) {
                    break self.conn.open_bi(&mut st)?;
                }
            }
            self.conn.streams_notify_handle().wait(poll);
        };
        Ok((
            QuicSendStream::new(self.conn.clone(), id),
            QuicRecvStream::new(self.conn.clone(), id),
        ))
    }

    /// Open a unidirectional stream (client-initiated).
    pub fn open_uni(&self) -> Result<QuicSendStream> {
        self.open_uni_until(None)
    }

    #[cfg(feature = "tuic")]
    pub(crate) fn tuic_token(&self, uuid: &[u8; 16], password: &[u8]) -> Result<Vec<u8>> {
        self.conn.lock().tls.export_tuic_token(uuid, password)
    }

    pub(crate) fn open_uni_until(&self, deadline: Option<Instant>) -> Result<QuicSendStream> {
        let id = loop {
            let poll = deadline.map_or(CONN_POLL, |end| {
                end.saturating_duration_since(Instant::now()).min(CONN_POLL)
            });
            if poll.is_zero() {
                return Err(QuicError::Io(
                    "timed out waiting for unidirectional stream credit".into(),
                ));
            }
            {
                let mut st = self.conn.lock();
                if let Some(e) = &st.closed {
                    return Err(e.clone());
                }
                if self.conn.can_open(&st, true) {
                    break self.conn.open_uni(&mut st)?;
                }
            }
            self.conn.streams_notify_handle().wait(poll);
        };
        Ok(QuicSendStream::new(self.conn.clone(), id))
    }

    /// Wait for and return the next server-initiated unidirectional stream
    /// that has data (or a FIN) available.
    pub fn accept_uni(&self) -> Result<QuicRecvStream> {
        self.accept_uni_inner(None)
    }

    /// As [`Self::accept_uni`], waiting no longer than `timeout`.
    pub fn accept_uni_deadline(&self, timeout: Duration) -> Result<QuicRecvStream> {
        self.accept_uni_inner(Some(
            Instant::now()
                .checked_add(timeout)
                .ok_or(QuicError::Timeout)?,
        ))
    }

    fn accept_uni_inner(&self, deadline: Option<std::time::Instant>) -> Result<QuicRecvStream> {
        loop {
            if let Some(deadline) = deadline
                && std::time::Instant::now() >= deadline
            {
                return Err(QuicError::Io(
                    "timed out waiting for a server stream".to_string(),
                ));
            }
            {
                let mut st = self.conn.lock();
                if let Some(e) = &st.closed {
                    return Err(e.clone());
                }
                if let Some(id) = self.conn.accept_uni_ready(&mut st) {
                    return Ok(QuicRecvStream::new(self.conn.clone(), id));
                }
            }
            self.conn
                .streams_notify_handle()
                .wait(deadline.map_or(CONN_POLL, |end| {
                    end.saturating_duration_since(Instant::now()).min(CONN_POLL)
                }));
        }
    }

    /// Send a datagram (RFC 9221). Bounded by the peer's UDP payload size.
    pub fn send_datagram(&self, data: Vec<u8>) -> Result<()> {
        {
            let mut st = self.conn.lock();
            self.conn.send_datagram(&mut st, data)?;
        }
        self.conn.writer.notify();
        Ok(())
    }

    /// Receive a datagram (RFC 9221).
    pub fn read_datagram(&self) -> Result<Vec<u8>> {
        self.read_datagram_inner(None)
    }

    /// Receive a datagram, waiting no longer than `timeout`.
    pub fn read_datagram_deadline(&self, timeout: Duration) -> Result<Vec<u8>> {
        self.read_datagram_inner(Some(
            Instant::now()
                .checked_add(timeout)
                .ok_or(QuicError::Timeout)?,
        ))
    }

    fn read_datagram_inner(&self, deadline: Option<std::time::Instant>) -> Result<Vec<u8>> {
        loop {
            if let Some(deadline) = deadline
                && std::time::Instant::now() >= deadline
            {
                return Err(QuicError::Io(
                    "timed out waiting for a UDP datagram".to_string(),
                ));
            }
            {
                let mut st = self.conn.lock();
                if let Some(e) = &st.closed {
                    return Err(e.clone());
                }
                if let Some(d) = self.conn.pop_datagram(&mut st) {
                    drop(st);
                    return Ok(d.into_vec(0));
                }
            }
            self.conn
                .datagram_notify_handle()
                .wait(deadline.map_or(CONN_POLL, |end| {
                    end.saturating_duration_since(Instant::now()).min(CONN_POLL)
                }));
        }
    }

    /// Close the connection.
    pub fn close(&self) {
        let mut st = self.conn.lock();
        self.conn.close(&mut st, None);
    }

    /// Close the connection with an application error.
    pub fn close_with_error(&self, error_code: u64, reason: &str) {
        let mut st = self.conn.lock();
        self.conn.close(
            &mut st,
            Some(QuicError::ClosedByPeer {
                error_code,
                reason: reason.to_string(),
            }),
        );
    }
}
