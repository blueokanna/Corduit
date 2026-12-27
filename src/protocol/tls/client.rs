//! TLS client on courierust's TLS 1.2/1.3 (replacing `rustls` +
//! `tokio-rustls`).
//!
//! The connector is synchronous: [`TlsConnector::connect`] performs the
//! handshake over a `std::net::TcpStream` and returns a boxed
//! [`SyncStream`](crate::common::stream::SyncStream). The socket read
//! timeout is shortened after the handshake to the relay cadence.

use super::config::ClientConfig;
use super::error::Result;
use super::{BoxStream, TlsStream};
use crate::common::roots::{TlsCache, system_root_store};
use courierust::courierust_fingerprint::TlsProfile;
use courierust::courierust_tls::RootStore;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// Timeout for the TLS handshake (generous — a slow server may stall here).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Socket write timeout.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Read timeout used for the relay loop after the handshake (bounds how
/// long a write waits while a relay thread is blocked in a read).
const RELAY_READ_TIMEOUT: Duration = Duration::from_millis(1000);

/// TLS client connector (courierust).
#[derive(Clone)]
pub struct TlsConnector {
    inner: Arc<TlsCache<Arc<courierust::courierust_tls::TlsConnector>>>,
    config: ClientConfig,
    profile: Option<Arc<TlsProfile>>,
    #[cfg(test)]
    fixture_roots: Option<RootStore>,
}

impl TlsConnector {
    /// Build a connector from a configuration.
    pub fn new(config: ClientConfig) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(TlsCache::new()),
            config,
            profile: None,
            #[cfg(test)]
            fixture_roots: None,
        })
    }

    /// Use a dedicated ClientHello and ticket cache for a protocol that
    /// needs a narrower set of interoperable suites.
    #[cfg(feature = "ip-tunnel")]
    pub(crate) fn with_profile(config: ClientConfig, profile: TlsProfile) -> Result<Self> {
        let mut connector = Self::new(config)?;
        connector.profile = Some(Arc::new(profile));
        Ok(connector)
    }

    #[cfg(test)]
    pub(crate) fn trust_fixture(&mut self, cert: &[u8]) {
        let mut roots = RootStore::new();
        roots.add_der(cert.to_vec());
        self.fixture_roots = Some(roots);
        self.inner = Arc::new(TlsCache::new());
    }

    fn build(&self, now: i64) -> Arc<courierust::courierust_tls::TlsConnector> {
        self.build_with_roots(now, &[])
    }

    fn build_with_roots(
        &self,
        now: i64,
        extra_roots: &[Vec<u8>],
    ) -> Arc<courierust::courierust_tls::TlsConnector> {
        let config = &self.config;
        let mut roots = if config.skip_cert_verify {
            RootStore::new()
        } else {
            system_root_store().clone()
        };
        for root in extra_roots {
            roots.add_der(root.clone());
        }
        #[cfg(test)]
        let roots = self.fixture_roots.clone().unwrap_or(roots);
        let inner = courierust::courierust_tls::TlsConnector::new(
            courierust::courierust_tls::ClientConfig {
                roots,
                verify: !config.skip_cert_verify,
                alpn: config.alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
                now,
                min_version: courierust::courierust_tls::TlsVersion::Tls12,
                max_version: courierust::courierust_tls::TlsVersion::Tls13,
                identity: None,
                profile: self.profile.as_deref().cloned(),
            },
        );
        Arc::new(inner)
    }

    /// Perform a TLS handshake over `stream`, authenticating `server_name`
    /// (or the configured SNI override). Returns a boxed synchronous stream.
    pub fn connect(&self, stream: TcpStream, server_name: &str) -> Result<BoxStream> {
        self.connect_capture(stream, server_name, &[])
            .map(|(stream, _)| stream)
    }

    /// Perform a TLS handshake with additional PEM/DER trust anchors and
    /// return the peer leaf certificate (DER) alongside the stream.
    pub(crate) fn connect_capture(
        &self,
        stream: TcpStream,
        server_name: &str,
        extra_roots: &[Vec<u8>],
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        self.connect_shared(Arc::new(stream), server_name, extra_roots)
    }

    pub(crate) fn connect_shared(
        &self,
        stream: Arc<TcpStream>,
        server_name: &str,
        extra_roots: &[Vec<u8>],
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        self.connect_checked(stream, server_name, extra_roots, &[])
    }

    pub(crate) fn connect_checked(
        &self,
        stream: Arc<TcpStream>,
        server_name: &str,
        extra_roots: &[Vec<u8>],
        pins: &[[u8; 32]],
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        self.connect_with_reader(stream.clone(), stream, server_name, extra_roots, pins)
    }

    /// A synchronous protocol driver may need to drain the TLS reader's
    /// private buffer without blocking on another socket receive.
    pub(crate) fn connect_with_reader<R: courierust::courierust_io::Read + Send + 'static>(
        &self,
        reader: R,
        stream: Arc<TcpStream>,
        server_name: &str,
        extra_roots: &[Vec<u8>],
        pins: &[[u8; 32]],
    ) -> Result<(BoxStream, Option<Vec<u8>>)> {
        let name = self
            .config
            .server_name
            .clone()
            .unwrap_or_else(|| server_name.to_string());
        // Resumed sessions omit the peer certificate. A pinned handshake must
        // have its own ticket cache, even when other dials run concurrently.
        let connector = if extra_roots.is_empty() && pins.is_empty() {
            self.inner.current(|now| self.build(now))
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            self.build_with_roots(now, extra_roots)
        };

        let _ = stream.set_nodelay(true);
        let read_timeout = stream
            .read_timeout()?
            .unwrap_or(HANDSHAKE_TIMEOUT)
            .min(HANDSHAKE_TIMEOUT);
        let write_timeout = stream
            .write_timeout()?
            .unwrap_or(WRITE_TIMEOUT)
            .min(WRITE_TIMEOUT);
        stream.set_read_timeout(Some(read_timeout))?;
        stream.set_write_timeout(Some(write_timeout))?;

        let end = std::time::Instant::now() + read_timeout;
        let deadline = crate::common::stream::handshake::socket_deadline(&stream, end)?;
        let tls = connector.connect(&name, reader, stream.clone());
        drop(deadline);
        crate::common::stream::handshake::left(end)?;
        let tls = tls?;
        if !crate::protocol::cert::matches_spki(tls.peer_certificate(), pins) {
            return Err(super::TlsError::Certificate(
                "TLS server public key mismatch".into(),
            ));
        }

        // The relay needs a bounded read timeout so the writer thread is
        // never starved by a blocked reader.
        stream.set_read_timeout(Some(RELAY_READ_TIMEOUT.min(read_timeout)))?;

        let tls_stream = TlsStream::new(tls, stream);
        let peer_cert = tls_stream.peer_certificate();
        Ok((Box::new(tls_stream) as BoxStream, peer_cert))
    }

    /// The underlying configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }
}
