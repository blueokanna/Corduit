//! Stream transports shared by VLESS, VMess and Trojan.
mod grpc;
pub(super) mod h2;
mod upgrade;

use self::h2::H2Stream;
use crate::common::stream::BoxStream;
pub(super) use crate::engine::config::transport::Transport;
use crate::engine::error::{Error, Result};
use crate::protocol::ws::WebSocket;
use std::time::Duration;

pub(super) struct TlsOptions<'a> {
    pub sni: &'a str,
    pub alpn: &'a [String],
    pub skip_cert_verify: bool,
    pub advanced: &'a crate::engine::tls::AdvancedTlsOptions,
}

impl Transport {
    pub(super) fn connect(
        &self,
        server: &str,
        port: u16,
        tls: Option<TlsOptions<'_>>,
        timeout: Duration,
    ) -> Result<BoxStream> {
        use crate::engine::tls::{ClientConfig, TlsConnector, connect_advanced_tls};
        let start = std::time::Instant::now();
        let remaining = || {
            timeout
                .checked_sub(start.elapsed())
                .filter(|t| !t.is_zero())
                .ok_or_else(|| Error::network("Outbound transport setup timed out"))
        };
        let tcp = crate::common::socket::connect_host(server, port, remaining()?)?;
        tcp.set_read_timeout(Some(remaining()?))?;
        tcp.set_write_timeout(Some(remaining()?))?;
        #[cfg(feature = "reality")]
        let reality = tls
            .as_ref()
            .is_some_and(|opts| opts.advanced.reality.is_some());
        #[cfg(not(feature = "reality"))]
        let reality = false;
        let stream: BoxStream = match tls {
            None => Box::new(crate::common::shared_socket::SharedTcpStream::new(tcp)),
            Some(opts) if !opts.advanced.is_empty() => connect_advanced_tls(
                tcp,
                opts.sni,
                opts.alpn,
                opts.skip_cert_verify,
                opts.advanced,
            )?,
            Some(opts) => TlsConnector::new(ClientConfig {
                server_name: Some(opts.sni.to_owned()),
                alpn: opts.alpn.to_vec(),
                skip_cert_verify: opts.skip_cert_verify,
                enable_sni: true,
            })
            .map_err(|e| Error::Tls {
                message: format!("TLS setup failed: {e}"),
                source: None,
            })?
            .connect(tcp, opts.sni)
            .map_err(crate::engine::tls::handshake_error)?,
        };
        let stream = self.open(stream, remaining()?, reality)?;
        remaining()?;
        Ok(stream)
    }

    fn open(&self, stream: BoxStream, budget: Duration, reality: bool) -> Result<BoxStream> {
        if budget.is_zero() {
            return Err(Error::network("Outbound transport setup timed out"));
        }
        match self {
            Self::Tcp => Ok(stream),
            Self::HttpUpgrade(http) => upgrade::open(stream, http, budget),
            Self::WebSocket(http) => {
                if stream
                    .negotiated_protocol()
                    .is_some_and(|p| p != b"http/1.1")
                {
                    return Err(Error::protocol("WebSocket requires HTTP/1.1"));
                }
                let stream = WebSocket::connect_with_timeout(
                    stream,
                    &http.host,
                    &http.path,
                    &http.headers,
                    budget,
                )?;
                Ok(Box::new(stream))
            }
            Self::Http2(config) => {
                // sing-box REALITY omits ALPN in its authenticated TLS flight.
                // Require the peer's HTTP/2 preface before sending inner data.
                let prior_knowledge = match stream.negotiated_protocol().as_deref() {
                    Some(b"h2") => false,
                    None if reality => true,
                    _ => return Err(Error::protocol("TLS peer did not negotiate h2")),
                };
                Ok(Box::new(H2Stream::open(
                    stream,
                    config.clone(),
                    budget,
                    prior_knowledge,
                )?))
            }
        }
    }
}
