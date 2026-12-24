//! A Vision DIRECT block can be followed by raw bytes in the very same TCP
//! segment. Give each TLS backend at most one record at a time, including
//! during the handshake, so its private read-ahead cannot swallow those bytes.
use super::{Vision, VlessOutbound, VlessStream};
use crate::common::stream::SyncStream;
use crate::engine::error::{Error, Result};
use crate::protocol::vless::vision::RecordReader;
use courierust::courierust_error::ErrorKind;
use courierust::courierust_io::{Read as CRead, Write as CWrite};
use courierust::courierust_tls::{ClientConfig, RootStore, TlsConnector, TlsStream, TlsVersion};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct StandardTls {
    session: TlsStream<RecordReader, Arc<TcpStream>>,
    socket: Arc<TcpStream>,
}

impl Read for StandardTls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match CRead::read(&mut self.session, buf) {
            Err(e) => match e.kind {
                ErrorKind::Timeout => Err(io::ErrorKind::TimedOut.into()),
                ErrorKind::WouldBlock => Err(io::ErrorKind::WouldBlock.into()),
                ErrorKind::UnexpectedEof => Ok(0),
                _ => Err(e.into()),
            },
            Ok(n) => Ok(n),
        }
    }
}

impl Write for StandardTls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        CWrite::write(&mut self.session, buf).map_err(Into::into)
    }
    fn flush(&mut self) -> io::Result<()> {
        CWrite::flush(&mut self.session).map_err(Into::into)
    }
}

impl SyncStream for StandardTls {
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        Some(crate::common::stream::PollSource(self.socket.clone()))
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.socket.shutdown(how)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.socket.peer_addr().ok()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(timeout)
    }
}

pub(in super::super) fn connect(node: &VlessOutbound, timeout: Duration) -> Result<VlessStream> {
    let start = Instant::now();
    let remaining = || {
        timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Error::network("Vision handshake timed out"))
    };
    let socket = Arc::new(crate::common::socket::connect_host(
        &node.server,
        node.port,
        remaining()?,
    )?);
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(remaining()?.min(Duration::from_secs(15))))?;
    socket.set_write_timeout(Some(remaining()?))?;
    let reader = RecordReader::new(socket.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as i64;
    let encrypted: crate::common::stream::BoxStream = if node.advanced.is_empty() {
        let connector = TlsConnector::new(ClientConfig {
            roots: if node.skip_cert_verify {
                RootStore::new()
            } else {
                crate::common::roots::system_root_store().clone()
            },
            verify: !node.skip_cert_verify,
            alpn: node.alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
            now,
            min_version: TlsVersion::Tls13,
            max_version: TlsVersion::Tls13,
            identity: None,
            profile: None,
        });
        let session = connector
            .connect(&node.sni, reader, socket.clone())
            .map_err(|e| Error::Tls {
                message: format!("Vision TLS 1.3 handshake failed: {e}"),
                source: None,
            })?;
        if session.version() != TlsVersion::Tls13 {
            return Err(Error::protocol("Vision requires outer TLS 1.3"));
        }
        Box::new(StandardTls {
            session,
            socket: socket.clone(),
        })
    } else {
        #[cfg(feature = "tls13")]
        {
            let writer = crate::common::shared_socket::SharedTcpStream::new(socket.try_clone()?);
            let mut config = super::advanced::config(node, now)?;
            let control = writer.clone();
            config.shutdown_hook = Some(Arc::new(move |how| control.shutdown(how)));
            let session =
                crate::protocol::tls13::connect(reader, writer.clone(), config).map_err(|e| {
                    Error::Tls {
                        message: format!("Vision TLS 1.3/REALITY handshake failed: {e}"),
                        source: None,
                    }
                })?;
            Box::new(session.with_socket(writer))
        }
        #[cfg(not(feature = "tls13"))]
        return Err(Error::config(
            "Advanced Vision TLS requires the tls13 feature",
        ));
    };
    socket.set_read_timeout(Some(remaining()?.min(Duration::from_secs(1))))?;
    let mut stream = VlessStream::new(encrypted);
    stream.vision = Some(Box::new(Vision::new(socket, node.uuid_bytes)));
    Ok(stream)
}
