//! Courierust handles handshake fragmentation and compatibility records.
//! Only Vision needs to stop reads at TLS record boundaries before switching
//! to direct I/O on the same socket.
use crate::common::stream::SyncStream;
use crate::engine::error::{Error, Result};
use crate::protocol::vless::vision::{RecordReader, Vision};
use courierust::courierust_error::{Error as TransportError, ErrorKind, Result as TransportResult};
use courierust::courierust_io::{Read as CRead, Write as CWrite};
use courierust::courierust_tls::{TlsAcceptor, TlsStream};
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

enum TlsReader {
    Socket(Arc<TcpStream>),
    Vision(RecordReader),
}

impl CRead for TlsReader {
    fn read(&mut self, buf: &mut [u8]) -> TransportResult<usize> {
        match self {
            Self::Socket(socket) => CRead::read(socket, buf),
            Self::Vision(reader) => CRead::read(reader, buf),
        }
    }
}

struct TlsIo(TlsStream<TlsReader, Arc<TcpStream>>);

pub(super) struct Stream {
    tls: Mutex<TlsIo>,
    raw: Arc<TcpStream>,
    vision: Option<Box<Vision>>,
    ready_reply: Option<&'static [u8]>,
}

impl Stream {
    pub fn accept(acceptor: &TlsAcceptor, raw: Arc<TcpStream>, vision: bool) -> Result<Self> {
        let reader = if vision {
            TlsReader::Vision(RecordReader::new(raw.clone()))
        } else {
            TlsReader::Socket(raw.clone())
        };
        let tls = acceptor
            .accept(reader, raw.clone())
            .map_err(|_| Error::protocol("Inbound TLS handshake failed"))?;
        if vision && tls.version() != courierust::courierust_tls::TlsVersion::Tls13 {
            return Err(Error::protocol("VLESS Vision requires TLS 1.3"));
        }
        Ok(Self {
            tls: Mutex::new(TlsIo(tls)),
            raw,
            vision: None,
            ready_reply: None,
        })
    }

    pub fn start_vision(&mut self, uuid: [u8; 16], tcp: bool) {
        self.vision = Some(Box::new(Vision::server(self.raw.clone(), uuid, tcp)));
    }

    pub fn defer_response(&mut self, reply: &'static [u8]) {
        self.ready_reply = Some(reply);
    }
}

impl Read for TlsIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match CRead::read(&mut self.0, buf) {
            Ok(n) => Ok(n),
            Err(e) => match e.kind {
                ErrorKind::UnexpectedEof => Ok(0),
                ErrorKind::WouldBlock => Err(io::ErrorKind::WouldBlock.into()),
                ErrorKind::Timeout => Err(io::ErrorKind::TimedOut.into()),
                _ => Err(e.into()),
            },
        }
    }
}

impl Write for TlsIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        CWrite::write(&mut self.0, buf).map_err(Into::into)
    }

    fn flush(&mut self) -> io::Result<()> {
        CWrite::flush(&mut self.0).map_err(Into::into)
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.on_relay_ready()?;
        let tls = self.tls.get_mut();
        match &mut self.vision {
            Some(vision) => match vision.read(tls, buf) {
                // read_exact must resume a split XUDP opener without polling a
                // socket whose remaining plaintext may already be buffered.
                Err(e)
                    if e.get_ref()
                        .is_some_and(|cause| cause.is::<crate::common::stream::ReadBudget>()) =>
                {
                    Err(io::ErrorKind::Interrupted.into())
                }
                result => result,
            },
            None => tls.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.on_relay_ready()?;
        let tls = self.tls.get_mut();
        match &mut self.vision {
            Some(vision) => vision.write(tls, buf),
            None => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.vision.as_ref().is_some_and(|v| v.direct_write()) {
            return Ok(());
        }
        self.tls.get_mut().flush()
    }
}

impl SyncStream for Stream {
    fn on_relay_ready(&mut self) -> io::Result<()> {
        if let Some(reply) = self.ready_reply.take() {
            self.tls.get_mut().write_all(reply)?;
            self.tls.get_mut().flush()?;
        }
        Ok(())
    }

    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        Some(crate::common::stream::PollSource(self.raw.clone()))
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how == Shutdown::Write && !self.vision.as_ref().is_some_and(|v| v.direct_write()) {
            let mut tls = self.tls.lock();
            tls.0.close_notify().map_err(TransportError::from)?;
            return tls.flush();
        }
        self.raw.shutdown(how)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.raw.peer_addr().ok()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.raw.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.raw.set_write_timeout(timeout)
    }
}
