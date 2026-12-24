//! RFC 8446 §§4.1.3 and 5.1 compatibility for courierust 1.1.3. Its server
//! sends 0x0301 on both plaintext hellos and expects a retried ClientHello
//! immediately, whereas Go sends a dummy ChangeCipherSpec before the retry.
use crate::common::stream::SyncStream;
use crate::crypto::hash::Sha256;
use crate::engine::error::{Error, Result};
use crate::protocol::vless::vision::{RecordReader, Vision};
use courierust::courierust_error::{Error as TransportError, ErrorKind, Result as TransportResult};
use courierust::courierust_io::{Read as CRead, Write as CWrite};
use courierust::courierust_tls::{TlsAcceptor, TlsStream};
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Clone)]
struct HelloIo {
    raw: Arc<TcpStream>,
    retry: Arc<AtomicBool>,
    expect_hello: bool,
    records: Option<RecordReader>,
}

impl CRead for HelloIo {
    fn read(&mut self, buf: &mut [u8]) -> TransportResult<usize> {
        if !buf.is_empty() && self.retry.load(Ordering::Acquire) {
            self.retry.store(false, Ordering::Release);
            let mut first = [0];
            if self.raw.peek(&mut first)? == 1 && first == [20] {
                let mut record = [0; 6];
                (&*self.raw).read_exact(&mut record)?;
                if record != [20, 3, 3, 0, 1, 1] {
                    return Err(TransportError::io("Invalid TLS compatibility record"));
                }
            }
        }
        match &mut self.records {
            Some(reader) => CRead::read(reader, buf),
            None => CRead::read(&mut self.raw, buf),
        }
    }
}

impl CWrite for HelloIo {
    fn write(&mut self, data: &[u8]) -> TransportResult<usize> {
        if self.expect_hello && !data.is_empty() {
            self.expect_hello = false;
            // The TLS writer flushes each plaintext hello as a complete record.
            // Only its record version changes. The handshake transcript is untouched.
            if matches!(data, [22, 3, 1 | 3, _, _, 2, ..])
                && data.len() == 5 + u16::from_be_bytes([data[3], data[4]]) as usize
                && data.len() >= 43
            {
                if data[11..43] == Sha256::digest(b"HelloRetryRequest") {
                    self.retry.store(true, Ordering::Release);
                    self.expect_hello = true;
                }
                let mut hello = data.to_vec();
                hello[2] = 3;
                CWrite::write_all(&mut self.raw, &hello)?;
                return Ok(data.len());
            }
        }
        CWrite::write(&mut self.raw, data)
    }

    fn flush(&mut self) -> TransportResult<()> {
        CWrite::flush(&mut self.raw)
    }
}

struct TlsIo(TlsStream<HelloIo, HelloIo>);

pub(super) struct Stream {
    tls: Mutex<TlsIo>,
    raw: Arc<TcpStream>,
    vision: Option<Box<Vision>>,
    ready_reply: Option<&'static [u8]>,
}

impl Stream {
    pub fn accept(acceptor: &TlsAcceptor, raw: Arc<TcpStream>, vision: bool) -> Result<Self> {
        let io = HelloIo {
            raw: raw.clone(),
            retry: Arc::new(AtomicBool::new(false)),
            expect_hello: true,
            records: vision.then(|| RecordReader::new(raw.clone())),
        };
        let tls = acceptor
            .accept(io.clone(), io)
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

#[test]
fn retry_accepts_optional_dummy_ccs_and_rejects_malformed_records() {
    use std::net::TcpListener;
    let listen = TcpListener::bind("127.0.0.1:0").unwrap();
    for ccs in [&[][..], &[20, 3, 3, 0, 1, 1], &[20, 3, 3, 0, 1, 2]] {
        let mut peer = TcpStream::connect(listen.local_addr().unwrap()).unwrap();
        let raw = Arc::new(listen.accept().unwrap().0);
        for socket in [&peer, raw.as_ref()] {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        let mut reader = HelloIo {
            raw,
            retry: Arc::new(AtomicBool::new(false)),
            expect_hello: true,
            records: None,
        };
        let mut writer = reader.clone();
        let mut hello = vec![22, 3, 1, 0, 38, 2, 0, 0, 34, 3, 3];
        hello.extend(Sha256::digest(b"HelloRetryRequest"));
        writer.write_all(&hello).unwrap();
        let mut data = [0; 43];
        peer.read_exact(&mut data).unwrap();
        hello[2] = 3;
        assert_eq!(&data[..], hello);
        peer.write_all(ccs).unwrap();
        peer.write_all(&[22, 3, 3, 0, 1, 1]).unwrap();
        let mut first = [0];
        let result = reader.read(&mut first);
        if ccs.last() == Some(&2) {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), 1);
            assert_eq!(first, [22]);
        }
    }
}
