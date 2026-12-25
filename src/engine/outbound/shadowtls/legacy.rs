//! TLS 1.2 passthrough and TLS 1.2/1.3 with ShadowTLS v2 records.

use super::unix_now;
use crate::common::stream::{BoxStream, SharedStream, StreamHandle, SyncStream};
use crate::engine::config::shadowtls_options::ShadowTlsVersion;
use crate::engine::error::{Error, Result};
use crate::protocol::shadowtls::{
    V2_RECORD_LIMIT, V2_TAG_LEN, V2HandshakeMac, v2_record_header, v2_record_len,
};
use courierust::courierust_error::{
    Error as TlsIoError, ErrorKind as TlsIoErrorKind, Result as TlsIoResult,
};
use courierust::courierust_tls::{
    ClientConfig, RootStore, TlsConnector, TlsError, TlsStream, TlsVersion,
};
use parking_lot::Mutex;
use std::io::{self, Cursor, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub(super) fn open(
    socket: TcpStream,
    sni: &str,
    alpn: &[String],
    verify: bool,
    version: ShadowTlsVersion,
    password: &[u8],
    roots: RootStore,
) -> Result<BoxStream> {
    let v1 = version == ShadowTlsVersion::V1;
    let connector = TlsConnector::new(ClientConfig {
        roots,
        verify,
        alpn: alpn.iter().map(|value| value.as_bytes().to_vec()).collect(),
        now: unix_now(),
        min_version: TlsVersion::Tls12,
        max_version: if v1 {
            TlsVersion::Tls12
        } else {
            TlsVersion::Tls13
        },
        identity: None,
        profile: None,
    });
    let handshake_error = |error| Error::Tls {
        message: format!("ShadowTLS handshake with {sni}: {error}"),
        source: None,
    };
    if v1 {
        // The reader stops at TLS record boundaries so even when the target
        // sends its banner with Finished, none of it enters the TLS buffer.
        drop(
            connector
                .connect(sni, RecordInput::new(&socket), &socket)
                .map_err(handshake_error)?,
        );
        return Ok(Box::new(socket));
    }
    let socket = Arc::new(socket);
    let input = Arc::new(Mutex::new(TlsInput::Handshake(Box::new(RecordInput::new(
        Transcript {
            socket: socket.clone(),
            mac: V2HandshakeMac::new(password),
        },
    )))));
    let tls = connector
        .connect(sni, V2TlsInput(input.clone()), TlsOutput(socket.clone()))
        .map_err(handshake_error)?;
    let TlsInput::Handshake(handshake) = std::mem::take(&mut *input.lock()) else {
        unreachable!("TLS handshake input is private until connect returns");
    };
    let tag = handshake.reader.mac.finish();
    Ok(Box::new(V2Stream::new(
        socket,
        tag,
        TlsFilter { tls, input },
    )))
}

struct Transcript {
    socket: Arc<TcpStream>,
    mac: V2HandshakeMac,
}

impl Read for Transcript {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let read = (&*self.socket).read(dst)?;
        self.mac.update(&dst[..read]);
        Ok(read)
    }
}

struct RecordInput<R> {
    reader: R,
    header: [u8; 5],
    received: usize,
    remaining: usize,
}

impl<R> RecordInput<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            header: [0; 5],
            received: 0,
            remaining: 0,
        }
    }
}

impl<R: Read> courierust::courierust_io::Read for RecordInput<R> {
    fn read(&mut self, dst: &mut [u8]) -> TlsIoResult<usize> {
        if self.remaining != 0 {
            let limit = dst.len().min(self.remaining);
            let n = self.reader.read(&mut dst[..limit])?;
            self.remaining -= n;
            return Ok(n);
        }
        let limit = dst.len().min(self.header.len() - self.received);
        let n = self.reader.read(&mut dst[..limit])?;
        self.header[self.received..self.received + n].copy_from_slice(&dst[..n]);
        self.received += n;
        if self.received == self.header.len() {
            self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            self.received = 0;
        }
        Ok(n)
    }
}

#[derive(Default)]
enum TlsInput {
    Handshake(Box<RecordInput<Transcript>>),
    #[default]
    Empty,
    Record(Cursor<Vec<u8>>),
}

struct V2TlsInput(Arc<Mutex<TlsInput>>);

impl courierust::courierust_io::Read for V2TlsInput {
    fn read(&mut self, dst: &mut [u8]) -> TlsIoResult<usize> {
        match &mut *self.0.lock() {
            TlsInput::Handshake(reader) => {
                courierust::courierust_io::Read::read(&mut **reader, dst)
            }
            TlsInput::Record(record) if record.position() < record.get_ref().len() as u64 => {
                Ok(record.read(dst)?)
            }
            TlsInput::Empty | TlsInput::Record(_) => {
                Err(TlsIoError::new(TlsIoErrorKind::WouldBlock))
            }
        }
    }
}

struct TlsOutput(Arc<TcpStream>);

impl courierust::courierust_io::Write for TlsOutput {
    fn write(&mut self, bytes: &[u8]) -> TlsIoResult<usize> {
        Ok(Write::write(&mut &*self.0, bytes)?)
    }

    fn flush(&mut self) -> TlsIoResult<()> {
        Ok(())
    }
}

struct TlsFilter {
    tls: TlsStream<V2TlsInput, TlsOutput>,
    input: Arc<Mutex<TlsInput>>,
}

impl TlsFilter {
    // The cover server can send post-handshake TLS records before the proxy
    // recognizes the first v2 record. Authenticate each record using the
    // live TLS session and consume cover traffic before exposing tunnel data.
    fn consume(&mut self, frame: &mut Vec<u8>) -> io::Result<bool> {
        let encrypted_min = match self.tls.version() {
            TlsVersion::Tls12 => 24,
            TlsVersion::Tls13 => 17,
        };
        if frame[0] == 0x17 && frame.len() < 5 + encrypted_min {
            return Ok(false);
        }
        *self.input.lock() = TlsInput::Record(Cursor::new(std::mem::take(frame)));
        let result = self.tls.read_record();
        let TlsInput::Record(record) = std::mem::take(&mut *self.input.lock()) else {
            unreachable!("TLS input keeps the submitted record");
        };
        *frame = record.into_inner();
        match result {
            Ok(bytes) if bytes.is_empty() => Err(ErrorKind::ConnectionAborted.into()),
            Ok(_) | Err(TlsError::WouldBlock | TlsError::Timeout) => Ok(true),
            Err(TlsError::Alert {
                description: 20, ..
            }) if frame[0] == 0x17 => Ok(false),
            Err(error) => Err(io::Error::new(ErrorKind::InvalidData, error.to_string())),
        }
    }
}

struct V2Stream {
    socket: Arc<TcpStream>,
    handle: SharedStream,
}

impl V2Stream {
    fn new(socket: Arc<TcpStream>, tag: [u8; V2_TAG_LEN], filter: TlsFilter) -> Self {
        let handle = SharedStream::new(V2Io {
            socket: socket.clone(),
            reader: Mutex::new(V2Reader {
                filter: Some(Box::new(filter)),
                ..V2Reader::default()
            }),
            writer: Mutex::new(V2Writer {
                tag: Some(tag),
                frame: Vec::new(),
                failed: false,
            }),
        });
        Self { socket, handle }
    }
}

impl Read for V2Stream {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.handle.read(dst)
    }
}

impl Write for V2Stream {
    fn write(&mut self, payload: &[u8]) -> io::Result<usize> {
        self.handle.write(payload)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for V2Stream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.handle.shutdown(how)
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

    fn enable_tcp_keepalive(&self) {
        self.socket.enable_tcp_keepalive();
    }

    fn shared_handle(&self) -> Option<SharedStream> {
        Some(self.handle.clone())
    }
}

struct V2Io {
    socket: Arc<TcpStream>,
    reader: Mutex<V2Reader>,
    writer: Mutex<V2Writer>,
}

impl StreamHandle for V2Io {
    fn read_shared(&self, dst: &mut [u8]) -> io::Result<usize> {
        self.reader.lock().read(&self.socket, dst)
    }

    fn write_shared(&self, payload: &[u8]) -> io::Result<usize> {
        self.writer.lock().write(&self.socket, payload)
    }

    fn shutdown_shared(&self, how: Shutdown) -> io::Result<()> {
        crate::common::stream::shutdown_lenient(&*self.socket, how)
    }
}

#[derive(Default)]
struct V2Reader {
    header: [u8; 5],
    received: usize,
    remaining: usize,
    filter: Option<Box<TlsFilter>>,
    frame: Vec<u8>,
    filled: usize,
    pending: std::ops::Range<usize>,
}

impl V2Reader {
    fn read(&mut self, mut socket: &TcpStream, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        while self.pending.is_empty() && self.filter.is_some() {
            if !self.read_header(socket)? {
                return Ok(0);
            }
            let [kind, major, minor, hi, lo] = self.header;
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            if !(0x14..=0x17).contains(&kind)
                || [major, minor] != [3, 3]
                || len > V2_RECORD_LIMIT + 256
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid ShadowTLS v2 transition record",
                ));
            }
            if self.filled == 0 {
                self.frame.resize(5 + len, 0);
                self.frame[..5].copy_from_slice(&self.header);
                self.filled = 5;
            }
            while self.filled < self.frame.len() {
                let n = socket.read(&mut self.frame[self.filled..])?;
                if n == 0 {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
                self.filled += n;
            }
            if !self
                .filter
                .as_mut()
                .expect("filter in use")
                .consume(&mut self.frame)?
            {
                v2_record_len(self.header).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidData, "invalid ShadowTLS v2 record header")
                })?;
                self.filter = None;
                self.pending = 5..self.frame.len();
            }
            self.filled = 0;
            self.received = 0;
        }
        if !self.pending.is_empty() {
            let n = dst.len().min(self.pending.len());
            dst[..n].copy_from_slice(&self.frame[self.pending.start..self.pending.start + n]);
            self.pending.start += n;
            if self.pending.is_empty() {
                self.frame = Vec::new();
            }
            return Ok(n);
        }
        while self.remaining == 0 {
            if !self.read_header(socket)? {
                return Ok(0);
            }
            self.remaining = v2_record_len(self.header).ok_or_else(|| {
                io::Error::new(ErrorKind::InvalidData, "invalid ShadowTLS v2 record header")
            })?;
            self.received = 0;
        }
        let limit = dst.len().min(self.remaining);
        let n = socket.read(&mut dst[..limit])?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= n;
        Ok(n)
    }

    fn read_header(&mut self, mut socket: &TcpStream) -> io::Result<bool> {
        while self.received < self.header.len() {
            let n = socket.read(&mut self.header[self.received..])?;
            if n == 0 {
                return if self.received == 0 {
                    Ok(false)
                } else {
                    Err(ErrorKind::UnexpectedEof.into())
                };
            }
            self.received += n;
        }
        Ok(true)
    }
}

struct V2Writer {
    tag: Option<[u8; V2_TAG_LEN]>,
    frame: Vec<u8>,
    failed: bool,
}

impl V2Writer {
    fn write(&mut self, mut socket: &TcpStream, payload: &[u8]) -> io::Result<usize> {
        if payload.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let tag: &[_] = self.tag.as_ref().map_or(&[], |tag| tag.as_slice());
        let n = payload.len().min(V2_RECORD_LIMIT - tag.len());
        let header = v2_record_header(n + tag.len()).expect("bounded record length");
        self.frame.clear();
        self.frame.extend_from_slice(&header);
        self.frame.extend_from_slice(tag);
        self.frame.extend_from_slice(&payload[..n]);
        if let Err(error) = socket.write_all(&self.frame) {
            // A retry cannot determine where the peer stopped reading.
            self.failed = true;
            let _ = socket.shutdown(Shutdown::Both);
            return Err(error);
        }
        self.tag = None;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::outbound::{test_peer, test_tls};
    use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor};
    use std::net::TcpListener;

    #[test]
    #[ignore = "requires CORDUIT_SING_BOX"]
    fn reference_server_shadowtls_legacy() {
        for (version, number, tls, authorized) in [
            (ShadowTlsVersion::V1, 1, TlsVersion::Tls12, true),
            (ShadowTlsVersion::V2, 2, TlsVersion::Tls12, true),
            (ShadowTlsVersion::V2, 2, TlsVersion::Tls13, true),
            (ShadowTlsVersion::V2, 2, TlsVersion::Tls13, false),
        ] {
            let greeting: &[u8] = if tls == TlsVersion::Tls13 {
                b"A tunnel greeting longer than the TLS authentication tag"
            } else {
                b"banner"
            };
            let cover = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let cover_port = cover.local_addr().unwrap().port();
            let origin = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let origin_port = origin.local_addr().unwrap().port();
            let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let proxy_addr = proxy.local_addr().unwrap();
            drop(proxy);
            let password = "shadowtls-interop";
            let (_peer, _dir) = test_peer::temporary(format!(
                r#"{{
              "log":{{"level":"info","output":"peer.log"}},
              "inbounds":[{{"tag":"edge","type":"shadowtls","listen":"127.0.0.1",
                "listen_port":{},"version":{number},"password":"{password}",
                "handshake":{{"server":"127.0.0.1","server_port":{cover_port}}}}}],
              "outbounds":[{{"type":"direct","tag":"origin"}}],
              "route":{{"rules":[{{"inbound":"edge","action":"route","outbound":"origin",
                "override_address":"127.0.0.1","override_port":{origin_port}}}]}}
            }}"#,
                proxy_addr.port()
            ));
            let cover_worker = std::thread::spawn(move || {
                let (mut socket, _) = cover.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let key = include_bytes!("../../../protocol/tls13/testdata/ec_key.der");
                let tls = TlsAcceptor::new(ServerConfig {
                    identity: Identity::from_der(vec![test_tls::CERT.to_vec()], key.to_vec())
                        .unwrap(),
                    alpn: vec![],
                    min_version: tls,
                    max_version: tls,
                    session_ticket_key: None,
                    client_auth: None,
                });
                drop(tls.accept(&socket, &socket).unwrap());
                let _ = socket.read(&mut [0; 1]);
            });
            let origin_worker = authorized.then(|| {
                let listener = origin.try_clone().unwrap();
                std::thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    socket.write_all(greeting).unwrap();
                    let mut request = vec![0; 33000];
                    socket.read_exact(&mut request).unwrap();
                    assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
                    socket.write_all(&request).unwrap();
                })
            });
            let socket = TcpStream::connect(proxy_addr).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut roots = RootStore::new();
            roots.add_der(test_tls::CERT.to_vec());
            let mut stream = open(
                socket,
                "localhost",
                &[],
                true,
                version,
                if authorized {
                    password.as_bytes()
                } else {
                    b"incorrect-password"
                },
                roots,
            )
            .unwrap();
            if !authorized {
                stream.write_all(b"unauthorized").unwrap();
                stream.shutdown(Shutdown::Write).unwrap();
                assert!(!matches!(stream.read(&mut [0; 1]), Ok(1)));
                origin.set_nonblocking(true).unwrap();
                assert_eq!(origin.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
                drop(stream);
                cover_worker.join().unwrap();
                continue;
            }
            let mut banner = vec![0; greeting.len()];
            if version == ShadowTlsVersion::V1 {
                stream.read_exact(&mut banner).unwrap();
            }
            let payload: Vec<_> = (0..33000).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            if version == ShadowTlsVersion::V2 {
                stream.read_exact(&mut banner).unwrap();
            }
            assert_eq!(&banner, greeting, "{version:?} {tls:?}");
            let mut echo = vec![0; payload.len()];
            stream.read_exact(&mut echo).unwrap();
            assert_eq!(echo, payload, "{version:?} {tls:?}");
            drop(stream);
            origin_worker.unwrap().join().unwrap();
            cover_worker.join().unwrap();
        }
    }
}
