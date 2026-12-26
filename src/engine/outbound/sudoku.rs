//! Native Sudoku v0.5 KIP client for TCP and UDP-over-TCP.
mod record;
mod session;
mod stream;
#[cfg(test)]
mod tests;
mod udp;

use super::{
    OutboundProxy, RelayEntry, StreamHandshake, TargetAddr, TcpDialer, UdpReplySink, stream_udp,
    tcp, udp_sessions,
};
use crate::common::{
    CancellationToken,
    http_probe::HttpProbe,
    shared_socket::SharedTcpStream,
    socket,
    stream::{
        BoxStream, SyncStream,
        handshake::{Handshake, interrupt_owned, left},
    },
};
use crate::crypto::{Digest, hash::Sha256, mac::Hmac, util::zeroize};
use crate::engine::{
    config::{
        OutboundConfig,
        sudoku_options::{HttpMask, Options},
    },
    error::{Error, Result},
    tls::{self, ClientConfig, TlsConnector},
};
use crate::protocol::{
    address::AddressRef,
    sudoku::{ClassicEncoder, Decoder, Layout, PackedEncoder, Table},
    ws::WebSocket,
};
use record::{Traffic, invalid, random};
use ring::{agreement, rand::SystemRandom};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr},
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub struct SudokuOutbound {
    tag: String,
    options: Arc<Options>,
    tls: Option<TlsConnector>,
    table: OnceLock<Arc<Table>>,
    sessions: stream_udp::Sessions<udp::Association>,
    idle: session::Pool,
}

impl SudokuOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let options = Arc::new(Options::parse(&config)?);
        let tls = options
            .mask
            .tls_name()
            .map(|name| {
                TlsConnector::new(ClientConfig {
                    server_name: Some(name.into()),
                    alpn: tls::default_alpn(!matches!(options.mask, HttpMask::Session(_))),
                    skip_cert_verify: false,
                    enable_sni: true,
                })
                .map_err(tls::handshake_error)
            })
            .transpose()?;
        Ok(Self {
            tag: config.tag,
            options,
            tls,
            table: OnceLock::new(),
            sessions: stream_udp::Sessions::new(),
            idle: session::Pool::default(),
        })
    }

    fn open(
        &self,
        cancel: &CancellationToken,
        target: Option<&TargetAddr>,
        end: Instant,
    ) -> Result<Tunnel> {
        tcp::check_cancelled(cancel)?;
        if let HttpMask::Session(settings) = &self.options.mask {
            let result = session::open(self, settings, cancel, target, end);
            tcp::check_cancelled(cancel)?;
            left(end)?;
            return result;
        }
        let socket = socket::connect_host(&self.options.host, self.options.port, left(end)?)?;
        let guard = interrupt_owned(socket, end, cancel)?;
        tcp::check_cancelled(cancel)?;
        let stream = self.establish(guard.socket.as_ref().clone(), target, end);
        tcp::check_cancelled(cancel)?;
        left(end)?;
        stream
    }

    fn establish(
        &self,
        socket: SharedTcpStream,
        target: Option<&TargetAddr>,
        end: Instant,
    ) -> Result<Tunnel> {
        if matches!(self.options.mask, HttpMask::Session(_)) {
            return Err(Error::config(
                "Sudoku HTTP sessions require an independent dialer",
            ));
        }
        let io = Self::transport(self.tls.as_ref(), &self.options.host, socket, end, false)?;
        self.handshake(io, target, end)
    }

    fn transport(
        tls: Option<&TlsConnector>,
        host: &str,
        socket: SharedTcpStream,
        end: Instant,
        allow_h2: bool,
    ) -> Result<BoxStream> {
        if let Some(tls) = tls {
            socket.set_read_timeout(Some(left(end)?))?;
            socket.set_write_timeout(Some(left(end)?))?;
            let (io, _) = tls
                .connect_shared(socket.socket(), host, &[])
                .map_err(tls::handshake_error)?;
            if io
                .negotiated_protocol()
                .is_some_and(|p| p != b"http/1.1" && !(allow_h2 && p == b"h2"))
            {
                return Err(Error::protocol("Unexpected Sudoku HTTP mask ALPN"));
            }
            Ok(io)
        } else {
            Ok(Box::new(socket))
        }
    }

    fn handshake(
        &self,
        mut io: BoxStream,
        target: Option<&TargetAddr>,
        end: Instant,
    ) -> Result<Tunnel> {
        let mut command = [0; 6 + 259];
        command[..6].copy_from_slice(b"kip\x12\0\0");
        let mut command_len = 6;
        if let Some(target) = target {
            if target.port() == 0
                || matches!(target,TargetAddr::Domain(host,_) if host.is_empty() || host.contains(char::is_control) || host.contains(char::is_whitespace))
            {
                return Err(Error::protocol("Invalid Sudoku target"));
            }
            let len = AddressRef::from(target)
                .write_to_slice(&mut command[6..])
                .map_err(|_| Error::protocol("Invalid Sudoku target"))?;
            command[3] = 0x10;
            command[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            command_len += len;
        }
        let cfg = &self.options;
        let index = if cfg.layouts.len() == 1 {
            0
        } else {
            ((u64::from(u32::from_le_bytes(random()?)) * cfg.layouts.len() as u64) >> 32) as usize
        };
        let layout = cfg.layouts[index];
        let table = || {
            self.table
                .get_or_init(|| Arc::new(Table::new(&cfg.seed)))
                .clone()
        };
        let rate = if cfg.min == cfg.max {
            0
        } else {
            u32::from_le_bytes(random()?)
        };
        let uplink = if cfg.packed_uplink {
            Uplink::Packed(
                PackedEncoder::new(layout.uplink, cfg.min, cfg.max, rate).ok_or_else(invalid)?,
            )
        } else {
            Uplink::Classic(
                ClassicEncoder::new(layout.uplink, cfg.min, cfg.max, rate).ok_or_else(invalid)?,
                table(),
            )
        };
        let salt = Sha256::digest(cfg.seed.as_bytes());
        match &cfg.mask {
            HttpMask::Raw | HttpMask::Session(_) => (),
            HttpMask::Legacy(prelude) => {
                io.set_write_timeout(Some(left(end)?))?;
                io.write_all(prelude)?;
            }
            HttpMask::StreamOne { request, .. } => {
                io = Box::new(stream::HttpStream::open(io, request, end)?);
            }
            HttpMask::WebSocket {
                authority, path, ..
            } => {
                let headers = std::collections::HashMap::from([
                    ("X-Sudoku-Tunnel".into(), "ws".into()),
                    (
                        "Authorization".into(),
                        ws_authorization(&cfg.seed, unix_seconds()?),
                    ),
                ]);
                io = Box::new(WebSocket::connect_with_timeout(
                    io,
                    authority,
                    path,
                    &headers,
                    left(end)?,
                )?);
            }
        }
        let mut stream = Tunnel {
            uplink,
            downlink: layout.downlink,
            io,
            downlink_table: cfg.pure.then(table),
            options: cfg.clone(),
            tx: Traffic::new(&salt, b"sudoku-psk-c2s", cfg.aes),
            rx: Traffic::new(&salt, b"sudoku-psk-s2c", cfg.aes),
            decoder: Decoder::default(),
            incoming: Vec::new(),
            start: 0,
            plain: 0..0,
            frame: Vec::new(),
            wire: Vec::new(),
            read_timeout: std::cell::Cell::new(None),
            deadline: Some(end),
            failed: false,
            finished: false,
        };
        let mut hello = [0u8; 78];
        hello[..6].copy_from_slice(b"kip\x01\0\x44");
        hello[6..14].copy_from_slice(&unix_seconds()?.to_be_bytes());
        hello[14..22].copy_from_slice(&cfg.user);
        hello[22..38].copy_from_slice(&random::<16>()?);
        let secret =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(|_| invalid())?;
        hello[38..70].copy_from_slice(secret.compute_public_key().map_err(|_| invalid())?.as_ref());
        let feature = if target.is_some() { 1u32 } else { 4u32 };
        hello[70..74].copy_from_slice(&feature.to_be_bytes());
        let len = if let Some(hint) = layout.hint {
            hello[5] += 4;
            hello[74..].copy_from_slice(&hint);
            78
        } else {
            74
        };
        stream.write_all(&hello[..len])?;
        stream.flush()?;
        let mut reply = [0u8; 58];
        stream.read_exact(&mut reply)?;
        if &reply[..6] != b"kip\x02\0\x34"
            || reply[6..22] != hello[22..38]
            || u32::from_be_bytes(reply[54..].try_into().unwrap()) & feature == 0
            || !stream.plain.is_empty()
        {
            return Err(invalid().into());
        }
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &reply[22..54]);
        let mut prk = [0; 32];
        agreement::agree_ephemeral(secret, &peer, |shared| {
            let mut extract = Hmac::<Sha256>::new(&salt);
            extract.update(shared);
            extract.update(&hello[22..38]);
            extract.finalize_into(&mut prk);
        })
        .map_err(|_| invalid())?;
        stream.tx = Traffic::new(&prk, b"sudoku-session-c2s", cfg.aes);
        stream.rx = Traffic::new(&prk, b"sudoku-session-s2c", cfg.aes);
        zeroize(&mut prk);
        stream.write_all(&command[..command_len])?;
        stream.flush()?;
        stream.deadline = None;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }
}

fn unix_seconds() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| invalid())
}

/// HTTPMask signs the path after removing the configured root. The upstream
/// accepts the header alone, so the bearer never needs to appear in a URL.
fn ws_authorization(seed: &str, now: u64) -> String {
    let mut digest = Sha256::new();
    digest.update(b"sudoku-httpmask-auth-v1:");
    digest.update(seed.as_bytes());
    let mut key = digest.finalize();
    let mut mac = Hmac::<Sha256>::new(&key);
    zeroize(&mut key);
    mac.update(b"ws\0GET\0/ws\0");
    let mut signed = [0u8; 40];
    signed[..8].copy_from_slice(&now.to_be_bytes());
    mac.update(&signed[..8]);
    mac.finalize_into(&mut signed[8..]);
    let token = courierust::courierust_crypto::base64::encode(&signed[..24]);
    zeroize(&mut signed);
    format!("Bearer {}", token.replace('+', "-").replace('/', "_"))
}

impl RelayEntry for SudokuOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        Ok(Box::new(self.open(cancel, Some(target), end)?))
    }
}

// The chain keeps its socket guard alive through every later handshake.
impl tcp::SocketHandshake for SudokuOutbound {
    fn handshake_socket(
        &self,
        socket: SharedTcpStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        Ok(Box::new(self.establish(socket, Some(target), end)?))
    }
}

impl StreamHandshake for SudokuOutbound {
    fn tunnel_over(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        if self.options.mask.requires_entry() {
            return Err(Error::config(
                "Sudoku outer TLS and HTTP sessions require the first relay position",
            ));
        }
        Ok(Box::new(self.handshake(stream, Some(target), end)?))
    }
}

impl OutboundProxy for SudokuOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(if matches!(self.options.mask, HttpMask::Session(_)) {
            super::TcpHop::Entry(self)
        } else if self.tls.is_some() {
            super::TcpHop::SudokuTls(self)
        } else {
            super::TcpHop::Stream(self)
        })
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.options.host.clone(), self.options.port))
    }
    fn connect(&self) -> Result<()> {
        socket::connect_host(&self.options.host, self.options.port, stream_udp::BUDGET)?;
        Ok(())
    }
    fn disconnect(&self) -> Result<()> {
        self.sessions.disconnect();
        self.idle.clear();
        Ok(())
    }
    fn supports_udp(&self) -> bool {
        self.options.udp
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        udp_sessions::validate(target, data.len())?;
        let end = Instant::now() + stream_udp::BUDGET;
        self.sessions
            .exchange(target, data, end, Duration::from_secs(10), || {
                udp::Association::open(self, target, end)
            })
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        udp_sessions::validate(target, data.len())?;
        let end = Instant::now() + stream_udp::BUDGET;
        self.sessions.submit(target, data, sink, end, || {
            udp::Association::open(self, target, end)
        })
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(url, timeout)?;
        let stream = self.dial_entry(
            &CancellationToken::new(),
            &TargetAddr::from(&probe),
            Instant::now() + probe.remaining()?,
        )?;
        probe.finish_stream(stream)
    }
}

enum Uplink {
    Classic(ClassicEncoder, Arc<Table>),
    Packed(PackedEncoder),
}

impl Uplink {
    fn encode<'a>(&self, frame: &[u8], wire: &'a mut Vec<u8>) -> io::Result<&'a [u8]> {
        let cap = match self {
            Self::Classic(encoder, _) => encoder.capacity(frame.len()),
            Self::Packed(encoder) => encoder.capacity(frame.len()),
        }
        .ok_or_else(invalid)?;
        if wire.len() < cap {
            wire.resize(cap, 0);
        }
        let seed = u64::from_le_bytes(random()?);
        let n = match self {
            Self::Classic(encoder, table) => encoder.encode_into(table, frame, seed, wire),
            Self::Packed(encoder) => encoder.encode_into(frame, seed, wire),
        }
        .ok_or_else(invalid)?;
        Ok(&wire[..n])
    }
}

struct Tunnel {
    uplink: Uplink,
    downlink: Layout,
    io: BoxStream,
    downlink_table: Option<Arc<Table>>,
    options: Arc<Options>,
    tx: Traffic,
    rx: Traffic,
    decoder: Decoder,
    incoming: Vec<u8>,
    start: usize,
    /// Unread plaintext authenticated in place within `incoming`.
    plain: std::ops::Range<usize>,
    frame: Vec<u8>,
    wire: Vec<u8>,
    read_timeout: std::cell::Cell<Option<Duration>>,
    deadline: Option<Instant>,
    failed: bool,
    finished: bool,
}

impl Tunnel {
    fn read_record(&mut self) -> io::Result<bool> {
        let end = self.deadline.or_else(|| {
            self.read_timeout
                .get()
                .and_then(|d| Instant::now().checked_add(d))
        });
        loop {
            let available = &mut self.incoming[self.start..];
            if available.len() >= 2 {
                let size = u16::from_be_bytes([available[0], available[1]]) as usize;
                if size <= 28 {
                    return Err(invalid());
                }
                if available.len() >= size + 2 {
                    let len = self.rx.open(&mut available[2..size + 2])?.len();
                    let payload = self.start + 14;
                    self.plain = payload..payload + len;
                    self.start += size + 2;
                    return Ok(true);
                }
            }
            if self.start != 0 {
                self.incoming.drain(..self.start);
                self.start = 0;
            }
            if let Some(end) = end {
                self.io.set_read_timeout(Some(left(end)?))?;
            }
            let mut bytes = [0; 8192];
            let n = self.io.read(&mut bytes)?;
            if n == 0 {
                if self.incoming.is_empty() && !self.decoder.incomplete() {
                    return Ok(false);
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.decoder
                .decode(
                    self.downlink,
                    self.downlink_table.as_deref(),
                    &bytes[..n],
                    &mut self.incoming,
                )
                .map_err(|_| invalid())?;
        }
    }

    /// Include a UoT address exactly once without joining the datagram into a
    /// second contiguous buffer. Return only the number of payload bytes sent.
    fn write_record(
        &mut self,
        prefix: &[u8],
        data: &[u8],
        end: Option<Instant>,
    ) -> io::Result<usize> {
        if self.failed || self.finished {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let room = record::MAX_WRITE
            .checked_sub(prefix.len())
            .ok_or_else(invalid)?;
        let n = data.len().min(room);
        self.send(prefix, &data[..n], end)
            .inspect_err(|_| self.fail())?;
        Ok(n)
    }

    fn send(&mut self, prefix: &[u8], data: &[u8], end: Option<Instant>) -> io::Result<()> {
        self.tx.seal(prefix, data, &mut self.frame)?;
        let wire = self.uplink.encode(&self.frame, &mut self.wire)?;
        if let Some(end) = end {
            // A single record can span several HTTPMask uploads. Re-arm
            // every partial write from the original operation deadline.
            Handshake {
                io: &mut *self.io,
                end,
            }
            .write_all(wire)
        } else {
            self.io.write_all(wire)
        }
    }

    fn fail(&mut self) {
        self.failed = true;
        let _ = self.io.shutdown(Shutdown::Both);
    }
}

impl io::BufRead for Tunnel {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.plain.is_empty() {
            match self.read_record() {
                Ok(false) => return Ok(&[]),
                Ok(true) => (),
                Err(e) => {
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) {
                        self.fail();
                    }
                    return Err(e);
                }
            }
        }
        Ok(&self.incoming[self.plain.clone()])
    }

    fn consume(&mut self, amt: usize) {
        assert!(amt <= self.plain.len());
        self.plain.start += amt;
    }
}

impl Read for Tunnel {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        use io::BufRead;
        if dst.is_empty() {
            return Ok(0);
        }
        let data = self.fill_buf()?;
        let n = dst.len().min(data.len());
        dst[..n].copy_from_slice(&data[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl Write for Tunnel {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.write_record(&[], data, self.deadline)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.io.flush().inspect_err(|_| self.fail())
    }
}

impl SyncStream for Tunnel {
    fn setup_cancellation(&self) -> Option<CancellationToken> {
        self.io.setup_cancellation()
    }

    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.io.poll_source()
    }

    fn finish_write(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !self.finished {
            self.io.finish_write().inspect_err(|_| self.fail())?;
            self.finished = true;
        }
        Ok(())
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.io.shutdown(how)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.io.peer_addr()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.io.set_read_timeout(timeout)?;
        self.read_timeout.set(timeout);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.io.set_write_timeout(timeout)
    }
}
