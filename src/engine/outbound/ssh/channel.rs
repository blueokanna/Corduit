//! RFC 4254 §5 and §7.2. One channel per transport, with local channel ID 0.
use super::kex::Transport;
use super::packet::{Fields, Sender, invalid, string, uint};
use super::{HANDSHAKE, TargetAddr, Timed};
use crate::common::stream::handshake::left;
use crate::common::stream::{RELAY_WRITE_TIMEOUT, SharedStream, StreamHandle, SyncStream};
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WINDOW: u32 = 512 * 1024;
const MAX_DATA: u32 = 32 * 1024;
const KEY_LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Clone)]
pub(super) struct Channel(Arc<Inner>);

struct Inner {
    socket: Arc<TcpStream>,
    state: Mutex<State>,
    changed: Condvar,
    probe: Option<Instant>,
}

struct State {
    transport: Transport,
    peer: u32,
    send_window: u32,
    send_limit: u32,
    remaining: u32,
    consumed: u32,
    pending: VecDeque<u8>,
    #[cfg(feature = "ip-tunnel")]
    datagrams: Option<VecDeque<Vec<u8>>>,
    receiving: bool,
    sent_eof: bool,
    got_eof: bool,
    closed: bool,
    failed: bool,
    read_timeout: Duration,
    write_timeout: Duration,
}

enum Endpoint<'a> {
    Direct(&'a TargetAddr),
    #[cfg(feature = "ip-tunnel")]
    Tunnel {
        unit: u32,
        mtu: usize,
    },
}

fn addressed(kind: u8, id: u32) -> Vec<u8> {
    let mut packet = vec![kind];
    uint(&mut packet, id);
    packet
}

fn recipient(fields: &mut Fields<'_>) -> io::Result<()> {
    if fields.uint()? != 0 {
        return Err(invalid("Unknown SSH channel"));
    }
    Ok(())
}

// OpenSSH can announce additional host keys just after login. Nothing the
// server requests here can change the configured pin or open a reverse tunnel.
fn connection_request(tx: &mut Sender, io: &mut impl Write, packet: &[u8]) -> io::Result<bool> {
    let mut f = Fields(&packet[1..]);
    match packet[0] {
        80 => {
            f.string()?;
            if f.byte()? != 0 {
                tx.send(io, &[82])?;
            }
        }
        90 => {
            f.string()?;
            let mut reject = addressed(92, f.uint()?);
            uint(&mut reject, 1);
            string(&mut reject, b"Unsupported channel");
            string(&mut reject, b"");
            tx.send(io, &reject)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

impl Channel {
    pub fn open(
        socket: Arc<TcpStream>,
        transport: Transport,
        target: &TargetAddr,
        end: Instant,
        probe: Option<Instant>,
    ) -> io::Result<Self> {
        Self::open_endpoint(socket, transport, Endpoint::Direct(target), end, probe)
    }

    #[cfg(feature = "ip-tunnel")]
    pub(super) fn open_tunnel(
        socket: Arc<TcpStream>,
        transport: Transport,
        unit: u32,
        mtu: usize,
        end: Instant,
    ) -> io::Result<Self> {
        Self::open_endpoint(socket, transport, Endpoint::Tunnel { unit, mtu }, end, None)
    }

    fn open_endpoint(
        socket: Arc<TcpStream>,
        mut transport: Transport,
        endpoint: Endpoint<'_>,
        end: Instant,
        probe: Option<Instant>,
    ) -> io::Result<Self> {
        let name: &[u8] = match endpoint {
            Endpoint::Direct(_) => b"direct-tcpip",
            #[cfg(feature = "ip-tunnel")]
            Endpoint::Tunnel { .. } => b"tun@openssh.com",
        };
        let mut request = vec![90];
        string(&mut request, name);
        uint(&mut request, 0);
        uint(&mut request, WINDOW);
        uint(&mut request, MAX_DATA);
        match endpoint {
            Endpoint::Direct(target) => {
                let origin = socket.local_addr()?;
                string(&mut request, target.host().as_bytes());
                uint(&mut request, target.port().into());
                string(&mut request, origin.ip().to_string().as_bytes());
                uint(&mut request, origin.port().into());
            }
            #[cfg(feature = "ip-tunnel")]
            Endpoint::Tunnel { unit, .. } => {
                uint(&mut request, 1); // point-to-point IP
                uint(&mut request, unit);
            }
        }
        let mut io = Timed {
            socket: &socket,
            end,
        };
        transport.tx.send(&mut io, &request)?;
        for _ in 0..64 {
            let packet = transport.next(&mut io)?;
            if connection_request(&mut transport.tx, &mut io, &packet)? {
                continue;
            }
            let mut fields = Fields(&packet[1..]);
            recipient(&mut fields)?;
            if packet[0] == 92 {
                let reason = fields.uint()?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!(
                        "SSH {} refused (reason {reason})",
                        String::from_utf8_lossy(name)
                    ),
                ));
            }
            if packet[0] != 91 {
                return Err(invalid("Expected SSH channel confirmation"));
            }
            let peer = fields.uint()?;
            let send_window = fields.uint()?;
            let send_limit = fields.uint()?.min(MAX_DATA);
            fields.end()?;
            if send_limit == 0 {
                return Err(invalid("Zero SSH channel packet size"));
            }
            #[cfg(feature = "ip-tunnel")]
            if let Endpoint::Tunnel { mtu, .. } = endpoint
                && (send_limit as usize) < mtu + 8
            {
                return Err(invalid(
                    "Configured SSH tunnel MTU exceeds peer packet limit",
                ));
            }
            let state = State {
                transport,
                peer,
                send_window,
                send_limit,
                remaining: WINDOW,
                consumed: 0,
                pending: VecDeque::new(),
                #[cfg(feature = "ip-tunnel")]
                datagrams: matches!(endpoint, Endpoint::Tunnel { .. }).then(VecDeque::new),
                receiving: false,
                sent_eof: false,
                got_eof: false,
                closed: false,
                failed: false,
                read_timeout: KEY_LIFETIME,
                write_timeout: RELAY_WRITE_TIMEOUT,
            };
            return Ok(Self(Arc::new(Inner {
                socket,
                state: Mutex::new(state),
                changed: Condvar::new(),
                probe,
            })));
        }
        Err(invalid("Excessive SSH channel setup messages"))
    }

    fn deadline(&self, timeout: Duration) -> Instant {
        let end = Instant::now() + timeout.min(KEY_LIFETIME);
        self.0.probe.map_or(end, |probe| end.min(probe))
    }

    fn check(&self, state: &mut State) -> io::Result<()> {
        if state.failed {
            return Err(invalid("SSH channel failed"));
        }
        if state.transport.renewed.elapsed() >= KEY_LIFETIME {
            self.abort(state);
            return Err(invalid("SSH traffic key expired"));
        }
        Ok(())
    }

    fn abort(&self, state: &mut State) {
        state.failed = true;
        self.0.changed.notify_all();
        let _ = self.0.socket.shutdown_shared(Shutdown::Both);
    }

    fn send(&self, state: &mut State, end: Instant, packet: &[u8]) -> io::Result<()> {
        let mut io = Timed {
            socket: &self.0.socket,
            end,
        };
        // A short packet write cannot be retried with a new nonce.
        state
            .transport
            .tx
            .send(&mut io, packet)
            .inspect_err(|_| self.abort(state))
    }

    // Either direction can drive the receiver, including a write-only caller
    // waiting for credit. Release the state while blocked on the TCP read so
    // a simultaneous upload or consumption of buffered downloads can proceed.
    fn pump(&self, state: &mut MutexGuard<'_, State>, end: Instant) -> io::Result<()> {
        let end = end.min(state.transport.renewed + KEY_LIFETIME);
        left(end)?;
        if state.receiving {
            self.0.changed.wait_until(state, end);
            return Ok(());
        }
        state.receiving = true;
        let mut rx = std::mem::take(&mut state.transport.rx);
        let mut io = Timed {
            socket: &self.0.socket,
            end,
        };
        let packet = MutexGuard::unlocked(state, || rx.receive(&mut io));
        state.transport.rx = rx;
        state.receiving = false;
        self.0.changed.notify_all();
        let packet = match packet {
            Ok(packet) => packet,
            Err(e) => {
                if !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) {
                    self.abort(state);
                }
                return Err(e);
            }
        };
        self.check(state)?;
        io.end = io.end.min(self.deadline(state.write_timeout));
        #[cfg(feature = "ip-tunnel")]
        if packet[0] == 20 && state.datagrams.is_some() {
            io.end = Instant::now() + HANDSHAKE;
        }
        if let Err(e) = state.process(&mut io, &packet) {
            self.abort(state);
            return Err(e);
        }
        Ok(())
    }

    fn consume(&self, state: &mut State, size: usize) -> io::Result<()> {
        state.consumed += size as u32;
        if state.consumed >= WINDOW / 2 && !state.got_eof {
            let mut adjust = addressed(93, state.peer);
            uint(&mut adjust, state.consumed);
            self.send(state, self.deadline(state.write_timeout), &adjust)?;
            state.remaining += state.consumed;
            state.consumed = 0;
        }
        Ok(())
    }

    #[cfg(all(feature = "ip-tunnel", any(unix, windows)))]
    pub(super) fn poll_source(&self) -> crate::common::stream::PollSource {
        crate::common::stream::PollSource(self.0.socket.clone())
    }

    #[cfg(feature = "ip-tunnel")]
    pub(super) fn receive_tunnel(&self, timeout: Duration) -> io::Result<()> {
        let mut state = self.0.state.lock();
        self.check(&mut state)?;
        if state.got_eof {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.pump(&mut state, Instant::now() + timeout)
    }

    #[cfg(feature = "ip-tunnel")]
    pub(super) fn drain_tunnel(&self, output: &mut Vec<Vec<u8>>, max: usize) -> io::Result<()> {
        let mut state = self.0.state.lock();
        let queue = state.datagrams.as_mut().expect("tunnel channel");
        let from = output.len();
        output.extend(queue.drain(..queue.len().min(max)));
        self.consume(&mut state, output[from..].iter().map(Vec::len).sum())?;
        if state.got_eof && output.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    #[cfg(feature = "ip-tunnel")]
    pub(super) fn try_send_tunnel(&self, family: u32, packet: &[u8]) -> io::Result<bool> {
        let mut state = self.0.state.lock();
        let size = packet.len() as u32 + 4;
        // OpenSSH charges the string header on its receive side.
        let credit = size + 4;
        if credit > state.send_limit {
            return Err(invalid("IP datagram exceeds SSH channel packet limit"));
        }
        self.check(&mut state)?;
        if state.got_eof || state.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if state.send_window < credit {
            return Ok(false);
        }
        let mut data = addressed(94, state.peer);
        data.reserve(credit as usize);
        uint(&mut data, size);
        uint(&mut data, family);
        data.extend_from_slice(packet);
        let end = self.deadline(state.write_timeout);
        self.send(&mut state, end, &data)?;
        state.send_window -= credit;
        Ok(true)
    }
}

impl State {
    fn process(&mut self, io: &mut Timed<'_>, packet: &[u8]) -> io::Result<()> {
        if connection_request(&mut self.transport.tx, io, packet)? {
            return Ok(());
        }
        match packet[0] {
            1 => return Err(invalid("SSH server disconnected")),
            2 | 4 => return Ok(()),
            20 => {
                io.end = io.end.min(Instant::now() + HANDSHAKE);
                return self.transport.rekey(io, packet);
            }
            _ => (),
        }
        let mut fields = Fields(&packet[1..]);
        recipient(&mut fields)?;
        match packet[0] {
            93 => {
                self.send_window = self
                    .send_window
                    .checked_add(fields.uint()?)
                    .ok_or_else(|| invalid("SSH send window overflow"))?;
            }
            94 => {
                let data = fields.string()?;
                if self.got_eof || data.len() > MAX_DATA.min(self.remaining) as usize {
                    return Err(invalid("SSH channel data outside receive window"));
                }
                self.remaining -= data.len() as u32;
                #[cfg(feature = "ip-tunnel")]
                if let Some(queue) = &mut self.datagrams {
                    if data.len() < 4 {
                        return Err(invalid("Truncated SSH tunnel datagram"));
                    }
                    queue.push_back(data.to_vec());
                    return fields.end();
                }
                self.pending.extend(data);
            }
            96 | 97 => {
                self.got_eof = true;
                if !self.closed && (packet[0] == 97 || self.sent_eof) {
                    self.transport.tx.send(io, &addressed(97, self.peer))?;
                    self.closed = true;
                }
            }
            98 => {
                fields.string()?;
                if fields.byte()? != 0 {
                    self.transport.tx.send(io, &addressed(100, self.peer))?;
                }
                return Ok(());
            }
            _ => return Err(invalid("Unexpected SSH channel message")),
        }
        fields.end()
    }
}

impl StreamHandle for Channel {
    fn read_shared(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut state = self.0.state.lock();
        let end = self.deadline(state.read_timeout);
        loop {
            self.check(&mut state)?;
            if !state.pending.is_empty() {
                let n = buf.len().min(state.pending.len());
                // Replenish only bytes handed to the application. A blocked
                // writer pumping DATA therefore buffers at most one window.
                self.consume(&mut state, n)?;
                state.pending.read_exact(&mut buf[..n])?;
                return Ok(n);
            }
            if state.got_eof {
                return Ok(0);
            }
            self.pump(&mut state, end)?;
        }
    }

    fn write_shared(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut state = self.0.state.lock();
        let end = self.deadline(state.write_timeout);
        loop {
            self.check(&mut state)?;
            if state.sent_eof || state.closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if state.send_window != 0 {
                let n = buf
                    .len()
                    .min(state.send_window.min(state.send_limit) as usize);
                let mut data = addressed(94, state.peer);
                string(&mut data, &buf[..n]);
                self.send(&mut state, end, &data)?;
                state.send_window -= n as u32;
                return Ok(n);
            }
            self.pump(&mut state, end)?;
        }
    }

    fn shutdown_shared(&self, how: Shutdown) -> io::Result<()> {
        if how != Shutdown::Write {
            return self.0.socket.shutdown_shared(how);
        }
        let mut state = self.0.state.lock();
        self.check(&mut state)?;
        if !state.sent_eof && !state.closed {
            let peer = state.peer;
            let end = self.deadline(state.write_timeout);
            self.send(&mut state, end, &addressed(96, peer))?;
            state.sent_eof = true;
            if state.got_eof {
                self.send(&mut state, end, &addressed(97, peer))?;
                state.closed = true;
            }
            self.0.changed.notify_all();
        }
        Ok(())
    }
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_shared(buf)
    }
}

impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_shared(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Channel {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown_shared(how)
    }
    fn enable_tcp_keepalive(&self) {
        self.0.socket.enable_tcp_keepalive();
    }
    fn shared_handle(&self) -> Option<SharedStream> {
        Some(SharedStream::new(self.clone()))
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.state.lock().read_timeout = timeout.unwrap_or(KEY_LIFETIME);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.state.lock().write_timeout = timeout.unwrap_or(RELAY_WRITE_TIMEOUT);
        Ok(())
    }
}
