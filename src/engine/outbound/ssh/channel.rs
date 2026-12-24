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
    receiving: bool,
    sent_eof: bool,
    got_eof: bool,
    closed: bool,
    failed: bool,
    read_timeout: Duration,
    write_timeout: Duration,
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
        mut transport: Transport,
        target: &TargetAddr,
        end: Instant,
        probe: Option<Instant>,
    ) -> io::Result<Self> {
        let origin = socket.local_addr()?;
        let mut request = vec![90];
        string(&mut request, b"direct-tcpip");
        uint(&mut request, 0);
        uint(&mut request, WINDOW);
        uint(&mut request, MAX_DATA);
        string(&mut request, target.host().as_bytes());
        uint(&mut request, target.port().into());
        string(&mut request, origin.ip().to_string().as_bytes());
        uint(&mut request, origin.port().into());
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
                    format!("SSH direct-tcpip refused (reason {reason})"),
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
            let state = State {
                transport,
                peer,
                send_window,
                send_limit,
                remaining: WINDOW,
                consumed: 0,
                pending: VecDeque::new(),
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
        if let Err(e) = state.process(&mut io, &packet) {
            self.abort(state);
            return Err(e);
        }
        Ok(())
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
            _ => return Err(invalid("Unexpected SSH direct-tcpip message")),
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
                state.consumed += n as u32;
                // Replenish only bytes handed to the application. A blocked
                // writer pumping DATA therefore buffers at most one window.
                if state.consumed >= WINDOW / 2 && !state.got_eof {
                    let mut adjust = addressed(93, state.peer);
                    uint(&mut adjust, state.consumed);
                    let send_end = self.deadline(state.write_timeout);
                    self.send(&mut state, send_end, &adjust)?;
                    state.remaining += state.consumed;
                    state.consumed = 0;
                }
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
