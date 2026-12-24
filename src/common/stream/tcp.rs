//! Duplex TCP for blocking callers and shared DIRECT workers. Only unsent
//! bytes pin a buffer across readiness waits.

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod budget;
mod pool;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod splice;
pub(crate) use pool::handoff_tcp;

use super::{
    CancellationToken, RELAY_WRITE_TIMEOUT, RelayAccounting, RelayBuffer, RelayBuffers, RelayStats,
    StreamHandle, relay_idle_error,
};
use crate::common::readiness::{self, Events};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

static TCP_BUFFERS: RelayBuffers = RelayBuffers::new(32 * 1024);
const BULK_SIZE: usize = 64 * 1024;
const BULK_LIMIT: usize = super::RELAY_CACHE_BYTES / BULK_SIZE;
static BULK_BUFFERS: RelayBuffers = RelayBuffers::new(BULK_SIZE);
const BURST: usize = 8;

/// Scratch state belongs to the polling loop, never to an idle connection.
#[derive(Default)]
struct Pump {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    splice: splice::Cache,
}

struct Pending {
    buf: RelayBuffer<'static>,
    offset: usize,
    end: usize,
    deadline: Instant,
}

#[derive(Default)]
struct Direction {
    pending: Option<Pending>,
    prefix: super::PrefixObserver,
    eof: bool,
    bulk: bool,
    transferred: u64,
}

impl Direction {
    fn interest(&self, reverse: &Self) -> Events {
        Events {
            read: !self.eof && self.pending.is_none(),
            write: reverse.pending.is_some(),
        }
    }

    fn pump(
        &mut self,
        mut src: &TcpStream,
        mut dst: &TcpStream,
        token: &CancellationToken,
        _pump: &mut Pump,
    ) -> io::Result<()> {
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if self.bulk
            && self.pending.is_none()
            && self.prefix.0.is_none()
            && _pump.splice.transfer(self, src, dst, token)?
        {
            return Ok(());
        }
        let mut scratch: Option<RelayBuffer<'static>> = None;
        // Cap the burst so other tunnels and the reverse direction get a turn.
        for _ in 0..BURST {
            if token.is_cancelled() {
                break;
            }
            if self.pending.is_none() {
                let mut buf = scratch.take().unwrap_or_else(|| {
                    // Backpressured downloads cannot grow the bulk pool.
                    if self.bulk
                        && let Some(buf) = BULK_BUFFERS.try_borrow(BULK_LIMIT)
                    {
                        return buf;
                    }
                    TCP_BUFFERS.borrow()
                });
                let end = match src.read(&mut buf.bytes) {
                    Ok(0) => {
                        self.eof = true;
                        return dst.shutdown_shared(Shutdown::Write);
                    }
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                };
                buf.dirty = buf.dirty.max(end);
                self.prefix.observe(&buf.bytes[..end]);
                // The common case needs neither a write deadline nor a retained buffer.
                let offset = match dst.write(&buf.bytes[..end]) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => {
                        self.transferred += n as u64;
                        if n == end {
                            self.bulk =
                                self.transferred >= 256 * 1024 && end >= TCP_BUFFERS.size / 2;
                            scratch = Some(buf);
                            continue;
                        }
                        n
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        0
                    }
                    Err(e) => return Err(e),
                };
                self.bulk = false;
                self.pending = Some(Pending {
                    buf,
                    offset,
                    end,
                    deadline: Instant::now() + RELAY_WRITE_TIMEOUT,
                });
                if offset == 0 {
                    break;
                }
                continue;
            }
            let pending = self.pending.as_mut().unwrap();
            match dst.write(&pending.buf.bytes[pending.offset..pending.end]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    pending.offset += n;
                    self.transferred += n as u64;
                    if pending.offset == pending.end {
                        scratch = self.pending.take().map(|p| p.buf);
                    } else {
                        pending.deadline = Instant::now() + RELAY_WRITE_TIMEOUT;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

pub(super) fn relay(
    sockets: [&TcpStream; 2],
    token: &CancellationToken,
    accounting: &RelayAccounting,
    idle_timeout: Duration,
    prefixes: [super::PrefixObserver; 2],
) -> io::Result<RelayStats> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run(sockets, token, accounting, idle_timeout, prefixes)
    }))
    .unwrap_or_else(|_| Err(io::Error::other("TCP relay panicked")));
    if result.is_err() {
        for socket in sockets {
            let _ = socket.shutdown_shared(Shutdown::Both);
        }
    }
    if token.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "relay cancelled",
        ));
    }
    result
}

fn run(
    sockets: [&TcpStream; 2],
    token: &CancellationToken,
    accounting: &RelayAccounting,
    idle_timeout: Duration,
    prefixes: [super::PrefixObserver; 2],
) -> io::Result<RelayStats> {
    for socket in sockets {
        socket.set_nonblocking(true)?;
    }
    let mut duplex = Duplex::new(idle_timeout);
    let mut pump = Pump::default();
    for (direction, prefix) in duplex.directions.iter_mut().zip(prefixes) {
        direction.prefix = prefix;
    }
    while !token.is_cancelled() {
        let timeout = duplex.deadline().saturating_duration_since(Instant::now());
        let ready = match readiness::wait(sockets, duplex.interests(), timeout) {
            Ok(ready) => ready,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if !duplex.advance(sockets, ready, token, accounting, &mut pump)? {
            break;
        }
    }
    Ok(RelayStats {
        up: duplex.directions[0].transferred,
        down: duplex.directions[1].transferred,
    })
}

struct Duplex {
    directions: [Direction; 2],
    idle: Instant,
    idle_timeout: Duration,
}

impl Duplex {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            directions: Default::default(),
            idle: Instant::now() + idle_timeout,
            idle_timeout,
        }
    }

    fn interests(&self) -> [Events; 2] {
        let [up, down] = &self.directions;
        [up.interest(down), down.interest(up)]
    }

    fn deadline(&self) -> Instant {
        self.directions
            .iter()
            .filter_map(|d| d.pending.as_ref().map(|p| p.deadline))
            .fold(self.idle, Instant::min)
    }

    fn advance(
        &mut self,
        sockets: [&TcpStream; 2],
        ready: [Events; 2],
        token: &CancellationToken,
        accounting: &RelayAccounting,
        pump: &mut Pump,
    ) -> io::Result<bool> {
        if token.is_cancelled() {
            return Ok(false);
        }
        let deadline = self.deadline();
        if Instant::now() >= deadline {
            return Err(if deadline == self.idle {
                relay_idle_error()
            } else {
                io::Error::new(io::ErrorKind::TimedOut, "relay write timeout")
            });
        }
        let interests = self.interests();
        for (i, direction) in self.directions.iter_mut().enumerate() {
            let other = 1 - i;
            if (interests[i].read && ready[i].read)
                || (interests[other].write && ready[other].write)
            {
                let before = direction.transferred;
                let result = direction.pump(sockets[i], sockets[other], token, pump);
                // Publish successful writes even if the last syscall in the burst failed.
                let written = direction.transferred - before;
                if written != 0 {
                    self.idle = Instant::now() + self.idle_timeout;
                    accounting.record(i == 0, written);
                }
                result?;
            }
        }
        Ok(!self.directions.iter().all(|d| d.eof))
    }
}
