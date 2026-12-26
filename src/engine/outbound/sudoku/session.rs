//! A session has one downlink GET at a time. Each POST acknowledges an
//! ordered batch. Drain the GET concurrently while an upload waits for its ACK.
mod h2;
mod http;
mod pull;

use super::stream::invalid;
use super::*;
use crate::common::exec::BlockingWorkers;
use crate::engine::config::sudoku_options::{SessionMode, SessionOptions};
use courierust::courierust_crypto::base64;
use http::Client;
pub(super) use http::Pool;
use pull::{Downlink, Pull};
use std::{
    cell::Cell,
    sync::{
        LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};

const TIMEOUT: Duration = Duration::from_secs(20);
const STREAM_BATCH: usize = 256 << 10;
const POLL_BATCH: usize = 64 << 10;
const POLL_LINE: usize = 16 << 10;

#[derive(Clone, Copy)]
enum Post {
    Data(u64),
    Fin,
    Close,
}

enum Channel {
    Http1(Arc<Downlink>),
    Http2(Box<h2::Channel>),
}

fn dispatch(
    workers: &Arc<BlockingWorkers>,
    active: &'static AtomicUsize,
    limit: usize,
    work: impl FnOnce() + Send + 'static,
) -> io::Result<()> {
    struct Slot(&'static AtomicUsize);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }
    active
        .try_update(Ordering::Acquire, Ordering::Relaxed, |n| {
            (n < limit).then_some(n + 1)
        })
        .map_err(|_| io::Error::new(io::ErrorKind::ResourceBusy, "Sudoku HTTP workers busy"))?;
    let slot = Slot(active);
    let context = socket::DialContext::current();
    workers.dispatch(move || {
        let _slot = slot;
        context.scope(work);
    })
}

pub(super) fn open(
    proxy: &SudokuOutbound,
    settings: &SessionOptions,
    parent: &CancellationToken,
    target: Option<&TargetAddr>,
    end: Instant,
) -> Result<Tunnel> {
    let network = socket::transport::begin_dial();
    let start = |poll, deadline| -> Result<_> {
        // A failed stream pull closes only its own session. The fallback must
        // start with a live token while still respecting parent cancellation.
        let setup = Arc::new(CancellationToken::new());
        let network_hook = socket::transport::NETWORK_CHANGES.watch(setup.as_ref().clone());
        if network != courierust::courierust_net::outbound::generation() {
            return Err(io::Error::from(io::ErrorKind::NotConnected).into());
        }
        let weak = Arc::downgrade(&setup);
        let hook = parent.on_cancel_scoped(move || {
            if let Some(token) = weak.upgrade() {
                token.cancel();
            }
        });
        let (client, channel) = Client::authorize(proxy, settings, poll, &setup, deadline)?;
        let mut session = Session {
            client: Arc::new(client),
            cancel: setup.as_ref().clone(),
            _network_hook: network_hook,
            channel,
            eof: false,
            finished: false,
            seq: 1,
            encoded: String::new(),
            read_timeout: Cell::new(None),
            write_timeout: Cell::new(None),
        };
        match &mut session.channel {
            Channel::Http1(queue) => {
                let first = session.client.pull(&setup, deadline)?;
                queue.start(first, session.client.clone(), session.cancel.clone())?;
            }
            Channel::Http2(conn) => conn.start(&session.client, &setup, deadline)?,
        }
        Ok((session, setup, hook))
    };
    let (session, _setup, _hook) = match settings.mode {
        SessionMode::Stream => start(false, end)?,
        SessionMode::Poll => start(true, end)?,
        SessionMode::Auto => {
            let probe = end.min(Instant::now() + Duration::from_secs(3));
            match start(false, probe) {
                Ok(session) => session,
                Err(e @ Error::Tls { .. }) => return Err(e),
                Err(Error::Io(e)) if e.kind() == io::ErrorKind::ResourceBusy => {
                    return Err(e.into());
                }
                Err(_) => {
                    tcp::check_cancelled(parent)?;
                    start(true, end)?
                }
            }
        }
    };
    // Never retry a KIP command on another session. An acknowledged command
    // may already have opened a connection at the destination.
    proxy.handshake(Box::new(session), target, end)
}

struct Session {
    client: Arc<Client>,
    cancel: CancellationToken,
    _network_hook: Option<crate::common::cancel::CancelRegistration>,
    channel: Channel,
    eof: bool,
    finished: bool,
    seq: u64,
    encoded: String,
    read_timeout: Cell<Option<Duration>>,
    write_timeout: Cell<Option<Duration>>,
}

impl Session {
    fn write_end(&self) -> Instant {
        Instant::now() + self.write_timeout.get().unwrap_or(TIMEOUT).min(TIMEOUT)
    }
}

impl Read for Session {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let end = self
            .read_timeout
            .get()
            .and_then(|d| Instant::now().checked_add(d));
        if self.eof || dst.is_empty() {
            return Ok(0);
        }
        let n = match &mut self.channel {
            Channel::Http1(queue) => {
                self.client.check_network()?;
                let n = queue.read(dst, end, &self.cancel)?;
                self.client.check_network()?;
                n
            }
            Channel::Http2(conn) => conn.read(&self.client, dst, end, &self.cancel)?,
        };
        self.eof = n == 0;
        Ok(n)
    }
}

impl Write for Session {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.finished {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let end = self.write_end();
        let next = self.seq.checked_add(1).ok_or_else(invalid)?;
        let n = data.len().min(if self.client.poll {
            POLL_BATCH
        } else {
            STREAM_BATCH
        });
        let body = if self.client.poll {
            self.encoded.clear();
            self.encoded.reserve(n.div_ceil(3) * 4 + 16);
            for line in data[..n].chunks(POLL_LINE) {
                base64::encode_into(line, &mut self.encoded);
                self.encoded.push('\n');
            }
            self.encoded.as_bytes()
        } else {
            &data[..n]
        };
        self.client.post(
            Post::Data(self.seq),
            body,
            &self.cancel,
            end,
            self.channel.h2(),
        )?;
        self.seq = next;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Session {
    fn setup_cancellation(&self) -> Option<CancellationToken> {
        Some(self.cancel.clone())
    }

    fn finish_write(&mut self) -> io::Result<()> {
        if !self.finished {
            self.client.post(
                Post::Fin,
                &[],
                &self.cancel,
                self.write_end(),
                self.channel.h2(),
            )?;
            self.finished = true;
        }
        Ok(())
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how != Shutdown::Write {
            self.cancel.cancel();
        }
        Ok(())
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.client.peer)
    }
    fn set_read_timeout(&self, value: Option<Duration>) -> io::Result<()> {
        self.read_timeout.set(value);
        Ok(())
    }
    fn set_write_timeout(&self, value: Option<Duration>) -> io::Result<()> {
        self.write_timeout.set(value);
        Ok(())
    }
}

impl Channel {
    fn h2(&mut self) -> Option<&mut h2::Channel> {
        match self {
            Self::Http1(_) => None,
            Self::Http2(conn) => Some(conn),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel.cancel();
        if (!self.finished || !self.eof) && self.client.check_network().is_ok() {
            static WORKERS: LazyLock<Arc<BlockingWorkers>> =
                LazyLock::new(|| BlockingWorkers::new("corduit-sudoku-close", 2 << 20));
            static ACTIVE: AtomicUsize = AtomicUsize::new(0);
            let client = self.client.clone();
            let _ = dispatch(&WORKERS, &ACTIVE, 32, move || {
                let _ = client.post(
                    Post::Close,
                    &[],
                    &CancellationToken::new(),
                    Instant::now() + Duration::from_secs(2),
                    None,
                );
            });
        }
    }
}
