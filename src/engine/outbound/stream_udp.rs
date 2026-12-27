//! One reader per client, destination and network generation for stream transports.
use super::udp_sessions::{SessionSink, UdpSessions};
use super::{TargetAddr, UdpReplySink};
use crate::common::socket::DialContext;
use crate::engine::error::{Error, Result};
use bytes::Bytes;
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub(super) const BUDGET: Duration = Duration::from_secs(30);

/// Length-only transports do not carry an address. For other transports the
/// decoder verifies the source against the association before returning it.
pub(super) struct Reply {
    pub source: Option<TargetAddr>,
    pub payload: Bytes,
}

pub(super) trait DatagramStream: Send + 'static {
    fn last_activity(&self) -> Instant;
    fn send(&mut self, data: &[u8], end: Instant) -> Result<()>;
    /// Make bounded progress and return at most one complete datagram.
    fn receive(&mut self, target: &TargetAddr, end: Instant) -> Result<Option<Reply>>;
}

pub(super) struct Sessions<T>(OnceLock<UdpSessions<Association<T>>>);

impl<T: DatagramStream> Sessions<T> {
    pub(super) fn new() -> Self {
        Self(OnceLock::new())
    }

    fn registry(&self) -> &UdpSessions<Association<T>> {
        self.0.get_or_init(UdpSessions::new)
    }

    #[cfg(test)]
    pub(super) fn live(&self) -> usize {
        self.0.get().map_or(0, UdpSessions::live)
    }

    pub(super) fn disconnect(&self) {
        if let Some(sessions) = self.0.get() {
            sessions.disconnect();
        }
    }

    pub(super) fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        end: Instant,
        open: impl FnOnce() -> Result<T>,
    ) -> Result<()> {
        let association =
            self.registry()
                .get_or_open(sink, target, "corduit-stream-udp", |sink| {
                    let session = Association {
                        sink,
                        target: target.clone(),
                        state: Mutex::new(State::New),
                        ready: Condvar::new(),
                    };
                    let context = DialContext::current();
                    Ok((session, move |session: Arc<Association<T>>| {
                        context.scope(|| session.read_replies(end));
                    }))
                })?;
        association.send(data, end, open)
    }

    pub(super) fn exchange(
        &self,
        target: &TargetAddr,
        packet: &[u8],
        end: Instant,
        response_budget: Duration,
        open: impl FnOnce() -> Result<T>,
    ) -> Result<Vec<u8>> {
        let owner = self.registry().lifetime();
        let network = crate::common::socket::transport::begin_dial();
        let connected = || {
            if owner.strong_count() == 0
                || network != courierust::courierust_net::outbound::generation()
            {
                return Err(Error::network("UDP stream disconnected"));
            }
            Ok(())
        };
        // A blocking caller has no durable identity. Its late replies must
        // never be transferred to the next caller targeting the same address.
        let mut tunnel = open()?;
        connected()?;
        tunnel.send(packet, end)?;
        let deadline = end.min(Instant::now() + response_budget);
        loop {
            let reply = tunnel.receive(target, deadline)?;
            connected()?;
            if let Some(reply) = reply {
                return Ok(reply.payload.into());
            }
        }
    }
}

pub(super) fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| Error::network("UDP stream deadline exceeded"))
}

enum State<T> {
    New,
    Open(T),
    Closed,
}

struct Association<T> {
    sink: SessionSink,
    target: TargetAddr,
    state: Mutex<State<T>>,
    ready: Condvar,
}

impl<T: DatagramStream> Association<T> {
    fn send(&self, packet: &[u8], end: Instant, open: impl FnOnce() -> Result<T>) -> Result<()> {
        let mut state = self
            .state
            .try_lock_until(end)
            .ok_or_else(|| Error::network("UDP stream write deadline exceeded"))?;
        // The first writer dials in its original DNS context outside the registry lock.
        if matches!(*state, State::New) {
            *state = State::Closed;
            self.ready.notify_one();
            if self.sink.active() {
                *state = State::Open(open()?);
            }
        }
        let State::Open(tunnel) = &mut *state else {
            return Err(Error::network("UDP stream closed"));
        };
        if !self.sink.active() || tunnel.last_activity().elapsed() >= self.sink.idle_timeout() {
            *state = State::Closed;
            return Err(Error::network("UDP association expired"));
        }
        let result = tunnel.send(packet, end);
        if result.is_err() {
            *state = State::Closed;
        }
        result
    }

    fn read_replies(&self, end: Instant) {
        let mut state = self.state.lock();
        while matches!(*state, State::New) {
            if self.ready.wait_until(&mut state, end).timed_out() && matches!(*state, State::New) {
                *state = State::Closed;
            }
        }
        while self.sink.active() {
            let State::Open(tunnel) = &mut *state else {
                return;
            };
            let reply = match tunnel.receive(
                &self.target,
                tunnel.last_activity() + self.sink.idle_timeout(),
            ) {
                Ok(reply) => reply,
                Err(e) => {
                    tracing::debug!("UDP stream to {} ended: {e}", self.target);
                    break;
                }
            };
            MutexGuard::unlock_fair(state);
            if let Some(reply) = reply
                && let Some(sink) = self.sink.upgrade()
            {
                let source = reply.source.as_ref().unwrap_or(&self.target);
                sink.deliver(sink.reply_source(&self.target, source), &reply.payload);
            }
            state = self.state.lock();
        }
        *state = State::Closed;
    }
}
