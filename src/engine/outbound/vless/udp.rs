use super::{Error, Result, TargetAddr, VlessCommand, VlessOutbound, VlessStream};
#[cfg(any(unix, windows))]
mod pool;
use crate::common::stream::SyncStream;
use crate::engine::outbound::UdpReplySink;
use crate::engine::outbound::udp_sessions::SessionSink;
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(90);
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Association {
    stream: Mutex<State>,
    sink: SessionSink,
    target: TargetAddr,
    #[cfg(any(unix, windows))]
    notification: pool::Notification,
}

struct State {
    io: VlessStream,
    last_active: Instant,
    closed: bool,
    send: Vec<u8>,
}

impl VlessOutbound {
    pub(super) fn submit_datagram(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        if !self.udp_enabled {
            return Err(Error::config("VLESS UDP is disabled"));
        }
        let size = u16::try_from(data.len())
            .map_err(|_| Error::protocol("VLESS datagram exceeds 65535 bytes"))?;
        let open = || {
            let transport = self.connect_transport(FRAME_TIMEOUT)?;
            #[cfg(any(unix, windows))]
            let source = transport
                .poll_source()
                .ok_or_else(|| Error::network("VLESS transport has no polling socket"))?;
            let io = self.handshake(transport, target, VlessCommand::Udp)?;
            #[cfg(any(unix, windows))]
            io.set_read_timeout(Some(Duration::from_millis(2)))?;
            #[cfg(not(any(unix, windows)))]
            io.set_read_timeout(Some(crate::common::stream::RELAY_READ_POLL))?;
            let state = State {
                io,
                last_active: Instant::now(),
                closed: false,
                send: Vec::new(),
            };
            let session = Association {
                stream: Mutex::new(state),
                sink: SessionSink::new(sink),
                target: target.clone(),
                #[cfg(any(unix, windows))]
                notification: pool::Notification::default(),
            };
            #[cfg(any(unix, windows))]
            return Ok((session, source));
            #[cfg(not(any(unix, windows)))]
            Ok((session, Association::receive))
        };
        #[cfg(any(unix, windows))]
        let session = self
            .sessions
            .get_or_schedule(sink, target, open, pool::schedule)?;
        #[cfg(not(any(unix, windows)))]
        let session = self
            .sessions
            .get_or_open(sink, target, "corduit-vless-udp", open)?;
        let mut state = session.stream.lock();
        if state.closed || !session.sink.active() {
            return Err(Error::network("VLESS UDP association closed"));
        }
        let State { io, send, .. } = &mut *state;
        send.clear();
        send.reserve_exact(data.len() + 2);
        send.extend_from_slice(&size.to_be_bytes());
        send.extend_from_slice(data);
        let result = io.write_all(send).and_then(|_| io.flush());
        state.closed = result.is_err();
        state.last_active = Instant::now();
        drop(state);
        // An HTTP/2 upload may already have consumed response frames while
        // waiting for credit, leaving no further socket readiness event.
        #[cfg(any(unix, windows))]
        session
            .notification
            .wake(result.is_err() || matches!(self.transport, super::Transport::Http2(_)));
        result.map_err(Into::into)
    }
}

struct Frame {
    bytes: Vec<u8>,
    pos: usize,
    started: Option<Instant>,
}

enum Progress {
    More,
    Pending,
    Closed,
}

impl Frame {
    fn new() -> Self {
        Self {
            bytes: vec![0; 2],
            pos: 0,
            started: None,
        }
    }

    fn step(
        &mut self,
        session: &Association,
        mut state: parking_lot::MutexGuard<'_, State>,
        readable: bool,
    ) -> Progress {
        if state.closed
            || !session.sink.active()
            || state.last_active.elapsed() >= IDLE
            || self.started.is_some_and(|t| t.elapsed() >= FRAME_TIMEOUT)
        {
            state.closed = true;
            return Progress::Closed;
        }
        if !readable {
            return Progress::Pending;
        }
        match state.io.read(&mut self.bytes[self.pos..]) {
            Ok(n) if n != 0 => self.pos += n,
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    || e.get_ref()
                        .is_some_and(|cause| cause.is::<crate::common::stream::ReadBudget>()) =>
            {
                return Progress::More;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                parking_lot::MutexGuard::unlock_fair(state);
                return Progress::Pending;
            }
            _ => {
                state.closed = true;
                return Progress::Closed;
            }
        }
        self.started.get_or_insert_with(Instant::now);
        if self.pos == 2 {
            let len = u16::from_be_bytes([self.bytes[0], self.bytes[1]]) as usize;
            self.bytes.resize(len + 2, 0);
        }
        if self.pos == self.bytes.len() {
            state.last_active = Instant::now();
            drop(state);
            let Some(sink) = session.sink.upgrade() else {
                return Progress::Closed;
            };
            sink.deliver(&session.target, &self.bytes[2..]);
            self.bytes.truncate(2);
            self.pos = 0;
            self.started = None;
        }
        Progress::More
    }
}

#[cfg(all(test, any(unix, windows)))]
#[test]
fn shared_reader_drains_bursts_and_releases_a_silent_association() {
    use crate::common::stream::PollSource;
    use crate::engine::outbound::udp_sessions::UdpSessions;
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TargetAddr::Ip(listener.local_addr().unwrap());
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();
    let source = PollSource(Arc::new(client.try_clone().unwrap()));
    let sessions = UdpSessions::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let sink = UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
    let association = Association {
        stream: Mutex::new(State {
            io: VlessStream::new(Box::new(client)),
            last_active: Instant::now(),
            closed: false,
            send: Vec::new(),
        }),
        sink: SessionSink::new(&sink),
        target: target.clone(),
        notification: pool::Notification::default(),
    };
    sessions
        .get_or_schedule(&sink, &target, || Ok((association, source)), pool::schedule)
        .unwrap();
    let mut burst = vec![0, 0, 0, 0];
    for id in 0..40 {
        burst.extend([0, 1, id]);
    }
    peer.write_all(&burst).unwrap();
    let limit = Duration::from_secs(3);
    assert!(rx.recv_timeout(limit).unwrap().is_empty());
    for id in 0..40 {
        assert_eq!(rx.recv_timeout(limit).unwrap(), [id]);
    }
    drop(sink);
    let start = Instant::now();
    while sessions.live() > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sessions.live(), 0);
}

#[cfg(not(any(unix, windows)))]
impl Association {
    fn receive(self: Arc<Self>) {
        let mut frame = Frame::new();
        while !matches!(
            frame.step(&self, self.stream.lock(), true),
            Progress::Closed
        ) {}
    }
}
