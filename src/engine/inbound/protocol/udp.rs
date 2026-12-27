//! One worker submits datagrams in order. The connection thread alone owns
//! the stream, including when a late reply arrives in the middle of a request frame.
use super::{Session, wire};
use crate::common::CancellationToken;
use crate::common::listener::Slot;
use crate::common::stream::BoxStream;
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{ReplyAddress, TargetAddr, UdpReplySink};
use crate::engine::routing::{DatagramProtocols, Network};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(any(unix, windows))]
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::mpsc::{self, Receiver, TrySendError};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const PARTIAL: Duration = Duration::from_secs(30);
const QUEUE: usize = 32;
const MAX_TARGETS: usize = 64;

struct Datagram {
    sequence: u64,
    channel: Weak<()>,
    sink: Weak<UdpReplySink>,
    target: TargetAddr,
    payload: Vec<u8>,
}

struct Reply {
    channel: Weak<()>,
    frame: Vec<u8>,
    len: usize,
}

struct Channel {
    sequence: u64,
    lifetime: Arc<()>,
    sink: Arc<UdpReplySink>,
}

impl Channel {
    fn new(
        id: u16,
        sequence: u64,
        framing: wire::Framing,
        tracked: &TrackedConnection,
        tx: mpsc::SyncSender<Reply>,
        wake: Arc<Wake>,
    ) -> Self {
        let stop = tracked.cancellation_token();
        // A blocking submit can hold the sink past END. Only the connection
        // owns the lifetime token, even when the peer reuses the same ID.
        let lifetime = Arc::new(());
        let channel = Arc::downgrade(&lifetime);
        let sink = UdpReplySink::with_source_preference(
            tracked.tracker(),
            match framing {
                wire::Framing::Snell | wire::Framing::SnellV6 => ReplyAddress::RequireIp,
                wire::Framing::Uot | wire::Framing::Xudp { .. } | wire::Framing::Trojan => {
                    ReplyAddress::PreferIp
                }
                _ => ReplyAddress::Original,
            },
            move |source, data| {
                if !stop.is_cancelled()
                    && channel.strong_count() != 0
                    && let Some(frame) = framing.reply(id, source, data)
                    && tx
                        .try_send(Reply {
                            channel: channel.clone(),
                            frame,
                            len: data.len(),
                        })
                        .is_ok()
                {
                    wake.notify();
                }
            },
        );
        Self {
            sequence,
            lifetime,
            sink,
        }
    }
}

pub(super) struct Binding {
    pub framing: wire::Framing,
    pub target: TargetAddr,
    pub outbound: Option<String>,
}

pub(super) fn relay(
    stream: BoxStream,
    raw: Arc<TcpStream>,
    slot: Slot,
    session: Session,
    tracked: Arc<TrackedConnection>,
    binding: Binding,
) -> Result<()> {
    let cancel = tracked.cancellation_token();
    let idle_timeout = tracked.tracker().udp_idle_timeout();
    let (tx, replies) = mpsc::sync_channel(QUEUE);
    let (jobs, rx) = mpsc::sync_channel(QUEUE);
    let Binding {
        framing,
        target,
        outbound,
    } = binding;
    let mut decoder = framing.decoder(target);
    let mut channels = HashMap::new();
    let mut sequence = 0_u64;
    let wake = Arc::new(Wake::new()?);
    let mut client = Client {
        stream,
        raw,
        wake,
        replies,
        tracked: tracked.clone(),
        cancel,
        active: Instant::now(),
        idle_timeout,
        started: None,
    };
    // A short timeout drains plaintext already buffered inside the stream before polling.
    client
        .stream
        .set_read_timeout(Some(Duration::from_millis(2)))?;
    client.stream.set_write_timeout(Some(PARTIAL))?;
    std::thread::Builder::new()
        .name("corduit-stream-udp".into())
        .stack_size(crate::common::stream::RELAY_THREAD_STACK)
        .spawn(move || {
            // Keep admission charged until even a blocking one-shot submit has returned.
            let _slot = slot;
            submit(rx, session, tracked, outbound, idle_timeout);
        })?;
    loop {
        let frame = decoder.receive(&mut client)?;
        client.started = None;
        // Control frames clear the partial read budget without extending idle time.
        let (id, (target, payload)) = match frame {
            wire::Incoming::Datagram(id, packet) => (id, packet),
            wire::Incoming::Control => continue,
            wire::Incoming::End(id) => {
                channels.remove(&id);
                continue;
            }
        };
        client.active = Instant::now();
        let channel = channels.entry(id).or_insert_with(|| {
            // Reopening a wire ID after END must not inherit a pending
            // ClientHello or the previous channel's destination.
            sequence = sequence.wrapping_add(1);
            Channel::new(
                id,
                sequence,
                framing,
                &client.tracked,
                tx.clone(),
                client.wake.clone(),
            )
        });
        let packet = Datagram {
            sequence: channel.sequence,
            channel: Arc::downgrade(&channel.lifetime),
            sink: Arc::downgrade(&channel.sink),
            target,
            payload,
        };
        match jobs.try_send(packet) {
            Ok(()) | Err(TrySendError::Full(_)) => (),
            Err(TrySendError::Disconnected(_)) => return Err(Error::network("UDP worker ended")),
        }
    }
}

fn submit(
    jobs: Receiver<Datagram>,
    session: Session,
    tracked: Arc<TrackedConnection>,
    fixed: Option<String>,
    idle_timeout: Duration,
) {
    let cancel = tracked.cancellation_token();
    let mut targets = HashMap::<(u64, TargetAddr), (Weak<()>, Instant)>::new();
    let mut protocols = DatagramProtocols::with_idle_timeout(idle_timeout);
    for Datagram {
        sequence,
        channel,
        sink,
        target,
        payload,
    } in jobs
    {
        if cancel.is_cancelled() {
            break;
        }
        if channel.strong_count() == 0 {
            continue;
        }
        let Some(sink) = sink.upgrade() else {
            continue;
        };
        let mut protocol = Default::default();
        let tag = match &fixed {
            Some(tag) if !session.router.inspects_datagrams() => tag.clone(),
            _ => {
                let key = (sequence, target.clone());
                if targets.len() >= MAX_TARGETS && !targets.contains_key(&key) {
                    targets.retain(|_, (owner, active)| {
                        owner.strong_count() != 0 && active.elapsed() < idle_timeout
                    });
                    if targets.len() >= MAX_TARGETS {
                        continue;
                    }
                }
                protocol = protocols.inspect_from(
                    &session.router,
                    &key,
                    &target,
                    &payload,
                    session.peer.ip(),
                    None,
                );
                targets.insert(key, (channel.clone(), Instant::now()));
                if protocol.deferred() {
                    continue;
                }
                session
                    .route_for_delivery(
                        &target,
                        Network::Udp,
                        sink.needs_ip_reply(&target),
                        &protocol,
                    )
                    .outbound
            }
        };
        if let Some(proxy) = session.outbounds.get_proxy(&tag)
            && proxy.supports_udp()
            && !cancel.is_cancelled()
            && channel.strong_count() != 0
        {
            let _ = protocol.submit(proxy.as_ref(), &target, &payload, &sink, |len| {
                tracked.add_upload(len as u64)
            });
        }
    }
}

struct Client {
    stream: BoxStream,
    raw: Arc<TcpStream>,
    wake: Arc<Wake>,
    replies: Receiver<Reply>,
    tracked: Arc<TrackedConnection>,
    cancel: CancellationToken,
    active: Instant,
    idle_timeout: Duration,
    started: Option<Instant>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Client {
    fn remaining(&self) -> io::Result<Duration> {
        if self.cancel.is_cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let mut remaining = self.idle_timeout.saturating_sub(self.active.elapsed());
        if let Some(start) = self.started {
            remaining = remaining.min(PARTIAL.saturating_sub(start.elapsed()));
        }
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(remaining)
    }
}

impl Read for Client {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            for _ in 0..QUEUE {
                self.remaining()?;
                let Ok(Reply {
                    channel,
                    frame,
                    len,
                }) = self.replies.try_recv()
                else {
                    break;
                };
                if channel.strong_count() == 0 {
                    continue;
                }
                self.stream.write_all(&frame)?;
                self.stream.flush()?;
                self.tracked.add_download(len as u64);
                self.active = Instant::now();
            }
            match self.stream.read(buf) {
                Ok(n) => {
                    self.started.get_or_insert_with(Instant::now);
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    self.wake.wait(&self.raw, self.remaining()?)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

// Wait for stream input and out-of-band replies together. The loopback socket
// carries only readiness signals, never client data or destinations.
struct Wake {
    #[cfg(any(unix, windows))]
    socket: UdpSocket,
}

impl Wake {
    fn new() -> io::Result<Self> {
        #[cfg(any(unix, windows))]
        {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            socket.connect(socket.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(Self { socket })
        }
        #[cfg(not(any(unix, windows)))]
        Ok(Self {})
    }

    fn notify(&self) {
        #[cfg(any(unix, windows))]
        let _ = self.socket.send(&[1]);
    }

    fn wait(&self, _raw: &TcpStream, _remaining: Duration) -> io::Result<()> {
        #[cfg(any(unix, windows))]
        {
            use crate::common::readiness::{Events, PollSet};
            let read = Events {
                read: true,
                write: false,
            };
            let mut poll = PollSet::default();
            poll.watch(_raw, read);
            let signal = poll.watch(&self.socket, read);
            match poll.poll(_remaining.min(Duration::from_secs(1))) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
                result => result?,
            }
            if poll.ready(signal).read {
                for _ in 0..QUEUE {
                    if self.socket.recv(&mut [0]).is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}
