//! Windows socket state notifications for shared TCP workers. Read-only
//! batches rearm just the sockets that fired. Other waits use WSAPoll.

use super::{Events, PollSet, Pump, Tunnel, TunnelIo};
use crate::common::readiness::timeout_ms;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows::Win32::Networking::WinSock::{
    POLLRDNORM, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_REGISTER_EVENT_HANGUP,
    SOCK_NOTIFY_REGISTER_EVENT_IN, SOCK_NOTIFY_REGISTRATION, SOCK_NOTIFY_TRIGGER_LEVEL,
    SOCK_NOTIFY_TRIGGER_ONESHOT, SOCKET, WSAPOLLFD,
};
use windows::Win32::System::IO::{CreateIoCompletionPort, OVERLAPPED_ENTRY};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{s, w};

const MAX_SINGLE_READS: usize = 32;

type Process = unsafe extern "system" fn(
    HANDLE,
    u32,
    *mut SOCK_NOTIFY_REGISTRATION,
    u32,
    u32,
    *mut OVERLAPPED_ENTRY,
    *mut u32,
) -> u32;

// Zero identifies the worker's UDP wake socket. Each tunnel gets two
// consecutive keys. No completion key is a pointer or a reusable socket handle.
#[derive(Default)]
pub(super) struct Subscription {
    key: usize,
    armed: [bool; 2],
}

pub(super) struct Readers(Option<Port>);

impl Readers {
    pub(super) fn new() -> Self {
        Self(Port::open())
    }

    /// Return false only when the current poll set and deadline are still valid
    /// for WSAPoll. Otherwise the worker sweeps the tunnels before waiting again.
    pub(super) fn service(
        &mut self,
        poll: &mut PollSet,
        active: &mut Vec<Tunnel>,
        deadline: Instant,
        pump: &mut Pump,
    ) -> bool {
        // Never wait on just the read queue while a write is pending or a
        // half-closed socket has been omitted. Queued one-shot notifications
        // remain valid hints when we return to a complete read-only batch.
        if let Some(port) = &mut self.0
            && !active.is_empty()
            && let Some(entries) = poll.readers()
            && entries.len() == 1 + 2 * active.len()
        {
            if let Err(error) = port.service(entries, active, deadline, pump) {
                // A successful read before a failed rearm can introduce a much
                // earlier queue reclamation deadline. Rebuild the poll set and
                // deadlines before the first WSAPoll on this worker.
                self.0 = None;
                tracing::debug!(%error, "using WSAPoll for this TCP worker");
            }
            return true;
        }
        false
    }
}

struct Port {
    handle: OwnedHandle,
    process: Process,
    changes: Vec<SOCK_NOTIFY_REGISTRATION>,
    wake_armed: bool,
    last_key: usize,
}

impl Port {
    #[allow(unsafe_code)]
    fn open() -> Option<Self> {
        // SAFETY: ws2_32 is a static import through WSAPoll. Its newer export
        // is optional, and the function type matches winsock2.h. Successful
        // creation returns a fresh port handle owned exclusively by this worker.
        let (handle, process) = unsafe {
            let module = GetModuleHandleW(w!("ws2_32.dll")).ok()?;
            let func = GetProcAddress(module, s!("ProcessSocketNotifications"))?;
            let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1).ok()?;
            (
                OwnedHandle::from_raw_handle(port.0),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Process>(func),
            )
        };
        Some(Self {
            handle,
            process,
            changes: Vec::new(),
            wake_armed: false,
            last_key: 0,
        })
    }

    fn arm(&mut self, socket: SOCKET, key: usize) {
        let mut filter = SOCK_NOTIFY_REGISTER_EVENT_IN;
        if key != 0 {
            filter |= SOCK_NOTIFY_REGISTER_EVENT_HANGUP;
        }
        self.changes.push(SOCK_NOTIFY_REGISTRATION {
            socket,
            completionKey: std::ptr::without_provenance_mut(key),
            eventFilter: filter as u16,
            operation: SOCK_NOTIFY_OP_ENABLE as u8,
            triggerFlags: (SOCK_NOTIFY_TRIGGER_LEVEL | SOCK_NOTIFY_TRIGGER_ONESHOT) as u8,
            registrationResult: 0,
        });
    }

    fn prepare(&mut self, entries: &[WSAPOLLFD], active: &mut [Tunnel]) -> io::Result<bool> {
        let previous = self.last_key;
        self.changes.clear();
        if !self.wake_armed {
            self.arm(entries[0].fd, 0);
            self.wake_armed = true;
        }
        let (pairs, tail) = entries[1..].as_chunks::<2>();
        debug_assert!(tail.is_empty());
        debug_assert_eq!(pairs.len(), active.len());
        for (tunnel, pair) in active.iter_mut().zip(pairs) {
            let sub = &mut tunnel.subscription;
            if sub.key == 0 {
                self.last_key = self
                    .last_key
                    .checked_add(2)
                    .ok_or_else(|| io::Error::other("TCP notification keys exhausted"))?;
                sub.key = self.last_key;
            }
            for (side, armed) in sub.armed.iter_mut().enumerate() {
                if !*armed {
                    self.arm(pair[side].fd, sub.key + side);
                    *armed = true;
                }
            }
        }
        Ok(self.last_key != previous)
    }

    fn service(
        &mut self,
        entries: &mut [WSAPOLLFD],
        active: &mut Vec<Tunnel>,
        mut deadline: Instant,
        pump: &mut Pump,
    ) -> io::Result<()> {
        let added = self.prepare(entries, active)?;
        // A lone reader can run without walking all idle tunnels again. Every
        // wait includes the wake socket and all other readers. Limit reuse so
        // the worker still sweeps cancellation flags under continuous load.
        for turn in 1..=MAX_SINGLE_READS {
            let ready = self.wait(entries, active, deadline, added && turn == 1)?;
            #[cfg(feature = "relay-diagnostics")]
            pump.probe.ready_after_wait(true);
            let Some(index) = ready else {
                break;
            };
            let i = (index - 1) / 2;
            let side = (index - 1) % 2;
            let tunnel = &mut active[i];
            let mut ready = [Events::default(); 2];
            ready[side].read = true;
            if !tunnel.service(ready, pump) {
                active.remove(i);
                break;
            }
            // This read may have enlarged a receive queue. Wake in time to
            // shrink it even if no other socket becomes readable.
            deadline = deadline.min(tunnel.poll_deadline());
            if turn == MAX_SINGLE_READS
                || tunnel
                    .duplex
                    .directions
                    .iter()
                    .any(|d| d.eof || d.pending.is_some())
                || Instant::now() >= deadline
            {
                break;
            }
            if let TunnelIo::Framed(framed) = &tunnel.io {
                let Ok((_, buffered)) = framed.readiness(tunnel.duplex.interests()) else {
                    active.remove(i);
                    break;
                };
                tunnel.buffered = buffered;
                if tunnel.buffered.contains(&true) {
                    break;
                }
            }
            self.changes.clear();
            self.arm(entries[index].fd, tunnel.subscription.key + side);
            tunnel.subscription.armed[side] = true;
        }
        Ok(())
    }

    // A single reader is returned directly. For multiple events and wakeups
    // the worker processes the entire set in its regular fairness pass.
    fn wait(
        &mut self,
        entries: &mut [WSAPOLLFD],
        active: &mut [Tunnel],
        deadline: Instant,
        added: bool,
    ) -> io::Result<Option<usize>> {
        let mut events = [OVERLAPPED_ENTRY::default(); 32];
        // A socket associated with a different port can fail registration
        // while the call still sleeps until timeout. Check new associations
        // without waiting. An ordinary one-shot rearm keeps the combined call.
        let delay = if added {
            Duration::ZERO
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        let mut received = self.dequeue(delay, &mut events)?;
        if added
            && received == 0
            && let Some(left) = deadline.checked_duration_since(Instant::now())
        {
            self.changes.clear();
            received = self.dequeue(left, &mut events)?;
        }
        for event in &events[..received] {
            let key = event.lpCompletionKey;
            let index = if key == 0 {
                self.wake_armed = false;
                0
            } else {
                // append and retain_mut preserve key order. closesocket removes
                // the registration but a completion can outlive its tunnel.
                let Ok(i) = active.binary_search_by_key(&(key & !1), |t| t.subscription.key) else {
                    continue;
                };
                let side = key & 1;
                active[i].subscription.armed[side] = false;
                1 + 2 * i + side
            };
            // A hangup or reset also requires a read. Drain any final bytes
            // before propagating EOF or the actual Winsock error.
            if received == 1 && index != 0 {
                return Ok(Some(index));
            }
            entries[index].revents = POLLRDNORM;
        }
        Ok(None)
    }

    #[allow(unsafe_code)]
    fn dequeue(&mut self, delay: Duration, events: &mut [OVERLAPPED_ENTRY]) -> io::Result<usize> {
        let mut count = 0;
        let changes = if self.changes.is_empty() {
            std::ptr::null_mut()
        } else {
            self.changes.as_mut_ptr()
        };
        // SAFETY: The worker retains its port and sockets during this synchronous
        // call. The arrays are disjoint and bounded by the worker slot limit.
        // Winsock retains only integer keys. We never use lpOverlapped.
        let status = unsafe {
            (self.process)(
                HANDLE(self.handle.as_raw_handle()),
                self.changes.len() as u32,
                changes,
                timeout_ms(delay) as u32,
                events.len() as u32,
                events.as_mut_ptr(),
                &mut count,
            )
        };
        if status != 0 && status != WAIT_TIMEOUT.0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if let Some(failed) = self.changes.iter().find(|r| r.registrationResult != 0) {
            return Err(io::Error::from_raw_os_error(
                failed.registrationResult as i32,
            ));
        }
        Ok(count as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        CancellationToken, Duplex, Events, Pump, RelayAccounting, TunnelIo, open_wake_socket,
    };
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};

    const TIMEOUT: Duration = Duration::from_secs(3);

    fn connection() -> (Tunnel, TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let pair = || {
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(TIMEOUT)).unwrap();
            let socket = listener.accept().unwrap().0;
            socket.set_nonblocking(true).unwrap();
            (socket, peer)
        };
        let (left, client) = pair();
        let (right, server) = pair();
        let tunnel = Tunnel::new(
            TunnelIo::Plain([left, right]),
            CancellationToken::new(),
            RelayAccounting::default(),
            Duplex::new(TIMEOUT, Default::default()),
            (),
        );
        (tunnel, client, server)
    }

    fn watch(wake: &UdpSocket, tunnels: &mut [Tunnel]) -> PollSet {
        let mut poll = PollSet::default();
        poll.watch(
            wake,
            Events {
                read: true,
                write: false,
            },
        );
        for tunnel in &mut *tunnels {
            tunnel.watch(&mut poll).unwrap();
        }
        poll
    }

    fn wait(
        readers: &mut Readers,
        wake: &UdpSocket,
        tunnels: &mut [Tunnel],
        delay: Duration,
    ) -> PollSet {
        let mut poll = watch(wake, tunnels);
        if let Some(port) = &mut readers.0
            && let Some(entries) = poll.readers()
            && entries.len() == 1 + 2 * tunnels.len()
        {
            let added = port.prepare(entries, tunnels).unwrap();
            if let Some(i) = port
                .wait(entries, tunnels, Instant::now() + delay, added)
                .unwrap()
            {
                entries[i].revents = POLLRDNORM;
            }
        } else {
            poll.poll(delay).unwrap();
        }
        poll
    }

    #[test]
    fn read_notifications_rearm_and_preserve_a_reply_after_fin() {
        let wake = open_wake_socket().unwrap();
        let mut readers = Readers::new();
        let available = readers.0.is_some();
        let (mut tunnel, mut client, mut server) = connection();
        let mut pump = Pump::default();
        for marker in [11, 12] {
            client.write_all(&[marker]).unwrap();
            let poll = wait(
                &mut readers,
                &wake,
                std::slice::from_mut(&mut tunnel),
                TIMEOUT,
            );
            assert_eq!(readers.0.is_some(), available);
            let ready = tunnel.ready(&poll);
            assert!(ready[0].read && !ready[1].read);
            assert!(tunnel.advance(ready, &mut pump).unwrap());
            let mut byte = [0];
            server.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [marker]);
        }
        client.shutdown(Shutdown::Write).unwrap();
        let poll = wait(
            &mut readers,
            &wake,
            std::slice::from_mut(&mut tunnel),
            TIMEOUT,
        );
        assert!(tunnel.advance(tunnel.ready(&poll), &mut pump).unwrap());
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        server.write_all(b"end").unwrap();
        let poll = wait(
            &mut readers,
            &wake,
            std::slice::from_mut(&mut tunnel),
            TIMEOUT,
        );
        assert!(tunnel.advance(tunnel.ready(&poll), &mut pump).unwrap());
        let mut data = [0; 3];
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"end");
        assert_eq!(tunnel.duplex.stats().down, 3);
    }

    #[test]
    fn retired_keys_cannot_signal_a_replacement_tunnel() {
        let wake = open_wake_socket().unwrap();
        let mut readers = Readers::new();
        let Some(_) = readers.0 else { return };
        let (retiring, mut old_client, _old_server) = connection();
        let (current, mut client, mut server) = connection();
        let mut active = vec![retiring, current];
        wait(&mut readers, &wake, &mut active, Duration::ZERO);
        assert!(readers.0.is_some());
        let key = active[0].subscription.key;
        old_client.write_all(b"x").unwrap();
        active.remove(0);
        let (new, _new_client, _new_server) = connection();
        active.push(new);
        server.write_all(b"y").unwrap();
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero());
            let poll = wait(&mut readers, &wake, &mut active, remaining);
            assert!(active[1].subscription.key > key);
            assert!(!active[1].ready(&poll).iter().any(|e| e.read));
            if active[0].ready(&poll)[1].read {
                let ready = active[0].ready(&poll);
                assert!(active[0].advance(ready, &mut Pump::default()).unwrap());
                client.read_exact(&mut [0]).unwrap();
                break;
            }
        }
        wake.send(&[1]).unwrap();
        let poll = wait(&mut readers, &wake, &mut active, TIMEOUT);
        assert!(poll.ready(Some(0)).read);
    }

    #[test]
    fn a_conflicting_port_falls_back_before_the_first_read_deadline() {
        let Some(mut existing) = Port::open() else {
            return;
        };
        let wake = open_wake_socket().unwrap();
        let (tunnel, mut client, mut server) = connection();
        let mut active = vec![tunnel];
        let mut poll = watch(&wake, &mut active);
        existing.arm(poll.readers().unwrap()[1].fd, 2);
        let mut event = [OVERLAPPED_ENTRY::default()];
        assert_eq!(existing.dequeue(Duration::ZERO, &mut event).unwrap(), 0);

        let mut readers = Readers::new();
        let mut pump = Pump::default();
        let deadline = Instant::now() + TIMEOUT;
        assert!(readers.service(&mut poll, &mut active, deadline, &mut pump));
        assert!(readers.0.is_none());
        assert!(Instant::now() < deadline);
        client.write_all(b"data").unwrap();
        let mut poll = watch(&wake, &mut active);
        assert!(!readers.service(&mut poll, &mut active, deadline, &mut pump));
        poll.poll(TIMEOUT).unwrap();
        let ready = active[0].ready(&poll);
        assert!(ready[0].read);
        assert!(active[0].advance(ready, &mut pump).unwrap());
        let mut data = [0; 4];
        server.read_exact(&mut data).unwrap();
        assert_eq!(data, *b"data");
    }

    #[test]
    fn exhausted_keys_fall_back_without_losing_data() {
        let wake = open_wake_socket().unwrap();
        let mut readers = Readers::new();
        let had_port = readers.0.is_some();
        if let Some(port) = &mut readers.0 {
            port.last_key = usize::MAX - 1;
        }
        let (tunnel, mut client, mut server) = connection();
        let mut active = vec![tunnel];
        client.write_all(b"x").unwrap();
        let mut poll = watch(&wake, &mut active);
        let mut pump = Pump::default();
        let deadline = Instant::now() + TIMEOUT;
        assert_eq!(
            readers.service(&mut poll, &mut active, deadline, &mut pump),
            had_port
        );
        assert!(readers.0.is_none());
        let mut poll = watch(&wake, &mut active);
        assert!(!readers.service(&mut poll, &mut active, deadline, &mut pump));
        poll.poll(TIMEOUT).unwrap();
        let ready = active[0].ready(&poll);
        assert!(ready[0].read);
        assert!(active[0].advance(ready, &mut pump).unwrap());
        let mut byte = [0];
        server.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
    }

    #[test]
    fn a_failed_rearm_after_progress_rebuilds_the_wait_with_the_queue_deadline() {
        use windows::Win32::Networking::WinSock::INVALID_SOCKET;

        let mut readers = Readers::new();
        if readers.0.is_none() {
            return;
        }
        let wake = open_wake_socket().unwrap();
        let (mut tunnel, mut client, mut server) = connection();
        tunnel.windows = super::super::window::ReceiveWindows::new([Ipv4Addr::LOCALHOST.into(); 2]);
        // The next byte crosses the threshold for a larger loopback queue.
        tunnel.duplex.directions[0].transferred = 128 * 1024 - 1;
        let mut active = vec![tunnel];
        let mut poll = wait(&mut readers, &wake, &mut active, Duration::ZERO);
        assert!(active[0].subscription.armed[0]);
        let deadline = active[0].poll_deadline();
        // Only the next registration sees this invalid handle. The original
        // subscription, the owned socket and the subsequent WSAPoll stay valid.
        poll.readers().unwrap()[1].fd = INVALID_SOCKET;
        client.write_all(b"x").unwrap();
        let mut pump = Pump::default();
        assert!(readers.service(&mut poll, &mut active, deadline, &mut pump));
        assert!(readers.0.is_none());
        assert!(active[0].poll_deadline() < deadline);
        client.write_all(b"y").unwrap();
        let poll = wait(&mut readers, &wake, &mut active, TIMEOUT);
        let ready = active[0].ready(&poll);
        assert!(ready[0].read);
        assert!(active[0].advance(ready, &mut pump).unwrap());
        let mut data = [0; 2];
        server.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"xy");
    }

    #[test]
    fn a_busy_reader_can_be_rearmed_after_the_fairness_sweep() {
        let mut readers = Readers::new();
        if readers.0.is_none() {
            return;
        }
        let wake = open_wake_socket().unwrap();
        let (tunnel, mut client, mut server) = connection();
        let mut active = vec![tunnel];
        let mut pump = Pump::default();
        std::thread::scope(|scope| {
            let exchange = scope.spawn(move || {
                for i in 0..=MAX_SINGLE_READS {
                    client.write_all(&[i as u8]).unwrap();
                    let mut data = [0];
                    server.read_exact(&mut data).unwrap();
                    assert_eq!(data, [i as u8]);
                }
            });
            let mut poll = watch(&wake, &mut active);
            assert!(readers.service(&mut poll, &mut active, Instant::now() + TIMEOUT, &mut pump));
            assert_eq!(active[0].duplex.stats().up, MAX_SINGLE_READS as u64);
            assert!(!active[0].subscription.armed[0]);
            let poll = wait(&mut readers, &wake, &mut active, TIMEOUT);
            let ready = active[0].ready(&poll);
            assert!(ready[0].read);
            active[0].advance(ready, &mut pump).unwrap();
            exchange.join().unwrap();
        });
    }

    #[test]
    fn cancellation_wakes_a_worker_waiting_after_a_short_read() {
        let mut readers = Readers::new();
        if readers.0.is_none() {
            return;
        }
        let wake = open_wake_socket().unwrap();
        let (mut tunnel, mut client, mut server) = connection();
        tunnel.wake_on_cancel(&wake);
        let token = tunnel.token.clone();
        let mut active = vec![tunnel];
        let mut poll = watch(&wake, &mut active);
        client.write_all(b"k").unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                server.read_exact(&mut [0]).unwrap();
                token.cancel();
            });
            assert!(readers.service(
                &mut poll,
                &mut active,
                Instant::now() + TIMEOUT,
                &mut Pump::default()
            ));
        });
        assert!(poll.ready(Some(0)).read);
        assert!(active[0].token.is_cancelled());
    }
}
