//! Socket readiness for individual relays and bounded groups of TCP tunnels.

use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd as SocketHandle;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket as SocketHandle;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
pub(crate) struct Events {
    pub read: bool,
    pub write: bool,
}

pub(crate) fn temporarily_unavailable(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::OutOfMemory {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS))
    }
    #[cfg(windows)]
    {
        error.raw_os_error() == Some(windows::Win32::Networking::WinSock::WSAENOBUFS.0)
    }
}

pub(crate) fn wait<S: SocketHandle, const N: usize>(
    sockets: [&S; N],
    interests: [Events; N],
    timeout: Duration,
) -> io::Result<[Events; N]> {
    let millis = timeout_ms(timeout);
    let mut entries = std::array::from_fn::<_, N, _>(|i| platform::entry(sockets[i], interests[i]));
    let mut count = 0;
    // Omit disabled sockets entirely. A closed peer can report HUP even with
    // an empty event mask, causing a half-closed relay to spin.
    for (i, events) in interests.iter().enumerate() {
        if events.read || events.write {
            entries.swap(i, count);
            count += 1;
        }
    }
    let active = &mut entries[..count];
    platform::poll(active, millis)?;
    let mut results = active.iter();
    Ok(interests.map(|events| {
        if events.read || events.write {
            platform::ready(results.next().unwrap())
        } else {
            Events::default()
        }
    }))
}

pub(crate) fn timeout_ms(timeout: Duration) -> i32 {
    timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
}

#[cfg(unix)]
type Entry = libc::pollfd;
#[cfg(windows)]
type Entry = windows::Win32::Networking::WinSock::WSAPOLLFD;

#[derive(Default)]
pub(crate) struct PollSet(Vec<Entry>);

impl PollSet {
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn watch(&mut self, socket: &impl SocketHandle, events: Events) -> Option<usize> {
        if !events.read && !events.write {
            return None;
        }
        let index = self.0.len();
        self.0.push(platform::entry(socket, events));
        Some(index)
    }

    pub(crate) fn poll(&mut self, timeout: Duration) -> io::Result<()> {
        platform::poll(&mut self.0, timeout_ms(timeout))
    }

    #[cfg(windows)]
    pub(crate) fn readers(&mut self) -> Option<&mut [Entry]> {
        use windows::Win32::Networking::WinSock::POLLRDNORM;
        self.0
            .iter()
            .all(|entry| entry.events == POLLRDNORM)
            .then_some(&mut self.0)
    }

    pub(crate) fn ready(&self, index: Option<usize>) -> Events {
        index
            .map(|i| platform::ready(&self.0[i]))
            .unwrap_or_default()
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use libc::{POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, pollfd};

    pub(super) fn entry(socket: &impl SocketHandle, events: Events) -> pollfd {
        pollfd {
            fd: socket.as_raw_fd(),
            events: (if events.read { POLLIN } else { 0 })
                | (if events.write { POLLOUT } else { 0 }),
            revents: 0,
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn poll(entries: &mut [pollfd], millis: i32) -> io::Result<()> {
        // SAFETY: the slice describes all initialized entries. The caller
        // holds a reference to every socket until poll returns.
        if unsafe { libc::poll(entries.as_mut_ptr(), entries.len() as _, millis) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn ready(entry: &pollfd) -> Events {
        let closed = entry.revents & (POLLERR | POLLHUP | POLLNVAL) != 0;
        Events {
            read: closed || entry.revents & POLLIN != 0,
            write: closed || entry.revents & POLLOUT != 0,
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows::Win32::Networking::WinSock::{
        POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLWRNORM, SOCKET, WSAGetLastError,
        WSAPOLL_EVENT_FLAGS, WSAPOLLFD, WSAPoll,
    };

    pub(super) fn entry(socket: &impl SocketHandle, events: Events) -> WSAPOLLFD {
        WSAPOLLFD {
            fd: SOCKET(socket.as_raw_socket() as usize),
            events: WSAPOLL_EVENT_FLAGS(
                (if events.read { POLLRDNORM.0 } else { 0 })
                    | (if events.write { POLLWRNORM.0 } else { 0 }),
            ),
            revents: WSAPOLL_EVENT_FLAGS(0),
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn poll(entries: &mut [WSAPOLLFD], millis: i32) -> io::Result<()> {
        // SAFETY: the sockets stay borrowed, and the array is writable for
        // exactly the number of entries passed to Winsock.
        if unsafe { WSAPoll(entries.as_mut_ptr(), entries.len() as u32, millis) } < 0 {
            // SAFETY: read the calling thread's Winsock error immediately.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0));
        }
        Ok(())
    }

    pub(super) fn ready(entry: &WSAPOLLFD) -> Events {
        let flags = entry.revents.0;
        let closed = flags & (POLLERR.0 | POLLHUP.0 | POLLNVAL.0) != 0;
        Events {
            read: closed || flags & POLLRDNORM.0 != 0,
            write: closed || flags & POLLWRNORM.0 != 0,
        }
    }
}
