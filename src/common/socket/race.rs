//! A single caller owns all in-flight SYNs. Returning a winner, a timeout or
//! a cancellation closes every other socket before control leaves the dial.

use super::{CancellationToken, ConnectedTcp, MAX_CONCURRENT_DIALS, finish_tcp, tcp_socket};
use crate::common::readiness::{Events, wait};
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

struct Attempt {
    socket: socket2::Socket,
    address: SocketAddr,
    expires: Duration,
}

impl Attempt {
    fn start(
        address: SocketAddr,
        start: Instant,
        expires: Duration,
        cancel: Option<&CancellationToken>,
    ) -> io::Result<Self> {
        let (socket, address) = tcp_socket(address)?;
        socket.set_nonblocking(true)?;
        // Socket protection can call out to the host VPN service.
        check_cancel(cancel)?;
        if start.elapsed() >= expires {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Err(error) = socket.connect(&address.into()) {
            #[cfg(unix)]
            let pending = error.raw_os_error() == Some(libc::EINPROGRESS);
            #[cfg(windows)]
            let pending = false;
            if !pending && error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
        }
        Ok(Self {
            socket,
            address,
            expires,
        })
    }

    fn finish(self) -> io::Result<ConnectedTcp> {
        // Writability includes refused and hung-up connections.
        if let Some(error) = self.socket.take_error()? {
            return Err(error);
        }
        self.socket.peer_addr()?;
        self.socket.set_nonblocking(false)?;
        finish_tcp(self.socket, self.address)
    }
}

fn check_cancel(cancel: Option<&CancellationToken>) -> io::Result<()> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    Ok(())
}

pub(super) fn connect(
    addresses: &[SocketAddr],
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> io::Result<ConnectedTcp> {
    connect_with(addresses, timeout, cancel, |address, start, expires| {
        Attempt::start(address, start, expires, cancel)
    })
}

fn connect_with(
    addresses: &[SocketAddr],
    timeout: Duration,
    cancel: Option<&CancellationToken>,
    mut start_attempt: impl FnMut(SocketAddr, Instant, Duration) -> io::Result<Attempt>,
) -> io::Result<ConnectedTcp> {
    if timeout.is_zero() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let start = Instant::now();
    let mut candidates = addresses.iter();
    let mut slots: [Option<Attempt>; MAX_CONCURRENT_DIALS] = [const { None }; MAX_CONCURRENT_DIALS];
    let mut last = io::ErrorKind::NotFound.into();
    loop {
        for slot in slots.iter_mut().filter(|slot| slot.is_none()) {
            while let Some(&addr) = candidates.next() {
                check_cancel(cancel)?;
                let elapsed = start.elapsed();
                let left = timeout.saturating_sub(elapsed);
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                // Reserve a share of the remaining time for each later wave.
                let waves = 1 + candidates.len() / MAX_CONCURRENT_DIALS;
                let expires = elapsed + left / u32::try_from(waves).unwrap_or(u32::MAX);
                match start_attempt(addr, start, expires) {
                    Ok(attempt) => {
                        *slot = Some(attempt);
                        break;
                    }
                    Err(error) => last = error,
                }
            }
        }
        check_cancel(cancel)?;
        let Some(first) = slots.iter().flatten().min_by_key(|a| a.expires) else {
            return Err(last);
        };
        let mut delay = first.expires.saturating_sub(start.elapsed());
        if cancel.is_some() {
            delay = delay.min(Duration::from_millis(100));
        }
        // wait omits disabled slots from the OS poll set.
        let sockets = std::array::from_fn::<_, MAX_CONCURRENT_DIALS, _>(|i| {
            &slots[i].as_ref().unwrap_or(first).socket
        });
        let interests = slots.each_ref().map(|slot| Events {
            read: false,
            write: slot.is_some(),
        });
        let ready = match wait(sockets, interests, delay) {
            Ok(ready) => ready,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        check_cancel(cancel)?;
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for (slot, events) in slots.iter_mut().zip(ready) {
            if events.write {
                match slot.take().unwrap().finish() {
                    Ok(winner) => {
                        check_cancel(cancel)?;
                        return Ok(winner);
                    }
                    Err(error) => last = error,
                }
            } else if slot.as_ref().is_some_and(|a| elapsed >= a.expires) {
                *slot = None;
                last = io::ErrorKind::TimedOut.into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn racing_starts_no_more_than_one_wave_when_it_finds_a_winner() {
        for count in [2, MAX_CONCURRENT_DIALS + 1] {
            let listeners: Vec<_> = (0..count)
                .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
                .collect();
            let addresses: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
            let mut started = Vec::new();
            // A losing SYN can be cancelled before it reaches the listener's accept queue.
            let winner = connect_with(
                &addresses,
                Duration::from_secs(5),
                None,
                |addr, start, end| {
                    let attempt = Attempt::start(addr, start, end, None)?;
                    started.push(addr);
                    Ok(attempt)
                },
            )
            .unwrap();
            assert_eq!(started, addresses[..count.min(MAX_CONCURRENT_DIALS)]);
            assert!(started.contains(&winner.address));
        }
    }
}
