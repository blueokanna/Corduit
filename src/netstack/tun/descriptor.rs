//! Preserve host descriptor flags across VPN adoption and shutdown.

#[cfg(any(target_env = "ohos", test))]
use super::{CancellationToken, TUN_POLL_TIMEOUT};
use std::io;
#[cfg(any(target_env = "ohos", test))]
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, OwnedFd};

pub(super) struct VpnDescriptor {
    fd: OwnedFd,
    restore_blocking: bool,
}

impl AsRawFd for VpnDescriptor {
    fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }
}

impl VpnDescriptor {
    pub(super) fn new(fd: OwnedFd) -> io::Result<Self> {
        let flags = status_flags(&fd)?;
        let restore_blocking = flags & libc::O_NONBLOCK == 0;
        #[cfg(target_env = "ohos")]
        if restore_blocking {
            set_status_flags(&fd, flags | libc::O_NONBLOCK)?;
        }
        Ok(Self {
            fd,
            restore_blocking,
        })
    }

    #[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
    pub(super) fn duplicate(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }

    #[cfg(any(target_env = "ohos", test))]
    pub(super) fn write_packet(&self, packet: &[u8], stop: &CancellationToken) -> io::Result<()> {
        while !stop.is_cancelled() {
            // SAFETY: The owned descriptor and the whole packet live through write.
            let n = unsafe { libc::write(self.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
            if n >= 0 {
                return if n as usize == packet.len() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "partial VPN packet write",
                    ))
                };
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                ErrorKind::Interrupted => continue,
                ErrorKind::WouldBlock => (),
                _ => return Err(error),
            }
            let mut poll = libc::pollfd {
                fd: self.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: poll has one initialized, writable entry.
            let n = unsafe { libc::poll(&mut poll, 1, TUN_POLL_TIMEOUT.as_millis() as i32) };
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            } else if n > 0 && poll.revents & libc::POLLOUT == 0 {
                return Err(ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }
}

impl Drop for VpnDescriptor {
    fn drop(&mut self) {
        // Duplicates share file status flags with the host. Restore only our bit.
        if self.restore_blocking
            && let Err(error) = status_flags(&self.fd)
                .and_then(|flags| set_status_flags(&self.fd, flags & !libc::O_NONBLOCK))
        {
            tracing::warn!("Failed to restore VPN descriptor flags: {error}");
        }
    }
}

fn status_flags(fd: &OwnedFd) -> io::Result<i32> {
    // SAFETY: F_GETFL takes no additional arguments and fd remains open.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(flags)
    }
}

fn set_status_flags(fd: &OwnedFd, flags: i32) -> io::Result<()> {
    // SAFETY: F_SETFL takes an integer file status mask.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    #[test]
    fn cancellation_interrupts_a_full_socket_and_preserves_nonblocking_mode() {
        let (host, _peer) = UnixDatagram::pair().unwrap();
        host.set_nonblocking(true).unwrap();
        let fd = VpnDescriptor::new(host.try_clone().unwrap().into()).unwrap();
        while host.send(&[1; 1024]).is_ok() {}
        let stop = CancellationToken::new();
        let writer_stop = stop.clone();
        let (done, result) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let outcome = fd.write_packet(&[2; 1024], &writer_stop);
            drop(fd);
            done.send(outcome).unwrap();
        });
        assert!(result.recv_timeout(Duration::from_millis(30)).is_err());
        stop.cancel();
        result
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        writer.join().unwrap();
        let original: OwnedFd = host.into();
        assert_ne!(status_flags(&original).unwrap() & libc::O_NONBLOCK, 0);
    }

    #[test]
    fn backpressure_preserves_packet_and_returns_host_descriptor() {
        let (host, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let fd = VpnDescriptor::new(host.try_clone().unwrap().into()).unwrap();
        // fastun changes the shared file status after the host guard is created.
        host.set_nonblocking(true).unwrap();
        let mut queued = 0;
        while host.send(&[1; 1024]).is_ok() {
            queued += 1;
        }
        assert!(queued > 0);
        let writer = std::thread::spawn(move || fd.write_packet(b"end", &CancellationToken::new()));
        for _ in 0..queued {
            assert_eq!(peer.recv(&mut [0; 1024]).unwrap(), 1024);
        }
        let mut last = [0; 3];
        assert_eq!(peer.recv(&mut last).unwrap(), 3);
        assert_eq!(&last, b"end");
        writer.join().unwrap().unwrap();
        let original: OwnedFd = host.into();
        assert_eq!(status_flags(&original).unwrap() & libc::O_NONBLOCK, 0);
    }
}
