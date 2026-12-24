use super::VLESS_VERSION;
use crate::common::stream::{BoxStream, SyncStream};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::time::Duration;

// The server may buffer its response until the target sends data. A read
// timeout can split either the two-byte prefix or the optional addons.
pub(super) struct VlessStream {
    pub(super) inner: BoxStream,
    pub(super) vision: Option<Box<super::vision::Vision>>,
    prefix: [u8; 2],
    received: usize,
    skip: usize,
}

impl VlessStream {
    pub(super) fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            vision: None,
            prefix: [0; 2],
            received: 0,
            skip: 0,
        }
    }
}

impl Read for VlessStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.received < 2 {
            let n = self.inner.read(&mut self.prefix[self.received..])?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if self.prefix[0] != VLESS_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid VLESS response version",
                ));
            }
            self.received += n;
            self.skip = usize::from(self.prefix[1]);
        }
        while self.skip > 0 {
            let mut ignored = [0; 255];
            let n = self.inner.read(&mut ignored[..self.skip])?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.skip -= n;
        }
        match &mut self.vision {
            Some(vision) => vision.read(&mut self.inner, buf),
            None => self.inner.read(buf),
        }
    }
}

impl Write for VlessStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.vision {
            Some(vision) => vision.write(&mut self.inner, buf),
            None => self.inner.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.vision.as_ref().is_some_and(|v| v.direct_write()) {
            return Ok(());
        }
        self.inner.flush()
    }
}

impl SyncStream for VlessStream {
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.inner.poll_source()
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}
