//! Bound TLS reads to one record so DIRECT bytes on the same TCP segment remain unread.
use courierust::courierust_error::{Error as CourierError, ErrorKind};
use courierust::courierust_io::Read as CRead;
use std::io::{self, Read};
use std::net::TcpStream;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct RecordReader {
    socket: Arc<TcpStream>,
    header: [u8; 5],
    pos: usize,
    remaining: usize,
}

impl RecordReader {
    pub(crate) fn new(socket: Arc<TcpStream>) -> Self {
        Self {
            socket,
            header: [0; 5],
            pos: 0,
            remaining: 0,
        }
    }
}

impl Read for RecordReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining > 0 {
            let take = buf.len().min(self.remaining);
            let n = Read::read(&mut &*self.socket, &mut buf[..take])?;
            self.remaining -= n;
            return Ok(n);
        }
        let take = buf.len().min(5 - self.pos);
        let n = Read::read(&mut &*self.socket, &mut buf[..take])?;
        self.header[self.pos..self.pos + n].copy_from_slice(&buf[..n]);
        self.pos += n;
        if self.pos == 5 {
            self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
            if self.remaining > 16_384 + 256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Oversized Vision TLS record",
                ));
            }
            self.pos = 0;
        }
        Ok(n)
    }
}

impl CRead for RecordReader {
    fn read(&mut self, buf: &mut [u8]) -> std::result::Result<usize, CourierError> {
        loop {
            match Read::read(self, buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Err(CourierError::with_message(
                        ErrorKind::WouldBlock,
                        e.to_string(),
                    ));
                }
                result => return result.map_err(Into::into),
            }
        }
    }
}
