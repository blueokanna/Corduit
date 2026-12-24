//! Vision framing runs inside the authenticated VLESS stream. END keeps TLS
//! in that direction. DIRECT switches only that direction to the same TCP
//! socket after the final encrypted block, including its padding, drains.
mod inner;
mod record;
#[cfg(test)]
pub(crate) mod tests;

use inner::{ClientRecords, ServerHello};
pub(crate) use record::RecordReader;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

pub(crate) const CONTINUE: u8 = 0;
pub(crate) const END: u8 = 1;
pub(crate) const DIRECT: u8 = 2;
const MAX_CONTENT: usize = 8192 - 21 - 255;
const TLS_PLAINTEXT: usize = 16_384;

pub(crate) struct Vision {
    socket: Arc<TcpStream>,
    uuid: [u8; 16],
    serving: bool,
    pub(crate) allow_direct: bool,
    client: ClientRecords,
    server: ServerHello,
    sent: u8,
    write_command: u8,
    read_command: u8,
    first: bool,
    buffered: Vec<u8>,
    pos: usize,
    end: usize,
    content: usize,
    padding: usize,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Vision {
    pub(crate) fn server(socket: Arc<TcpStream>, uuid: [u8; 16], tcp: bool) -> Self {
        Self {
            serving: true,
            allow_direct: tcp,
            ..Self::new(socket, uuid)
        }
    }

    pub(crate) fn new(socket: Arc<TcpStream>, uuid: [u8; 16]) -> Self {
        Self {
            socket,
            uuid,
            serving: false,
            allow_direct: false,
            client: ClientRecords::default(),
            server: ServerHello::default(),
            sent: 0,
            write_command: CONTINUE,
            read_command: CONTINUE,
            first: true,
            buffered: Vec::new(),
            pos: 0,
            end: 0,
            content: 0,
            padding: 0,
        }
    }

    pub(crate) fn direct_write(&self) -> bool {
        self.write_command == DIRECT
    }

    fn can_switch(&self) -> bool {
        self.allow_direct && self.client.eligible() && self.server.eligible()
    }

    pub(crate) fn write(&mut self, tls: &mut impl Write, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        match self.write_command {
            DIRECT => return (&*self.socket).write(data),
            END => return tls.write(data),
            _ => (),
        }
        let chunk = &data[..data.len().min(MAX_CONTENT)];
        let application = self.allow_direct
            && if self.serving {
                self.server.observe(chunk)
            } else {
                self.client.observe(chunk)
            };
        let command = if application && self.can_switch() {
            DIRECT
        } else if application
            || self.sent >= 7
                && (!self.allow_direct || self.client.rejected() || self.server.rejected())
        {
            END
        } else {
            CONTINUE
        };
        let random = getrandom::u32().map_err(io::Error::other)? as usize;
        let padding = if self.client.eligible() && chunk.len() < 900 {
            900 - chunk.len() + random % 500
        } else {
            random % 256
        };
        let mut block = Vec::with_capacity(21 + chunk.len() + padding);
        if self.sent == 0 {
            block.extend_from_slice(&self.uuid);
        }
        block.push(command);
        block.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        block.extend_from_slice(&(padding as u16).to_be_bytes());
        block.extend_from_slice(chunk);
        block.resize(block.len() + padding, 0);
        tls.write_all(&block)?;
        if command == DIRECT {
            tls.flush()?;
        }
        self.sent = self.sent.saturating_add(1);
        self.write_command = command;
        Ok(chunk.len())
    }

    // Both backends deliver at most one TLS plaintext record per read. Keep
    // its entire tail here, including any bytes after END or DIRECT.
    fn fill(&mut self, tls: &mut impl Read, need: usize, budget: &mut usize) -> io::Result<bool> {
        // Compact only on refill. Many small frames can share one TLS record.
        while self.end - self.pos < need {
            if self.pos != 0 {
                self.buffered.copy_within(self.pos..self.end, 0);
                self.end -= self.pos;
                self.pos = 0;
            }
            if *budget == 0 {
                return Err(crate::common::stream::yield_read());
            }
            *budget -= 1;
            if self.buffered.len() - self.end < TLS_PLAINTEXT {
                self.buffered.resize(self.end + TLS_PLAINTEXT, 0);
            }
            let n = tls.read(&mut self.buffered[self.end..self.end + TLS_PLAINTEXT])?;
            if n == 0 {
                if self.end == 0 && !self.first {
                    return Ok(false);
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.end += n;
        }
        Ok(true)
    }

    pub(crate) fn read(&mut self, tls: &mut impl Read, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut budget = 16;
        for _ in 0..16 {
            if self.content > 0 {
                let n = self.content.min(out.len());
                out[..n].copy_from_slice(&self.buffered[self.pos..self.pos + n]);
                self.pos += n;
                self.content -= n;
                return Ok(n);
            }
            self.pos += std::mem::take(&mut self.padding);
            if self.read_command != CONTINUE {
                if self.pos < self.end {
                    self.content = self.end - self.pos;
                    continue;
                }
                if !self.buffered.is_empty() {
                    self.buffered = Vec::new();
                    self.pos = 0;
                    self.end = 0;
                }
                return if self.read_command == DIRECT {
                    (&*self.socket).read(out)
                } else {
                    tls.read(out)
                };
            }
            let offset = if self.first { 16 } else { 0 };
            let header = offset + 5;
            if !self.fill(tls, header, &mut budget)? {
                return Ok(0);
            }
            let frame = &self.buffered[self.pos..self.end];
            if self.first && !crate::crypto::util::ct_eq(&frame[..16], &self.uuid) {
                return Err(invalid("Invalid Vision UUID"));
            }
            let meta = &frame[offset..header];
            let command = meta[0];
            let content = u16::from_be_bytes([meta[1], meta[2]]) as usize;
            let padding = u16::from_be_bytes([meta[3], meta[4]]) as usize;
            if command > DIRECT || content + padding > u16::MAX as usize {
                return Err(invalid("Invalid Vision command or block length"));
            }
            self.fill(tls, header + content + padding, &mut budget)?;
            self.pos += header;
            if self.allow_direct {
                let bytes = &self.buffered[self.pos..self.pos + content];
                if self.serving {
                    self.client.observe(bytes);
                } else {
                    self.server.observe(bytes);
                }
            }
            if command == DIRECT && !self.can_switch() {
                return Err(invalid("Vision DIRECT without eligible inner TLS 1.3"));
            }
            self.first = false;
            self.read_command = command;
            self.content = content;
            self.padding = padding;
        }
        Err(crate::common::stream::yield_read())
    }
}
