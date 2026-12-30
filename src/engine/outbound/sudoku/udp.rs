use super::*;
use crate::protocol::Address;
use std::io::BufRead;
use stream_udp::{DatagramStream, Reply, remaining};

pub(super) struct Association {
    tunnel: Tunnel,
    header: Box<[u8]>,
    received: bytes::BytesMut,
    last: Instant,
}

impl Drop for Association {
    fn drop(&mut self) {
        let websocket = match self.tunnel.options.mask {
            HttpMask::WebSocket { .. } => true,
            HttpMask::StreamOne { .. } => false,
            _ => return,
        };
        if self.tunnel.failed
            || self
                .tunnel
                .set_write_timeout(Some(Duration::from_millis(100)))
                .is_err()
        {
            return;
        }
        // No replies remain after the association is dropped. WebSocket needs
        // a full Close here, while stream-one ends its chunked HTTP upload.
        if websocket {
            let _ = self.tunnel.shutdown(Shutdown::Both);
        } else {
            let _ = self.tunnel.finish_write();
        }
    }
}

impl Association {
    pub fn open(proxy: &SudokuOutbound, target: &TargetAddr, end: Instant) -> Result<Self> {
        if !proxy.options.udp {
            return Err(Error::config("Sudoku UDP disabled"));
        }
        let address = AddressRef::from(target);
        let size = address.serialized_len();
        if !(5..=259).contains(&size) {
            return Err(invalid().into());
        }
        let mut header = Vec::with_capacity(4 + size);
        header.extend_from_slice(&(size as u16).to_be_bytes());
        header.extend_from_slice(&[0; 2]);
        address.write_to_vec(&mut header).map_err(|_| invalid())?;
        let tunnel = proxy.open(&CancellationToken::new(), None, end)?;
        Ok(Self {
            tunnel,
            header: header.into_boxed_slice(),
            received: bytes::BytesMut::new(),
            last: Instant::now(),
        })
    }

    fn take(&mut self, target: &TargetAddr) -> Result<Option<Reply>> {
        let data = &self.received;
        if data.len() < 4 {
            return Ok(None);
        }
        let addr = u16::from_be_bytes([data[0], data[1]]) as usize;
        let size = u16::from_be_bytes([data[2], data[3]]) as usize;
        if !(5..=259).contains(&addr) {
            return Err(invalid().into());
        }
        let end = 4 + addr + size;
        if data.len() < end {
            return Ok(None);
        }
        let (source, n) = Address::read_from(&data[4..4 + addr]).map_err(|_| invalid())?;
        let source = TargetAddr::from(source);
        if n != addr
            || !udp_sessions::matches_source(target, &source)
            || size > source.udp_payload_limit()
        {
            return Err(invalid().into());
        }
        let payload = self.received.split_to(end).freeze().slice(4 + addr..);
        self.last = Instant::now();
        Ok(Some(Reply {
            source: Some(source),
            payload,
        }))
    }
}

impl DatagramStream for Association {
    fn last_activity(&self) -> Instant {
        self.last
    }
    fn send(&mut self, data: &[u8], end: Instant) -> Result<()> {
        self.header[2..4].copy_from_slice(
            &u16::try_from(data.len())
                .map_err(|_| invalid())?
                .to_be_bytes(),
        );
        // Even an empty datagram has a header. Subsequent records share the
        // original deadline and carry only the remaining application bytes.
        let mut sent = self.tunnel.write_record(&self.header, data, Some(end))?;
        while sent < data.len() {
            sent += self.tunnel.write_record(&[], &data[sent..], Some(end))?;
        }
        self.last = Instant::now();
        Ok(())
    }
    fn receive(&mut self, target: &TargetAddr, end: Instant) -> Result<Option<Reply>> {
        let timeout = remaining(end)?.min(crate::common::stream::RELAY_READ_POLL);
        if let Some(reply) = self.take(target)? {
            return Ok(Some(reply));
        }
        self.tunnel.set_read_timeout(Some(timeout))?;
        match self.tunnel.fill_buf() {
            Ok([]) => Err(Error::network("Sudoku UDP tunnel closed")),
            Ok(bytes) => {
                let n = bytes.len();
                self.received.extend_from_slice(bytes);
                self.tunnel.consume(n);
                self.take(target)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }
}
