//! Reliable control stream underneath TLS. See the OpenVPN network protocol
//! description at <https://build.openvpn.net/doxygen/network_protocol.html>.

use super::data::DATA_V2;
use super::protection::{Keys, Protection};
use super::transport::{POLL, Transport};
use super::{IpLink, Setup};
use crate::engine::error::{Error, Result};
use courierust::{courierust_error as tls_io, courierust_io};
use parking_lot::Mutex;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HARD_CLIENT: u8 = 7 << 3;
const HARD_SERVER: u8 = 8 << 3;
const CONTROL: u8 = 4 << 3;
const ACK: u8 = 5 << 3;
const SOFT_RESET: u8 = 3 << 3;
const WINDOW: usize = 4;
const FRAGMENT: usize = 1024;
const MAX_BUFFER: usize = 65536;

struct Sent {
    id: u32,
    bytes: Vec<u8>,
    retry: Instant,
    delay: Duration,
    expires: Instant,
}

struct Packet<'a> {
    opcode: u8,
    sender: [u8; 8],
    acks: &'a [[u8; 4]],
    id: Option<u32>,
    payload: &'a [u8],
}

impl<'a> Packet<'a> {
    fn parse(bytes: &'a [u8], local: &[u8; 8]) -> Option<Self> {
        let (&opcode, bytes) = bytes.split_first()?;
        let (sender, bytes) = bytes.split_first_chunk::<8>()?;
        let (&count, bytes) = bytes.split_first()?;
        if count > 8 || *sender == [0; 8] || sender == local {
            return None;
        }
        let (acks, rest) = bytes.split_at_checked(usize::from(count) * 4)?;
        let rest = if count == 0 {
            rest
        } else {
            rest.strip_prefix(local)?
        };
        let (id, payload) = match opcode {
            ACK if count != 0 && rest.is_empty() => (None, rest),
            code if matches!(code, HARD_SERVER | CONTROL) || code & !7 == SOFT_RESET => {
                let (number, payload) = rest.split_first_chunk::<4>()?;
                (Some(u32::from_be_bytes(*number)), payload)
            }
            _ => return None,
        };
        Some(Self {
            opcode,
            sender: *sender,
            acks: acks.as_chunks::<4>().0,
            id,
            payload,
        })
    }
}

struct Control {
    transport: Transport,
    protection: Option<Protection>,
    setup: Option<Setup>,
    local: [u8; 8],
    remote: Option<[u8; 8]>,
    sent: u32,
    expected: u32,
    unacked: VecDeque<Sent>,
    reorder: BTreeMap<u32, Vec<u8>>,
    tls: VecDeque<u8>,
}

// Retransmissions keep the reliability ID and get a fresh outer packet ID.
fn transmit(
    transport: &Transport,
    protection: &mut Option<Protection>,
    packet: &[u8],
) -> Result<()> {
    match protection {
        Some(layer) => transport.send(&layer.seal(packet)?),
        None => transport.send(packet),
    }
}

impl Control {
    fn header(&self, opcode: u8, ack: Option<u32>) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(26);
        bytes.push(opcode);
        bytes.extend_from_slice(&self.local);
        bytes.push(u8::from(ack.is_some()));
        if let Some(id) = ack {
            bytes.extend_from_slice(&id.to_be_bytes());
            bytes.extend_from_slice(&self.remote.expect("acknowledging established session"));
        }
        bytes
    }

    fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        while self.unacked.len() >= WINDOW {
            if self.setup.is_none() {
                return Err(Error::network("OpenVPN control send window full"));
            }
            self.pump()?;
        }
        if let Some(setup) = &self.setup {
            setup.check()?;
        }
        // Include the reset ACK on the first TLS flight too. A stateless
        // server can validate its cookie even if the standalone ACK was lost.
        let mut bytes = self.header(opcode, self.expected.checked_sub(1));
        let id = self.sent;
        self.sent = id
            .checked_add(1)
            .ok_or_else(|| Error::protocol("OpenVPN control key expired"))?;
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(payload);
        transmit(&self.transport, &mut self.protection, &bytes)?;
        if self.transport.udp() {
            let delay = Duration::from_secs(1);
            let now = Instant::now();
            self.unacked.push_back(Sent {
                id,
                bytes,
                retry: now + delay,
                delay,
                expires: now + Duration::from_secs(20),
            });
        }
        Ok(())
    }

    fn retransmit(&mut self) -> Result<()> {
        let now = Instant::now();
        for sent in &mut self.unacked {
            if sent.expires <= now {
                return Err(Error::network("OpenVPN control ACK timed out"));
            }
            if sent.retry <= now {
                transmit(&self.transport, &mut self.protection, &sent.bytes)?;
                sent.delay = (sent.delay * 2).min(Duration::from_secs(4));
                sent.retry = now + sent.delay;
            }
        }
        Ok(())
    }

    fn receive(&mut self, mut bytes: Vec<u8>) -> Result<()> {
        let pending = if let Some(layer) = &mut self.protection {
            let Some(pid) = layer.authenticate(&mut bytes) else {
                return Ok(());
            };
            Some((layer, pid))
        } else {
            None
        };
        let Some(packet) = Packet::parse(&bytes, &self.local) else {
            return Ok(());
        };
        let reset = packet.opcode == HARD_SERVER;
        if let Some(remote) = self.remote {
            if packet.sender != remote {
                return Ok(());
            }
        } else if !reset || packet.id != Some(0) || !packet.acks.contains(&[0; 4]) {
            return Ok(());
        }
        if let Some((layer, pid)) = pending
            && !layer.accept(&pid, reset)
        {
            return Ok(());
        }
        // A soft reset starts a new key ID. It must be authenticated before
        // it can end the current link, including when it arrives out of order.
        if packet.opcode & !7 == SOFT_RESET {
            return Err(Error::protocol("OpenVPN rekey requires reconnect"));
        }
        self.remote = Some(packet.sender);
        self.unacked
            .retain(|sent| !packet.acks.contains(&sent.id.to_be_bytes()));
        let Some(id) = packet.id else { return Ok(()) };
        if (packet.opcode == HARD_SERVER) != (id == 0) || id.saturating_sub(self.expected) >= 8 {
            return Ok(());
        }
        let ack = self.header(ACK, Some(id));
        transmit(&self.transport, &mut self.protection, &ack)?;
        if id < self.expected {
            return Ok(());
        }
        let payload = if id == 0 { &[][..] } else { packet.payload };
        self.reorder.entry(id).or_insert_with(|| payload.to_vec());
        while let Some(chunk) = self.reorder.remove(&self.expected) {
            if self.tls.len() + chunk.len() > MAX_BUFFER {
                return Err(Error::protocol("OpenVPN control buffer exceeded"));
            }
            self.tls.extend(chunk);
            self.expected = self
                .expected
                .checked_add(1)
                .ok_or_else(|| Error::protocol("OpenVPN receive counter expired"))?;
        }
        Ok(())
    }

    fn pump(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(setup) = &self.setup {
            setup.check()?;
        }
        self.retransmit()?;
        if let Some(bytes) = self.transport.recv()? {
            if bytes[0] == DATA_V2 {
                return Ok(Some(bytes));
            }
            self.receive(bytes)?;
        }
        Ok(None)
    }
}

// The TLS reader and writer and the data driver all run on the same
// thread. During setup TLS drives the socket. Once connected the driver
// demultiplexes packets and TLS only reads already queued ciphertext.
#[derive(Clone)]
pub(super) struct Channel(Arc<Mutex<Control>>);

impl Channel {
    pub(super) fn start(
        transport: Transport,
        setup: Setup,
        keys: Option<Arc<Keys>>,
    ) -> Result<Self> {
        let mut local = [0; 8];
        getrandom::fill(&mut local)
            .map_err(|_| Error::network("OpenVPN session entropy unavailable"))?;
        let mut control = Control {
            transport,
            protection: keys.map(Protection::new).transpose()?,
            setup: Some(setup),
            local,
            remote: None,
            sent: 0,
            expected: 0,
            unacked: VecDeque::new(),
            reorder: BTreeMap::new(),
            tls: VecDeque::new(),
        };
        control.send(HARD_CLIENT, &[])?;
        while control.remote.is_none() {
            control.pump()?;
        }
        Ok(Self(Arc::new(Mutex::new(control))))
    }

    pub(super) fn activate(&self) -> Result<[u8; 16]> {
        let mut control = self.0.lock();
        if let Some(setup) = control.setup.take() {
            setup.check()?;
        }
        control.transport.read_timeout(POLL)?;
        let mut sessions = [0; 16];
        sessions[..8].copy_from_slice(&control.local);
        sessions[8..].copy_from_slice(&control.remote.expect("completed reset"));
        Ok(sessions)
    }

    pub(super) fn send_data(&self, packet: &[u8]) -> Result<()> {
        self.0.lock().transport.send(packet)
    }

    pub(super) fn arm(&self, link: &IpLink, delay: Duration) -> Duration {
        // Minimal builds without DriverWake::readable use the UDP socket's
        // read timeout. Never arm a wake socket that cannot be drained.
        #[cfg(not(any(
            test,
            feature = "quic",
            feature = "wireguard",
            feature = "ikev2",
            feature = "tailscale"
        )))]
        if self.0.lock().transport.udp() {
            return POLL;
        }
        link.wake.arm(delay, POLL)
    }

    pub(super) fn poll(&self, link: &IpLink, delay: Duration) -> Result<Option<Vec<u8>>> {
        let mut control = self.0.lock();
        if !control.transport.readable(link, delay)? {
            control.retransmit()?;
            return Ok(None);
        }
        control.pump()
    }
}

impl courierust_io::Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> tls_io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut control = self.0.lock();
        while control.tls.is_empty() {
            if control.setup.is_none() {
                return Err(tls_io::Error::new(tls_io::ErrorKind::WouldBlock));
            }
            control
                .pump()
                .map_err(|e| tls_io::Error::io(e.to_string()))?;
        }
        let n = buf.len().min(control.tls.len());
        for (dst, src) in buf.iter_mut().zip(control.tls.drain(..n)) {
            *dst = src;
        }
        Ok(n)
    }
}

impl courierust_io::Write for Channel {
    fn write(&mut self, bytes: &[u8]) -> tls_io::Result<usize> {
        let mut control = self.0.lock();
        for chunk in bytes.chunks(FRAGMENT) {
            control
                .send(CONTROL, chunk)
                .map_err(|e| tls_io::Error::io(e.to_string()))?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> tls_io::Result<()> {
        Ok(())
    }
}
