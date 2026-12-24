//! Synchronous NETLINK_ROUTE requests. A private socket pins cleanup to the
//! original network namespace even if the guard moves to another thread.
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

pub(super) const NEWROUTE: u16 = 24;
pub(super) const DELROUTE: u16 = 25;
pub(super) const GETROUTE: u16 = 26;
pub(super) const NEWRULE: u16 = 32;
pub(super) const DELRULE: u16 = 33;
pub(super) const GETRULE: u16 = 34;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const DUMP_INTR: u16 = 16;
const DUMP: u16 = 0x300;
const CREATE_EXCL: u16 = 0x600;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const HEADER: usize = 16;
const BODY: usize = 12; // Both rtmsg and fib_rule_hdr.
const TIMEOUT: Duration = Duration::from_secs(2);

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Malformed routing netlink response",
    )
}

fn word(data: &[u8]) -> u32 {
    u32::from_ne_bytes(data[..4].try_into().unwrap())
}

fn short(data: &[u8]) -> u16 {
    u16::from_ne_bytes(data[..2].try_into().unwrap())
}

pub(super) struct Message<'a> {
    pub kind: u16,
    pub header: &'a [u8],
    attrs: &'a [u8],
}

impl Message<'_> {
    pub fn attr(&self, key: u16) -> io::Result<Option<u32>> {
        let mut bytes = self.attrs;
        while !bytes.is_empty() {
            if bytes.len() < 4 {
                return Err(malformed());
            }
            let len = usize::from(short(bytes));
            if !(4..=bytes.len()).contains(&len) {
                return Err(malformed());
            }
            if short(&bytes[2..]) & 0x3fff == key {
                if len != 8 {
                    return Err(malformed());
                }
                return Ok(Some(word(&bytes[4..])));
            }
            bytes = bytes.get(len.next_multiple_of(4)..).ok_or_else(malformed)?;
        }
        Ok(None)
    }
}

pub(super) struct Request(Vec<u8>);

impl Request {
    pub fn new(kind: u16, family: u8) -> Self {
        let flags = REQUEST
            | match kind {
                NEWROUTE | NEWRULE => ACK | CREATE_EXCL,
                DELROUTE | DELRULE => ACK,
                _ => 0,
            };
        let mut bytes = vec![0; HEADER + BODY];
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes[HEADER] = family;
        Self(bytes)
    }

    pub fn header(&mut self) -> &mut [u8] {
        &mut self.0[HEADER..HEADER + BODY]
    }

    pub fn attr(&mut self, key: u16, data: &[u8]) {
        // Callers only supply fixed-width addresses, masks and scalar values.
        self.0
            .extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        self.0.extend_from_slice(&key.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }

    pub fn number(&mut self, key: u16, value: u32) {
        self.attr(key, &value.to_ne_bytes());
    }
}

#[derive(Debug)]
pub(super) struct Netlink {
    socket: Socket,
    seq: u32,
}

impl Netlink {
    pub fn open() -> io::Result<Self> {
        let socket = Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::RAW,
            Some(Protocol::from(libc::NETLINK_ROUTE)),
        )?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        Ok(Self { socket, seq: 0 })
    }

    pub fn dump(
        &mut self,
        kind: u16,
        family: u8,
        inspect: impl FnMut(Message<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut request = Request::new(kind, family);
        request.0[6..8].copy_from_slice(&(REQUEST | DUMP).to_ne_bytes());
        self.run(request, inspect)
    }

    pub fn run(
        &mut self,
        mut request: Request,
        mut inspect: impl FnMut(Message<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let fd = self.socket.as_raw_fd();
        self.seq = self.seq.wrapping_add(1);
        let bytes = &mut request.0;
        let len = bytes.len() as u32;
        bytes[..4].copy_from_slice(&len.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.seq.to_ne_bytes());
        // SAFETY: zero is valid for every field. Port ID and groups zero address the kernel.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as _;
        let size = size_of_val(&addr) as libc::socklen_t;
        // SAFETY: both buffers are initialized and remain live for the call.
        let sent = unsafe {
            libc::sendto(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
                std::ptr::from_ref(&addr).cast(),
                size,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let end = Instant::now() + TIMEOUT;
        let dump = short(&bytes[6..]) & DUMP == DUMP;
        let mut buf = vec![0u8; if dump { 65536 } else { 8192 }];
        loop {
            if Instant::now() >= end {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut actual = size;
            // SAFETY: recvfrom may write at most buf.len() and one sockaddr_nl.
            // MSG_TRUNC exposes oversized messages before any bytes are parsed.
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC,
                    std::ptr::from_mut(&mut addr).cast(),
                    &mut actual,
                )
            };
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if actual != size || addr.nl_pid != 0 || addr.nl_family != libc::AF_NETLINK as _ {
                continue;
            }
            let mut messages = buf.get(..n as usize).ok_or_else(malformed)?;
            while !messages.is_empty() {
                if messages.len() < HEADER {
                    return Err(malformed());
                }
                let len = word(messages) as usize;
                if !(HEADER..=messages.len()).contains(&len) {
                    return Err(malformed());
                }
                let packet = &messages[..len];
                messages = messages
                    .get(len.next_multiple_of(4)..)
                    .ok_or_else(malformed)?;
                if word(&packet[8..]) != self.seq {
                    continue;
                }
                if short(&packet[6..]) & DUMP_INTR != 0 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let kind = short(&packet[4..]);
                let data = &packet[HEADER..];
                if matches!(kind, NLMSG_DONE | NLMSG_ERROR) {
                    if data.len() < 4 {
                        return Err(malformed());
                    }
                    let code = word(data) as i32;
                    if code < 0 {
                        return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                    }
                    if code != 0 || (kind == NLMSG_DONE) != dump {
                        return Err(malformed());
                    }
                    return Ok(());
                }
                if data.len() < BODY || !matches!(kind, NEWRULE | NEWROUTE) {
                    return Err(malformed());
                }
                inspect(Message {
                    kind,
                    header: &data[..BODY],
                    attrs: &data[BODY..],
                })?;
                if !dump {
                    return Ok(());
                }
            }
        }
    }
}
