//! TPROXY preserves the destination in each IP packet. Never infer it from
//! the wildcard listener or accept a client-supplied forwarding header.
use super::{TransparentInbound, decode_destination};
use crate::engine::error::Result;
use crate::engine::inbound::{
    datagrams::{Client, Datagrams, Protocol},
    session::Session,
    set_ip_flags, set_transparent_socket_options,
};
use crate::engine::outbound::TargetAddr;
use socket2::{Domain, Protocol as IpProtocol, Socket, Type};
use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::ptr;

pub(super) struct Transparent {
    listen: SocketAddr,
}

fn socket(addr: SocketAddr) -> Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::DGRAM,
        Some(IpProtocol::UDP),
    )?;
    if addr.is_ipv6() {
        socket.set_only_v6(!addr.ip().is_unspecified())?;
    }
    set_transparent_socket_options(&socket, addr, "TPROXY UDP")?;
    Ok(socket)
}

fn original_addresses(socket: &Socket, addr: SocketAddr) -> Result<()> {
    set_ip_flags(
        socket,
        addr,
        "UDP original destination",
        libc::IP_RECVORIGDSTADDR,
        libc::IPV6_RECVORIGDSTADDR,
    )
}

pub(super) fn listen(
    addr: SocketAddr,
    inbound: &TransparentInbound,
) -> Result<Datagrams<Transparent>> {
    let socket = socket(addr)?;
    original_addresses(&socket, addr)?;
    socket.bind(&addr.into())?;
    let session = Session {
        label: inbound.mode.inbound_type(),
        tag: inbound.config.tag.clone(),
        port: addr.port(),
        user: None,
        peer: addr,
        router: inbound.router.clone(),
        outbounds: inbound.outbound_manager.clone(),
    };
    Datagrams::start(
        socket.into(),
        Transparent { listen: addr },
        session,
        inbound.ready.clone(),
    )
}

fn unicast(addr: SocketAddr) -> bool {
    addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && match addr.ip() {
            IpAddr::V4(ip) => !ip.is_broadcast() && ip.octets()[0] != 0,
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

impl Protocol for Transparent {
    type Metadata = SocketAddr;

    fn receive(
        &self,
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
        let Some((n, peer, target)) = receive_original(socket, buf)? else {
            return Ok(None);
        };
        // Direct traffic to the listener is not intercepted traffic. Reserve the
        // wildcard port across local interfaces to avoid re-injecting it.
        if !unicast(peer)
            || !unicast(target)
            || peer == target
            || peer.is_ipv4() != target.is_ipv4()
            || (target.port() == self.listen.port()
                && (self.listen.ip().is_unspecified()
                    || target.ip() == self.listen.ip().to_canonical()))
        {
            return Ok(None);
        }
        Ok(Some((n, peer, target)))
    }

    fn decode<'a>(
        &self,
        target: SocketAddr,
        packet: &'a mut [u8],
    ) -> Result<(TargetAddr, &'a [u8])> {
        Ok((TargetAddr::Ip(target), packet))
    }

    fn respond(
        &self,
        client: Client,
        target: &TargetAddr,
        source: &TargetAddr,
        data: &[u8],
    ) -> bool {
        let Client::Socket(peer) = client else {
            return false;
        };
        let TargetAddr::Ip(original) = target else {
            return false;
        };
        source == target && send_reply(*original, peer, data).is_ok_and(|n| n == data.len())
    }
}

fn send_reply(original: SocketAddr, peer: SocketAddr, data: &[u8]) -> Result<usize> {
    // An established transparent UDP socket can steal subsequent intercepted
    // packets from the listener. Keep the reply socket unconnected and short-lived.
    let socket = socket(original)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&original.into())?;
    Ok(socket.send_to(data, &peer.into())?)
}

fn receive_original(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut control = [0usize; 32];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = ptr::from_mut(&mut peer).cast();
    msg.msg_namelen = size_of_val(&peer) as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    // All three buffers remain exclusively borrowed for this call. No pointer
    // returned by the kernel escapes the receive loop.
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = msg.msg_controllen as usize;
    if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
        || n as usize > buf.len()
        || len > size_of_val(&control)
    {
        return Ok(None);
    }
    let Some(peer) = address(&peer, msg.msg_namelen as usize) else {
        return Ok(None);
    };
    // The control array is initialized, including any inter-message padding.
    let bytes = unsafe { std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), len) };
    Ok(destination(bytes).map(|target| (n as usize, peer, target)))
}

fn address(storage: &libc::sockaddr_storage, len: usize) -> Option<SocketAddr> {
    let required = match storage.ss_family as i32 {
        libc::AF_INET => size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
        _ => return None,
    };
    if len != required {
        return None;
    }
    let addr = decode_destination(storage).ok()?;
    Some(SocketAddr::new(addr.ip().to_canonical(), addr.port()))
}

fn destination(mut bytes: &[u8]) -> Option<SocketAddr> {
    let header = unsafe { libc::CMSG_LEN(0) } as usize;
    let mut found = None;
    while !bytes.is_empty() {
        if bytes.len() < size_of::<libc::cmsghdr>() {
            return None;
        }
        // cmsghdr contains only integer fields. Read unaligned to handle a
        // borrowed control slice without imposing an alignment precondition.
        let msg = unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<libc::cmsghdr>()) };
        let length = msg.cmsg_len as usize;
        let payload = bytes.get(header..length)?;
        let family = match (msg.cmsg_level, msg.cmsg_type) {
            (libc::SOL_IP, libc::IP_ORIGDSTADDR) => Some(libc::AF_INET),
            (libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR) => Some(libc::AF_INET6),
            _ => None,
        };
        if let Some(family) = family {
            if found.is_some() || payload.len() > size_of::<libc::sockaddr_storage>() {
                return None;
            }
            let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // Copy only the checked payload into owned, aligned address storage.
            unsafe {
                ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    ptr::from_mut(&mut addr).cast(),
                    payload.len(),
                );
            }
            if addr.ss_family as i32 != family {
                return None;
            }
            found = Some(address(&addr, payload.len())?);
        }
        let space = unsafe { libc::CMSG_SPACE(payload.len() as _) } as usize;
        if space >= bytes.len() {
            break;
        }
        bytes = bytes.get(space..)?;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn recovers_the_kernel_destination_and_rejects_direct_or_truncated_packets() {
        for ip in ["127.0.0.1", "::1"] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 0);
            let receiver = Socket::new(
                Domain::for_address(addr),
                Type::DGRAM,
                Some(IpProtocol::UDP),
            )
            .unwrap();
            original_addresses(&receiver, addr).unwrap();
            receiver.bind(&addr.into()).unwrap();
            let receiver: UdpSocket = receiver.into();
            receiver
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let target = receiver.local_addr().unwrap();
            let client = UdpSocket::bind(addr).unwrap();
            let peer = client.local_addr().unwrap();
            let mut buf = [0; 8];
            client.send_to(&[], target).unwrap();
            assert_eq!(
                receive_original(&receiver, &mut buf).unwrap(),
                Some((0, peer, target))
            );
            client.send_to(b"oversized", target).unwrap();
            assert!(receive_original(&receiver, &mut buf).unwrap().is_none());
            client.send_to(b"direct", target).unwrap();
            assert!(
                Transparent { listen: target }
                    .receive(&receiver, &mut buf)
                    .unwrap()
                    .is_none()
            );
            let plain = UdpSocket::bind(addr).unwrap();
            plain
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client
                .send_to(b"no cmsg", plain.local_addr().unwrap())
                .unwrap();
            assert!(receive_original(&plain, &mut buf).unwrap().is_none());
        }
    }

    #[test]
    fn rejects_duplicate_incomplete_and_mismatched_control_messages() {
        let header = unsafe { libc::CMSG_LEN(0) } as usize;
        let size = size_of::<libc::sockaddr_in>();
        let mut bytes = vec![0u8; unsafe { libc::CMSG_SPACE(size as _) } as usize];
        let mut msg: libc::cmsghdr = unsafe { std::mem::zeroed() };
        msg.cmsg_level = libc::SOL_IP;
        msg.cmsg_type = libc::IP_ORIGDSTADDR;
        msg.cmsg_len = (header + size) as _;
        unsafe {
            ptr::write_unaligned(bytes.as_mut_ptr().cast(), msg);
        }
        bytes[header..header + 2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        bytes[header + 2..header + 4].copy_from_slice(&53u16.to_be_bytes());
        bytes[header + 4..header + 8].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(destination(&bytes), Some("192.0.2.1:53".parse().unwrap()));
        for length in 0..header + size {
            assert!(destination(&bytes[..length]).is_none());
        }
        assert!(destination(&bytes.repeat(2)).is_none());
        bytes[header..header + 2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        assert!(destination(&bytes).is_none());
    }

    #[test]
    #[ignore = "requires permission for IP_TRANSPARENT on Linux or Android"]
    fn replies_use_the_original_source_and_release_the_socket() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let client = UdpSocket::bind(bind).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let peer = client.local_addr().unwrap();
            let original = UdpSocket::bind(bind).unwrap().local_addr().unwrap();
            for packet in [b"a".as_slice(), b"later", b""] {
                let mut buf = [0; 32];
                assert_eq!(send_reply(original, peer, packet).unwrap(), packet.len());
                let (n, from) = client.recv_from(&mut buf).unwrap();
                assert_eq!(from, original);
                assert_eq!(&buf[..n], packet);
            }
            let _released = UdpSocket::bind(original).unwrap();
        }
    }
}
