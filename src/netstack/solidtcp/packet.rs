//! Packet parsing and building using smoltcp wire types

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::netstack::solidtcp::error::{Result, SolidTcpError};
use smoltcp::wire::{
    IpAddress, IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket,
};

pub const DEFAULT_MTU: usize = 1400;
pub const DEFAULT_MSS_V4: u16 = 1360;
pub const DEFAULT_MSS_V6: u16 = 1340;

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
}

impl TcpFlags {
    pub fn syn_only() -> Self {
        Self {
            syn: true,
            ..Default::default()
        }
    }
    pub fn syn_ack() -> Self {
        Self {
            syn: true,
            ack: true,
            ..Default::default()
        }
    }
    pub fn ack_only() -> Self {
        Self {
            ack: true,
            ..Default::default()
        }
    }
    pub fn fin_ack() -> Self {
        Self {
            fin: true,
            ack: true,
            ..Default::default()
        }
    }
    pub fn rst_ack() -> Self {
        Self {
            rst: true,
            ack: true,
            ..Default::default()
        }
    }
    pub fn rst_only() -> Self {
        Self {
            rst: true,
            ..Default::default()
        }
    }
    pub fn psh_ack() -> Self {
        Self {
            psh: true,
            ack: true,
            ..Default::default()
        }
    }

    pub fn to_byte(&self) -> u8 {
        let mut flags = 0u8;
        if self.fin {
            flags |= 0x01;
        }
        if self.syn {
            flags |= 0x02;
        }
        if self.rst {
            flags |= 0x04;
        }
        if self.psh {
            flags |= 0x08;
        }
        if self.ack {
            flags |= 0x10;
        }
        flags
    }
}

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub version: IpVersion,
    /// Six high bits of the IP traffic class. Excludes ECN.
    pub dscp: u8,
    pub src_addr: IpAddr,
    pub dst_addr: IpAddr,
    pub protocol: IpProtocol,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub transport: TransportInfo,
}

#[derive(Debug, Clone)]
pub enum TransportInfo {
    Tcp(TcpInfo),
    Udp(UdpInfo),
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone)]
pub struct TcpInfo {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload_len: usize,
}

#[derive(Debug, Clone)]
pub struct UdpInfo {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_len: usize,
}

impl ParsedPacket {
    pub fn src_socket(&self) -> Option<SocketAddr> {
        match &self.transport {
            TransportInfo::Tcp(t) => Some(SocketAddr::new(self.src_addr, t.src_port)),
            TransportInfo::Udp(u) => Some(SocketAddr::new(self.src_addr, u.src_port)),
            _ => None,
        }
    }

    pub fn dst_socket(&self) -> Option<SocketAddr> {
        match &self.transport {
            TransportInfo::Tcp(t) => Some(SocketAddr::new(self.dst_addr, t.dst_port)),
            TransportInfo::Udp(u) => Some(SocketAddr::new(self.dst_addr, u.dst_port)),
            _ => None,
        }
    }

    pub fn is_tcp_syn(&self) -> bool {
        matches!(&self.transport, TransportInfo::Tcp(t) if t.flags.syn && !t.flags.ack)
    }

    /// Conventional UDP/53 only. Configurable TUN interception is decided by the stack.
    pub fn is_dns(&self) -> bool {
        matches!(
            &self.transport,
            TransportInfo::Udp(u)
                if u.dst_port
                    == {
                        #[cfg(feature = "std")]
                        {
                            super::dns::DEFAULT_DNS_PORT
                        }
                        #[cfg(not(feature = "std"))]
                        {
                            53
                        }
                    }
        )
    }
}

/// Parse an IP packet
pub fn parse_packet(data: &[u8]) -> Result<ParsedPacket> {
    if data.is_empty() {
        return Err(SolidTcpError::PacketTooShort {
            expected: 1,
            actual: 0,
        });
    }

    let version = (data[0] >> 4) & 0x0F;
    match version {
        4 => parse_ipv4(data),
        6 => parse_ipv6(data),
        _ => Err(SolidTcpError::InvalidIpVersion(version)),
    }
}

pub(super) fn ipv4_packet(data: &[u8]) -> Result<Ipv4Packet<&[u8]>> {
    if data.len() < 20 {
        return Err(SolidTcpError::PacketTooShort {
            expected: 20,
            actual: data.len(),
        });
    }
    let ihl = ((data[0] & 0x0F) as usize) * 4;
    let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    if ihl < 20 || total_len < ihl || total_len > data.len() {
        return Err(SolidTcpError::InvalidPacket(
            "Invalid IPv4 header or total length".into(),
        ));
    }
    let pkt = Ipv4Packet::new_checked(&data[..total_len])
        .map_err(|e| SolidTcpError::InvalidPacket(format!("IPv4: {}", e)))?;

    if !pkt.verify_checksum() {
        return Err(SolidTcpError::InvalidPacket(
            "Invalid IPv4 header checksum".into(),
        ));
    }
    Ok(pkt)
}

fn parse_ipv4(data: &[u8]) -> Result<ParsedPacket> {
    let pkt = ipv4_packet(data)?;
    if pkt.more_frags() || pkt.frag_offset() != 0 {
        return Err(SolidTcpError::InvalidPacket(
            "Invalid or fragmented IPv4 datagram".into(),
        ));
    }
    let payload = pkt.payload();
    let protocol = pkt.next_header();

    let src = pkt.src_addr();
    let dst = pkt.dst_addr();
    let transport = parse_transport(
        protocol,
        payload,
        IpAddress::Ipv4(src),
        IpAddress::Ipv4(dst),
    )?;

    Ok(ParsedPacket {
        version: IpVersion::Ipv4,
        dscp: data[1] >> 2,
        src_addr: IpAddr::V4(src),
        dst_addr: IpAddr::V4(dst),
        protocol,
        payload_offset: usize::from(pkt.header_len()),
        payload_len: payload.len(),
        transport,
    })
}

pub(super) fn ipv6_packet(data: &[u8]) -> Result<Ipv6Packet<&[u8]>> {
    if data.len() < 40 {
        return Err(SolidTcpError::PacketTooShort {
            expected: 40,
            actual: data.len(),
        });
    }
    let total_len = 40usize + usize::from(u16::from_be_bytes([data[4], data[5]]));
    if total_len > data.len() {
        return Err(SolidTcpError::InvalidPacket(
            "Truncated IPv6 payload".into(),
        ));
    }
    Ipv6Packet::new_checked(&data[..total_len])
        .map_err(|e| SolidTcpError::InvalidPacket(format!("IPv6: {}", e)))
}

pub(super) struct Ipv6Headers {
    pub(super) next: u8,
    pub(super) offset: usize,
    pub(super) next_field: usize,
}

pub(super) fn ipv6_headers(mut next: u8, mut payload: &[u8]) -> Result<Ipv6Headers> {
    let mut offset = 40;
    let mut next_field = 6;
    let mut fragment = false;
    let mut routing = false;
    let mut destinations = 0;
    // RFC 8200 permits Hop-by-Hop only at the start and Destination Options twice.
    while matches!(next, 0 | 43 | 44 | 60) {
        if payload.len() < 8 || (next == 0 && offset != 40) {
            return Err(SolidTcpError::InvalidPacket(
                "Invalid IPv6 extension chain".into(),
            ));
        }
        let len = if next == 44 {
            // Atomic fragments carry a complete transport datagram (RFC 6946).
            if fragment {
                return Err(SolidTcpError::InvalidPacket(
                    "Multiple IPv6 Fragment headers".into(),
                ));
            }
            if u16::from_be_bytes([payload[2], payload[3]]) & 0xfff9 != 0 {
                break;
            }
            fragment = true;
            8
        } else {
            let len = (usize::from(payload[1]) + 1) * 8;
            if len > payload.len() {
                return Err(SolidTcpError::InvalidPacket(
                    "Truncated IPv6 extension".into(),
                ));
            }
            if next == 43 {
                if payload[3] != 0 || routing || fragment {
                    return Err(SolidTcpError::InvalidPacket(
                        "Unsupported IPv6 routing header".into(),
                    ));
                }
                routing = true;
            } else {
                if next == 60 {
                    destinations += 1;
                    if destinations > 2 {
                        return Err(SolidTcpError::InvalidPacket(
                            "Too many IPv6 destination headers".into(),
                        ));
                    }
                }
                validate_ipv6_options(&payload[2..len])?;
            }
            len
        };
        next = payload[0];
        next_field = offset;
        offset += len;
        payload = &payload[len..];
    }
    Ok(Ipv6Headers {
        next,
        offset,
        next_field,
    })
}

fn parse_ipv6(data: &[u8]) -> Result<ParsedPacket> {
    let pkt = ipv6_packet(data)?;
    let Ipv6Headers {
        next,
        offset,
        next_field,
    } = ipv6_headers(pkt.next_header().into(), pkt.payload())?;
    if next == 44 {
        debug_assert_eq!(data[next_field], 44);
        return Err(SolidTcpError::InvalidPacket(
            "IPv6 fragment requires reassembly".into(),
        ));
    }
    let payload = &pkt.payload()[offset - 40..];
    let protocol = IpProtocol::from(next);
    let src = pkt.src_addr();
    let dst = pkt.dst_addr();
    let transport = parse_transport(
        protocol,
        payload,
        IpAddress::Ipv6(src),
        IpAddress::Ipv6(dst),
    )?;

    Ok(ParsedPacket {
        version: IpVersion::Ipv6,
        dscp: ((data[0] & 15) << 2) | (data[1] >> 6),
        src_addr: IpAddr::V6(src),
        dst_addr: IpAddr::V6(dst),
        protocol,
        payload_offset: offset,
        payload_len: payload.len(),
        transport,
    })
}

fn validate_ipv6_options(mut options: &[u8]) -> Result<()> {
    while let Some((&kind, rest)) = options.split_first() {
        if kind == 0 {
            options = rest;
            continue;
        }
        // Only unknown options with action bits 00 can be skipped.
        if kind & 0xc0 != 0 || rest.is_empty() || usize::from(rest[0]) >= rest.len() {
            return Err(SolidTcpError::InvalidPacket(
                "Invalid or mandatory IPv6 option".into(),
            ));
        }
        options = &rest[1 + usize::from(rest[0])..];
    }
    Ok(())
}

fn parse_transport(
    protocol: IpProtocol,
    payload: &[u8],
    src: IpAddress,
    dst: IpAddress,
) -> Result<TransportInfo> {
    match protocol {
        IpProtocol::Tcp => parse_tcp(payload, &src, &dst),
        IpProtocol::Udp => parse_udp(payload, &src, &dst),
        IpProtocol::Icmp | IpProtocol::Icmpv6 => Ok(TransportInfo::Icmp),
        _ => Ok(TransportInfo::Other(protocol.into())),
    }
}

fn parse_tcp(data: &[u8], src: &IpAddress, dst: &IpAddress) -> Result<TransportInfo> {
    let pkt = TcpPacket::new_checked(data)
        .map_err(|e| SolidTcpError::InvalidPacket(format!("TCP: {}", e)))?;
    if !pkt.verify_checksum(src, dst) {
        return Err(SolidTcpError::InvalidPacket("Invalid TCP checksum".into()));
    }

    let header_len = pkt.header_len() as usize;
    let mut mss = None;

    let mut options = data
        .get(20..header_len)
        .ok_or_else(|| SolidTcpError::InvalidPacket("Invalid TCP header length".into()))?;
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            _ => {
                let len = usize::from(options.get(1).copied().unwrap_or(0));
                if len < 2 || len > options.len() || (kind == 2 && len != 4) {
                    return Err(SolidTcpError::InvalidPacket(
                        "Invalid TCP option length".into(),
                    ));
                }
                if kind == 2 {
                    mss = Some(u16::from_be_bytes([options[2], options[3]]));
                }
                options = &options[len..];
            }
        }
    }

    Ok(TransportInfo::Tcp(TcpInfo {
        src_port: pkt.src_port(),
        dst_port: pkt.dst_port(),
        seq: pkt.seq_number().0 as u32,
        ack: pkt.ack_number().0 as u32,
        flags: TcpFlags {
            fin: pkt.fin(),
            syn: pkt.syn(),
            rst: pkt.rst(),
            psh: pkt.psh(),
            ack: pkt.ack(),
        },
        window: pkt.window_len(),
        mss,
        payload_len: data.len().saturating_sub(header_len),
    }))
}

fn parse_udp(data: &[u8], src: &IpAddress, dst: &IpAddress) -> Result<TransportInfo> {
    let pkt = UdpPacket::new_checked(data)
        .map_err(|e| SolidTcpError::InvalidPacket(format!("UDP: {}", e)))?;
    // smoltcp treats zero as an omitted checksum for both families. RFC 8200
    // requires a checksum for ordinary IPv6 UDP traffic handled by this stack.
    if (matches!(src, IpAddress::Ipv6(_)) && pkt.checksum() == 0) || !pkt.verify_checksum(src, dst)
    {
        return Err(SolidTcpError::InvalidPacket("Invalid UDP checksum".into()));
    }

    Ok(TransportInfo::Udp(UdpInfo {
        src_port: pkt.src_port(),
        dst_port: pkt.dst_port(),
        payload_len: pkt.payload().len(),
    }))
}

/// Build IPv4 TCP packet
#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    payload: &[u8],
    mss: Option<u16>,
) -> Vec<u8> {
    build_ipv4_tcp_parts(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        [payload, &[]],
        mss,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_ipv4_tcp_parts(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    payload: [&[u8]; 2],
    mss: Option<u16>,
) -> Vec<u8> {
    let tcp_opts_len = if flags.syn && mss.is_some() { 4 } else { 0 };
    let tcp_hdr_len = 20usize + tcp_opts_len;
    let payload_len = payload[0]
        .len()
        .checked_add(payload[1].len())
        .expect("TCP payload length overflow");
    let total_len = 20usize
        .checked_add(tcp_hdr_len)
        .and_then(|length| length.checked_add(payload_len))
        .expect("IPv4 packet length overflow");
    assert!(
        total_len <= usize::from(u16::MAX),
        "IPv4 TCP packet exceeds the 16-bit total length field"
    );
    let mut pkt = Vec::with_capacity(total_len);
    pkt.resize(20 + tcp_hdr_len, 0);

    // IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());

    // DF is set below, so no fragment reassembly can depend on this field.
    // Keeping it zero also makes the codec usable on targets without hardware
    // atomic operations.
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_cksum = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // TCP header
    let tcp_start = 20;
    pkt[tcp_start..tcp_start + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[tcp_start + 2..tcp_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[tcp_start + 4..tcp_start + 8].copy_from_slice(&seq.to_be_bytes());
    pkt[tcp_start + 8..tcp_start + 12].copy_from_slice(&ack.to_be_bytes());
    pkt[tcp_start + 12] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[tcp_start + 13] = flags.to_byte();
    pkt[tcp_start + 14..tcp_start + 16].copy_from_slice(&window.to_be_bytes());

    if flags.syn
        && let Some(mss_val) = mss
    {
        pkt[tcp_start + 20] = 2;
        pkt[tcp_start + 21] = 4;
        pkt[tcp_start + 22..tcp_start + 24].copy_from_slice(&mss_val.to_be_bytes());
    }

    pkt.extend_from_slice(payload[0]);
    pkt.extend_from_slice(payload[1]);
    let tcp_cksum = tcp_checksum(&src_ip.octets(), &dst_ip.octets(), &pkt[tcp_start..]);
    pkt[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_cksum.to_be_bytes());

    pkt
}

/// Build an IPv6 TCP packet.
///
/// The IPv6 header carries no checksum of its own, so the only thing that
/// differs from the IPv4 builder is the 40-byte header and the pseudo-header
/// the TCP checksum is computed over.
#[allow(clippy::too_many_arguments)]
pub fn build_ipv6_tcp(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    payload: &[u8],
    mss: Option<u16>,
) -> Vec<u8> {
    build_ipv6_tcp_parts(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        [payload, &[]],
        mss,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_ipv6_tcp_parts(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    payload: [&[u8]; 2],
    mss: Option<u16>,
) -> Vec<u8> {
    let tcp_opts_len = if flags.syn && mss.is_some() { 4 } else { 0 };
    let tcp_hdr_len = 20usize + tcp_opts_len;
    let payload_len = payload[0]
        .len()
        .checked_add(payload[1].len())
        .expect("TCP payload length overflow");
    let tcp_len = tcp_hdr_len
        .checked_add(payload_len)
        .expect("IPv6 TCP payload length overflow");
    assert!(
        tcp_len <= usize::from(u16::MAX),
        "IPv6 TCP packet exceeds the 16-bit payload length field"
    );
    let mut pkt = Vec::with_capacity(40 + tcp_len);
    pkt.resize(40 + tcp_hdr_len, 0);

    // IPv6 header
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    // TCP header
    let tcp_start = 40;
    pkt[tcp_start..tcp_start + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[tcp_start + 2..tcp_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[tcp_start + 4..tcp_start + 8].copy_from_slice(&seq.to_be_bytes());
    pkt[tcp_start + 8..tcp_start + 12].copy_from_slice(&ack.to_be_bytes());
    pkt[tcp_start + 12] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[tcp_start + 13] = flags.to_byte();
    pkt[tcp_start + 14..tcp_start + 16].copy_from_slice(&window.to_be_bytes());

    if flags.syn
        && let Some(mss_val) = mss
    {
        pkt[tcp_start + 20] = 2;
        pkt[tcp_start + 21] = 4;
        pkt[tcp_start + 22..tcp_start + 24].copy_from_slice(&mss_val.to_be_bytes());
    }

    pkt.extend_from_slice(payload[0]);
    pkt.extend_from_slice(payload[1]);
    let tcp_cksum = transport_checksum(&src_ip.octets(), &dst_ip.octets(), 6, &pkt[tcp_start..]);
    pkt[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_cksum.to_be_bytes());

    pkt
}

/// Build an IPv6 UDP packet. The UDP checksum is mandatory on IPv6.
pub fn build_ipv6_udp(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8usize
        .checked_add(payload.len())
        .expect("UDP payload length overflow");
    assert!(
        udp_len <= usize::from(u16::MAX),
        "IPv6 UDP packet exceeds the 16-bit payload length field"
    );
    let total_len = 40 + udp_len;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    let udp_len = udp_len as u16;
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());

    if !payload.is_empty() {
        pkt[48..].copy_from_slice(payload);
    }

    let udp_cksum = transport_checksum(&src_ip.octets(), &dst_ip.octets(), 17, &pkt[40..]);
    // A computed zero is transmitted as all ones: zero means "no checksum",
    // which IPv6 does not allow.
    let udp_cksum = if udp_cksum == 0 { 0xFFFF } else { udp_cksum };
    pkt[46..48].copy_from_slice(&udp_cksum.to_be_bytes());

    pkt
}

/// Build a TCP packet for either address family.
///
/// Mixed families cannot describe a real flow, so they are rejected instead
/// of being silently coerced into a v4 packet.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    payload: &[u8],
    mss: Option<u16>,
) -> Result<Vec<u8>> {
    build_tcp_parts(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        [payload, &[]],
        mss,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_tcp_parts(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    payload: [&[u8]; 2],
    mss: Option<u16>,
) -> Result<Vec<u8>> {
    let header_len = if flags.syn && mss.is_some() { 24 } else { 20 };
    check_payload_len(
        src_ip,
        header_len,
        payload[0].len().saturating_add(payload[1].len()),
    )?;
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => Ok(build_ipv4_tcp_parts(
            src, dst, src_port, dst_port, seq, ack, flags, window, payload, mss,
        )),
        (IpAddr::V6(src), IpAddr::V6(dst)) => Ok(build_ipv6_tcp_parts(
            src, dst, src_port, dst_port, seq, ack, flags, window, payload, mss,
        )),
        _ => Err(SolidTcpError::Unsupported(
            "mixed address families".to_string(),
        )),
    }
}

// IPv4 counts its header in Total Length. IPv6 counts only the payload.
fn check_payload_len(src: IpAddr, transport_header: usize, payload: usize) -> Result<()> {
    let ip_header = if src.is_ipv4() { 20 } else { 0 };
    if payload > usize::from(u16::MAX) - ip_header - transport_header {
        return Err(SolidTcpError::InvalidPacket(
            "Payload exceeds IP length field".into(),
        ));
    }
    Ok(())
}

/// Build a UDP packet for either address family.
pub fn build_udp(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    check_payload_len(src_ip, 8, payload.len())?;
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            Ok(build_ipv4_udp(src, dst, src_port, dst_port, payload))
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            Ok(build_ipv6_udp(src, dst, src_port, dst_port, payload))
        }
        _ => Err(SolidTcpError::Unsupported(
            "mixed address families".to_string(),
        )),
    }
}

/// Quote the validated ingress headers verbatim, including IP options,
/// extension headers and the original UDP checksum. Never allocate the full
/// datagram to generate a minimum-MTU error.
#[cfg(feature = "std")]
pub(super) fn udp_unreachable(
    src: SocketAddr,
    dst: SocketAddr,
    headers: &[u8],
    payload: &[u8],
) -> Option<Vec<u8>> {
    if src.is_ipv4() != dst.is_ipv4()
        || [src, dst].iter().any(|addr| {
            let ip = addr.ip().to_canonical();
            ip.is_unspecified() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST
        })
    {
        return None;
    }
    let (header, max_len, kind, code) = if src.is_ipv4() {
        // RFC 1812 §5.2.7.1, communication administratively prohibited.
        (20, 576, 3, 13)
    } else {
        // RFC 4443 §3.1, communication with destination administratively prohibited.
        (40, 1280, 1, 1)
    };
    if headers.len() < header + 8 {
        return None;
    }
    let total = (header + 8 + headers.len() + payload.len()).min(max_len);
    let mut packet = vec![0; total];
    packet[header] = kind;
    packet[header + 1] = code;
    let quote = &mut packet[header + 8..];
    let n = quote.len().min(headers.len());
    quote[..n].copy_from_slice(&headers[..n]);
    quote[n..].copy_from_slice(&payload[..total - header - 8 - n]);
    let check = if header == 20 {
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&headers[16..20]);
        packet[16..20].copy_from_slice(&headers[12..16]);
        let ip_check = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_check.to_be_bytes());
        checksum(&packet[20..])
    } else {
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        packet[6] = 58;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&headers[24..40]);
        packet[24..40].copy_from_slice(&headers[8..24]);
        transport_checksum(&packet[8..24], &packet[24..40], 58, &packet[40..])
    };
    packet[header + 2..header + 4].copy_from_slice(&check.to_be_bytes());
    Some(packet)
}

/// Build IPv4 UDP packet
pub fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8usize
        .checked_add(payload.len())
        .expect("UDP payload length overflow");
    assert!(
        udp_len <= usize::from(u16::MAX),
        "IPv4 UDP packet exceeds the 16-bit payload length field"
    );
    let total_len = 20 + udp_len;
    assert!(
        total_len <= usize::from(u16::MAX),
        "IPv4 UDP packet exceeds the 16-bit total length field"
    );
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_cksum = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    let udp_len = udp_len as u16;
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());

    if !payload.is_empty() {
        pkt[28..].copy_from_slice(payload);
    }

    let udp_cksum = udp_checksum(&src_ip.octets(), &dst_ip.octets(), &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    pkt
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = sum_words(data);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !sum as u16
}

fn tcp_checksum(src: &[u8; 4], dst: &[u8; 4], tcp: &[u8]) -> u16 {
    transport_checksum(src, dst, 6, tcp)
}

fn udp_checksum(src: &[u8; 4], dst: &[u8; 4], udp: &[u8]) -> u16 {
    let cksum = transport_checksum(src, dst, 17, udp);
    if cksum == 0 { 0xFFFF } else { cksum }
}

/// Ones-complement sum over arbitrary bytes, odd trailing byte padded.
fn sum_words(data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<2>();
    let sum = words.iter().fold(0u32, |sum, &word| {
        sum.wrapping_add(u32::from(u16::from_be_bytes(word)))
    });
    match tail {
        [byte] => sum.wrapping_add(u32::from(*byte) << 8),
        _ => sum,
    }
}

/// Transport checksum over a v4 or v6 pseudo-header.
///
/// Both families sum the source address, the destination address, the
/// protocol and the upper-layer length; the v6 pseudo-header's zero padding
/// contributes nothing, so the same accumulation serves both.
fn transport_checksum(src: &[u8], dst: &[u8], proto: u8, data: &[u8]) -> u16 {
    let mut sum = sum_words(src);
    sum = sum.wrapping_add(sum_words(dst));
    sum = sum.wrapping_add(proto as u32);
    sum = sum.wrapping_add(data.len() as u32);
    sum = sum.wrapping_add(sum_words(data));
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !sum as u16
}

/// Packet parser utility struct
pub struct PacketParser;

impl PacketParser {
    pub fn parse(data: &[u8]) -> Result<ParsedPacket> {
        parse_packet(data)
    }
}

/// Packet builder utility struct
pub struct PacketBuilder;

impl PacketBuilder {
    #[allow(clippy::too_many_arguments)]
    pub fn build_ipv4_tcp(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        window: u16,
        payload: &[u8],
        mss: Option<u16>,
    ) -> Vec<u8> {
        build_ipv4_tcp(
            src_ip, dst_ip, src_port, dst_port, seq, ack, flags, window, payload, mss,
        )
    }

    pub fn build_ipv4_udp(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        build_ipv4_udp(src_ip, dst_ip, src_port, dst_port, payload)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_ipv6_tcp(
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        window: u16,
        payload: &[u8],
        mss: Option<u16>,
    ) -> Vec<u8> {
        build_ipv6_tcp(
            src_ip, dst_ip, src_port, dst_port, seq, ack, flags, window, payload, mss,
        )
    }

    pub fn build_ipv6_udp(
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        build_ipv6_udp(src_ip, dst_ip, src_port, dst_port, payload)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_tcp(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        window: u16,
        payload: &[u8],
        mss: Option<u16>,
    ) -> Result<Vec<u8>> {
        build_tcp(
            src_ip, dst_ip, src_port, dst_port, seq, ack, flags, window, payload, mss,
        )
    }

    pub fn build_udp(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        build_udp(src_ip, dst_ip, src_port, dst_port, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{IpAddress, Ipv4Address, UdpPacket};

    fn v6(addr: &str) -> Ipv6Addr {
        addr.parse().expect("a literal v6 address")
    }

    fn v4_src_dst() -> (IpAddr, IpAddr) {
        (
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        )
    }

    fn v6_src_dst() -> (IpAddr, IpAddr) {
        (
            IpAddr::V6(v6("2001:db8::1")),
            IpAddr::V6(v6("fd7a:115c:a1e0::1")),
        )
    }

    #[cfg(feature = "std")]
    #[test]
    fn rejected_udp_quotes_preserve_lengths_and_both_checksums() {
        for (from, to) in [v4_src_dst(), v6_src_dst()] {
            let src = SocketAddr::new(from, 50300);
            let dst = SocketAddr::new(to, 443);
            let (header, limit) = if from.is_ipv4() {
                (20, 576)
            } else {
                (40, 1280)
            };
            for len in [0, 13, 60_000] {
                let payload = vec![0x35; len];
                let mut original = build_udp(from, to, 50300, 443, &payload).unwrap();
                if from.is_ipv4() {
                    original[1] = (46 << 2) | 3;
                    original[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
                    original[8] = 47;
                    original[10..12].fill(0);
                    let check = checksum(&original[..20]);
                    original[10..12].copy_from_slice(&check.to_be_bytes());
                } else {
                    original[..4].copy_from_slice(&[0x6b, 0xb1, 0x23, 0x45]);
                    original[7] = 37;
                }
                let packet = udp_unreachable(src, dst, &original[..header + 8], &payload).unwrap();
                assert_eq!(packet.len(), (header + 8 + original.len()).min(limit));
                let outer = parse_packet(&packet).unwrap();
                assert_eq!((outer.src_addr, outer.dst_addr), (to, from));
                assert!(matches!(outer.transport, TransportInfo::Icmp));
                let quote = &packet[header + 8..];
                assert_eq!(quote, &original[..quote.len()]);
                if from.is_ipv4() {
                    assert_eq!(&packet[20..22], &[3, 13]);
                    assert_eq!(checksum(&packet[20..]), 0);
                    assert_eq!(checksum(&quote[..20]), 0);
                } else {
                    assert_eq!(&packet[40..42], &[1, 1]);
                    assert_eq!(
                        transport_checksum(&packet[8..24], &packet[24..40], 58, &packet[40..]),
                        0
                    );
                }
                if len < limit {
                    assert_eq!(parse_packet(quote).unwrap().dscp, 46);
                }
            }
        }
        let src = "192.0.2.1:40500".parse().unwrap();
        for dst in [
            "255.255.255.255:443",
            "224.0.0.1:443",
            "0.0.0.0:443",
            "[::1]:443",
        ] {
            assert!(udp_unreachable(src, dst.parse().unwrap(), &[0; 48], &[]).is_none());
        }
    }

    #[test]
    fn omitted_udp_checksum_is_valid_only_on_ipv4() {
        for (src, dst) in [v4_src_dst(), v6_src_dst()] {
            let mut packet = build_udp(src, dst, 1234, 53, b"query").unwrap();
            let offset = parse_packet(&packet).unwrap().payload_offset;
            packet[offset + 6..offset + 8].fill(0);
            assert_eq!(parse_packet(&packet).is_ok(), src.is_ipv4());
        }
    }

    #[test]
    fn checked_builders_enforce_ip_lengths_before_allocating() {
        let bytes = vec![0xff; 65536];
        for (src, dst) in [v4_src_dst(), v6_src_dst()] {
            let max = if src.is_ipv4() { 65515 } else { 65535 };
            let udp = |n| build_udp(src, dst, 1234, 53, &bytes[..n]);
            assert!(parse_packet(&udp(max - 8).unwrap()).is_ok());
            assert!(udp(max - 7).is_err());
            for (mss, header) in [(None, 20), (Some(1360), 24)] {
                let tcp = |n| {
                    build_tcp_parts(
                        src,
                        dst,
                        1234,
                        443,
                        5,
                        0,
                        TcpFlags::syn_only(),
                        8192,
                        [&bytes[..n - 1], &[1]],
                        mss,
                    )
                };
                assert!(parse_packet(&tcp(max - header).unwrap()).is_ok());
                assert!(tcp(max - header + 1).is_err());
            }
        }
    }

    #[test]
    fn traffic_class_excludes_ecn_and_ipv6_flow_label() {
        let mut v4 = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1001, 1002, b"q");
        let mut v6 = build_ipv6_udp(v6("2001:db8::1"), v6("2001:db8::2"), 1001, 1002, b"q");
        for ds in 0..=u8::MAX {
            v4[1] = ds;
            v4[10..12].fill(0);
            let sum = checksum(&v4[..20]);
            v4[10..12].copy_from_slice(&sum.to_be_bytes());
            v6[0] = 0x60 | ds >> 4;
            v6[1] = ds << 4 | 15;
            assert_eq!(parse_packet(&v4).unwrap().dscp, ds >> 2);
            assert_eq!(parse_packet(&v6).unwrap().dscp, ds >> 2);
        }
    }

    #[test]
    fn ipv6_extensions_preserve_transport_offsets_and_reject_incomplete_datagrams() {
        let mut packet = build_ipv6_udp(v6("2001:db8::1"), v6("2001:db8::2"), 1234, 53, b"query");
        packet[6] = 0;
        packet.splice(
            40..40,
            [
                44, 0, 1, 4, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 17, 0, 0, 0, 0, 0, 0, 0,
            ],
        );
        let len = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&len.to_be_bytes());
        let parsed = parse_packet(&packet).unwrap();
        assert!(parsed.is_dns());
        assert_eq!(
            &packet[parsed.payload_offset + 8..parsed.payload_offset + parsed.payload_len],
            b"query"
        );
        for (index, value) in [
            (40, 0),
            (41, 255),
            (42, 0x80),
            (43, 5),
            (51, 1),
            (51, 8),
            (56, 44),
        ] {
            let mut bad = packet.clone();
            bad[index] = value;
            assert!(parse_packet(&bad).is_err(), "byte {index} = {value}");
        }
    }

    #[test]
    fn ipv4_fragments_and_malformed_tcp_options_are_not_forwarded() {
        let packet = build_ipv4_tcp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            1234,
            443,
            1,
            0,
            TcpFlags::syn_only(),
            4096,
            &[],
            Some(1360),
        );
        assert!(parse_packet(&packet).is_ok());
        for (index, value) in [
            (0, 0x44),
            (6, 0x20),
            (7, 1),
            (41, 0),
            (41, 1),
            (41, 3),
            (41, 5),
        ] {
            let mut bad = packet.clone();
            bad[index] = value;
            assert!(parse_packet(&bad).is_err(), "byte {index} = {value}");
        }
    }

    #[test]
    fn ipv6_tcp_round_trips_with_a_valid_checksum() {
        let (src, dst) = v6_src_dst();
        let payload = b"MSS probe";
        let packet = build_ipv6_tcp(
            v6("2001:db8::1"),
            v6("fd7a:115c:a1e0::1"),
            443,
            40000,
            1000,
            2000,
            TcpFlags::syn_ack(),
            64240,
            payload,
            Some(DEFAULT_MSS_V6),
        );

        let parsed = parse_packet(&packet).expect("the built packet parses");
        assert_eq!(parsed.src_addr, src);
        assert_eq!(parsed.dst_addr, dst);
        match parsed.transport {
            TransportInfo::Tcp(tcp) => {
                assert!(
                    tcp.flags.syn && tcp.flags.ack,
                    "SYN-ACK flags survive the build"
                );
                assert_eq!((tcp.src_port, tcp.dst_port), (443, 40000));
                assert_eq!(tcp.seq, 1000);
                assert_eq!(tcp.ack, 2000);
                assert_eq!(tcp.payload_len, payload.len());
                assert_eq!(tcp.mss, Some(DEFAULT_MSS_V6));
            }
            other => panic!("expected TCP, got {other:?}"),
        }

        let tcp = TcpPacket::new_checked(&packet[40..]).expect("the TCP header is well formed");
        assert!(
            tcp.verify_checksum(
                &IpAddress::Ipv6(v6("2001:db8::1")),
                &IpAddress::Ipv6(v6("fd7a:115c:a1e0::1")),
            ),
            "the TCP checksum must verify against the v6 pseudo-header"
        );
    }

    /// IPv6 forbids a zero UDP checksum, so a datagram whose sum lands on zero
    /// has to be transmitted as all ones.
    #[test]
    fn ipv6_udp_checksum_is_never_zero() {
        let packet = build_ipv6_udp(
            v6("2001:db8::1"),
            v6("fd7a:115c:a1e0::2"),
            53,
            40001,
            b"\x12\x34query",
        );

        let parsed = parse_packet(&packet).expect("the built packet parses");
        assert_eq!(parsed.dst_addr, IpAddr::V6(v6("fd7a:115c:a1e0::2")));

        let stored = u16::from_be_bytes([packet[46], packet[47]]);
        assert_ne!(stored, 0, "zero means 'no checksum' and is illegal on v6");

        let udp = UdpPacket::new_checked(&packet[40..]).expect("the UDP header is well formed");
        assert!(
            udp.verify_checksum(
                &IpAddress::Ipv6(v6("2001:db8::1")),
                &IpAddress::Ipv6(v6("fd7a:115c:a1e0::2")),
            ),
            "the UDP checksum must verify against the v6 pseudo-header"
        );
    }

    #[test]
    fn udp_checksums_cover_odd_tails_and_maximum_ipv4_payload() {
        let src = Ipv4Addr::new(203, 0, 113, 7);
        let dst = Ipv4Addr::new(198, 18, 0, 1);
        let data: Vec<_> = (0..65_507).map(|i| (i % 251) as u8).collect();
        for len in [0, 1, 31, 32, 33, 1472, 65_506, 65_507] {
            let bytes = build_ipv4_udp(src, dst, 53, 40001, &data[..len]);
            let packet = UdpPacket::new_checked(&bytes[20..]).unwrap();
            assert_ne!(packet.checksum(), 0);
            assert!(
                packet.verify_checksum(&src.into(), &dst.into()),
                "len={len}"
            );
        }
    }

    /// The checksum refactor has to leave v4 exactly as it was.
    #[test]
    fn ipv4_checksums_still_verify() {
        let tcp = build_ipv4_tcp(
            Ipv4Addr::new(203, 0, 113, 7),
            Ipv4Addr::new(198, 18, 0, 1),
            443,
            40000,
            5,
            6,
            TcpFlags::psh_ack(),
            64240,
            b"payload",
            None,
        );
        let packet = TcpPacket::new_checked(&tcp[20..]).expect("well formed");
        assert!(packet.verify_checksum(
            &IpAddress::Ipv4(Ipv4Address::new(203, 0, 113, 7)),
            &IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
        ));

        let udp = build_ipv4_udp(
            Ipv4Addr::new(203, 0, 113, 7),
            Ipv4Addr::new(198, 18, 0, 1),
            53,
            40001,
            b"dns",
        );
        let packet = UdpPacket::new_checked(&udp[20..]).expect("well formed");
        assert!(packet.verify_checksum(
            &IpAddress::Ipv4(Ipv4Address::new(203, 0, 113, 7)),
            &IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
        ));
    }

    #[test]
    fn parser_rejects_corrupted_ip_and_transport_checksums() {
        let mut ipv4 = build_ipv4_udp(
            Ipv4Addr::new(203, 0, 113, 7),
            Ipv4Addr::new(198, 18, 0, 1),
            53,
            40001,
            b"dns",
        );
        ipv4[10] ^= 0x01;
        assert!(parse_packet(&ipv4).is_err(), "IPv4 checksum corruption");

        let mut tcp = build_ipv4_tcp(
            Ipv4Addr::new(203, 0, 113, 7),
            Ipv4Addr::new(198, 18, 0, 1),
            443,
            40000,
            5,
            6,
            TcpFlags::psh_ack(),
            64240,
            b"payload",
            None,
        );
        tcp[36] ^= 0x01;
        assert!(parse_packet(&tcp).is_err(), "TCP checksum corruption");

        let mut ipv6 = build_ipv6_udp(v6("2001:db8::1"), v6("2001:db8::2"), 53, 40001, b"dns");
        ipv6[46] ^= 0x01;
        assert!(parse_packet(&ipv6).is_err(), "IPv6 UDP checksum corruption");
    }

    /// The dispatchers pick the family from the addresses; a mixed pair is a
    /// caller bug and must not be silently turned into a v4 packet.
    #[test]
    fn split_payload_matches_a_contiguous_segment_at_odd_boundaries() {
        for (src, dst) in [v4_src_dst(), v6_src_dst()] {
            let flags = TcpFlags::psh_ack();
            let whole = build_tcp(
                src,
                dst,
                443,
                1234,
                u32::MAX,
                42,
                flags,
                8192,
                b"abcdefghijk",
                None,
            )
            .unwrap();
            let split = build_tcp_parts(
                src,
                dst,
                443,
                1234,
                u32::MAX,
                42,
                flags,
                8192,
                [b"abc", b"defghijk"],
                None,
            )
            .unwrap();
            let header = if src.is_ipv4() {
                assert_eq!(checksum(&split[..20]), 0);
                20 // Each IPv4 packet has a distinct IP ID.
            } else {
                assert_eq!(&split[..40], &whole[..40]);
                40
            };
            assert_eq!(&split[header..], &whole[header..]);
            assert_eq!(&split[header + 20..], b"abcdefghijk");
        }
    }

    #[test]
    fn family_dispatch_and_mixed_pairs() {
        let (v4_src, v4_dst) = v4_src_dst();
        let (v6_src, v6_dst) = v6_src_dst();

        let v4_packet = build_tcp(
            v4_src,
            v4_dst,
            1,
            2,
            0,
            0,
            TcpFlags::ack_only(),
            100,
            &[],
            None,
        )
        .expect("v4 dispatch");
        assert_eq!(v4_packet[0] >> 4, 4);

        let v6_packet = build_tcp(
            v6_src,
            v6_dst,
            1,
            2,
            0,
            0,
            TcpFlags::ack_only(),
            100,
            &[],
            None,
        )
        .expect("v6 dispatch");
        assert_eq!(v6_packet[0] >> 4, 6);

        assert!(
            build_tcp(
                v4_src,
                v6_dst,
                1,
                2,
                0,
                0,
                TcpFlags::ack_only(),
                100,
                &[],
                None
            )
            .is_err()
        );
        assert!(build_udp(v6_src, v4_dst, 1, 2, &[]).is_err());
    }
}
