//! Hysteria v1.3.5, core/cs/protocol.go. Every fragment repeats the source or destination.
use super::{
    CONTROL_READ_TIMEOUT, ControlReader, HysteriaConnection, IP_TEXT, encode_client_request,
    host_bytes, read_server_response,
};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::TargetAddr;
use crate::engine::outbound::quic_relay::{
    Associations, Packet, UdpRelay, remaining, validate_udp,
};
use crate::protocol::quic::{QuicRecvStream, QuicSendStream, ReceivedDatagram};
use bytes::{Buf, BufMut};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

const DATAGRAM: usize = 1080;
const FIXED_HEADER: usize = 14;

fn encode(
    id: u32,
    target: &TargetAddr,
    data: &[u8],
    message: u16,
    mut emit: impl FnMut(Vec<u8>) -> Result<()>,
) -> Result<()> {
    validate_udp(target, data)?;
    let mut ip = [0; IP_TEXT];
    let host = host_bytes(target, &mut ip)?;
    let header = FIXED_HEADER + host.len();
    let capacity = DATAGRAM - header;
    let count = data.len().div_ceil(capacity).max(1);
    let message = if count == 1 { 0 } else { message.max(1) };
    for index in 0..count {
        let start = index * capacity;
        let part = &data[start..data.len().min(start + capacity)];
        let mut frame = Vec::with_capacity(header + part.len());
        frame.put_u32(id);
        frame.put_u16(host.len() as u16);
        frame.extend_from_slice(host);
        frame.put_u16(target.port());
        frame.put_u16(message);
        frame.put_u8(index as u8);
        frame.put_u8(count as u8);
        frame.put_u16(part.len() as u16);
        frame.extend_from_slice(part);
        emit(frame)?;
    }
    Ok(())
}

fn decode(mut frame: &[u8]) -> Result<Packet<'_>> {
    if frame.len() < FIXED_HEADER {
        return Err(Error::protocol("Short Hysteria UDP header"));
    }
    let assoc_id = frame.get_u32();
    let len = usize::from(frame.get_u16());
    if !(1..=255).contains(&len) || frame.len() < len + 8 {
        return Err(Error::protocol("Invalid Hysteria UDP host length"));
    }
    let host = std::str::from_utf8(&frame[..len])
        .map_err(|_| Error::protocol("Invalid Hysteria UDP host"))?;
    frame.advance(len);
    let port = frame.get_u16();
    let target = match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host.to_owned(), port),
    };
    let packet_id = frame.get_u16();
    let frag_id = frame.get_u8();
    let frag_total = frame.get_u8();
    let size = usize::from(frame.get_u16());
    if frag_id >= frag_total || (frag_total > 1 && packet_id == 0) || size != frame.len() {
        return Err(Error::protocol("Invalid Hysteria UDP fragment"));
    }
    validate_udp(&target, frame)?;
    Ok(Packet {
        assoc_id,
        packet_id,
        frag_id,
        frag_total,
        target: Some(target),
        payload: frame,
    })
}

impl UdpRelay for HysteriaConnection {
    type Reader = ();

    fn associations(&self) -> &Associations {
        &self.udp
    }

    fn wait_input(&self, timeout: std::time::Duration) {
        self.conn.input_ready().wait(timeout);
    }

    fn is_alive(&self) -> bool {
        self.control_open()
    }

    fn open_udp(
        &self,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<(u32, Option<(QuicSendStream, QuicRecvStream)>)> {
        if !self.conn.supports_datagrams() {
            return Err(Error::protocol(
                "Hysteria peer did not negotiate QUIC DATAGRAM",
            ));
        }
        let end = end.min(Instant::now() + CONTROL_READ_TIMEOUT);
        let (mut send, mut recv) = self
            .conn
            .open_bi_until(Some(end))
            .map_err(|e| Error::network(format!("Hysteria UDP session stream: {e}")))?;
        // Some servers route the association before reading the first datagram.
        let mut ip = [0; IP_TEXT];
        let request = encode_client_request(true, host_bytes(target, &mut ip)?, target.port());
        send.send_control(&request, end)
            .map_err(|e| Error::network(format!("Hysteria UDP request: {e}")))?;
        let id = read_server_response(
            &mut ControlReader(&mut recv, end),
            "Hysteria server rejected UDP",
        )?;
        Ok((id, Some((send, recv))))
    }

    fn send_udp_until(
        &self,
        id: u32,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<()> {
        // The v1 server keeps one defragmenter per connection, across all sessions.
        let mut next = self
            .message
            .try_lock_until(end)
            .ok_or_else(|| Error::network("Hysteria UDP send timed out"))?;
        *next = next.wrapping_add(1).max(1);
        encode(id, target, data, *next, |frame| {
            remaining(end)?;
            self.conn
                .send_datagram(frame)
                .map_err(|e| Error::network(format!("Hysteria UDP send: {e}")))
        })
    }

    fn poll(&self, _: &mut ()) -> Result<Option<ReceivedDatagram>> {
        self.conn
            .try_datagram()
            .map_err(|e| Error::network(format!("Hysteria UDP receive: {e}")))
    }

    fn parse<'a>(&self, frame: &'a [u8]) -> Result<Packet<'a>> {
        decode(frame)
    }
}

#[cfg(test)]
mod tests;
