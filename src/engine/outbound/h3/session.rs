//! Control streams and response framing for a single HTTP/3 exchange.
use super::{MAX_FIELDS, setup};
use crate::common::stream::handshake::left;
use crate::engine::error::{Error, Result};
use crate::protocol::quic::{
    ClientConfig, ClientConnection, QuicClient, QuicError, QuicRecvStream, QuicSendStream,
};
use bytes::{Buf, Bytes, BytesMut};
use courierust::courierust_quic::varint;
use std::sync::Arc;
use std::time::Instant;

const MAX_UNI: usize = 8;
pub(crate) const MAX_CONTROL: u64 = 16384;
const ENABLE_CONNECT: u64 = 8;
const H3_DATAGRAM: u64 = 0x33;
const MAX_FIELD_SECTION_SIZE: u64 = 6;

fn network(error: QuicError) -> Error {
    Error::network(format!("HTTP/3 transport: {error}"))
}

pub(crate) fn number(input: &mut &[u8]) -> Result<u64> {
    let (value, size) =
        varint::decode(input).map_err(|_| Error::protocol("Truncated HTTP/3 integer"))?;
    *input = &input[size..];
    Ok(value)
}

pub(crate) fn frame(buf: &mut BytesMut, limit: u64) -> Result<Option<(u64, Bytes)>> {
    let Ok((kind, a)) = varint::decode(buf) else {
        return Ok(None);
    };
    let Ok((length, b)) = varint::decode(&buf[a..]) else {
        return Ok(None);
    };
    if length > limit {
        return Err(Error::protocol("HTTP/3 frame exceeds limit"));
    }
    if length > (buf.len() - a - b) as u64 {
        return Ok(None);
    }
    buf.advance(a + b);
    Ok(Some((kind, buf.split_to(length as usize).freeze())))
}

#[derive(Debug)]
pub(crate) struct Settings {
    pub datagrams: bool,
    pub field_limit: u64,
}

impl Settings {
    pub(crate) fn parse(
        mut payload: &[u8],
        transport_datagrams: bool,
        require_extended: bool,
    ) -> Result<Self> {
        let mut seen = std::collections::HashSet::new();
        let mut extended = false;
        let mut datagrams = false;
        let mut field_limit = u64::MAX;
        while !payload.is_empty() {
            let id = number(&mut payload)?;
            let value = number(&mut payload)?;
            if !seen.insert(id) || matches!(id, 2..=5) || seen.len() > 128 {
                return Err(Error::protocol("Invalid HTTP/3 SETTINGS"));
            }
            match id {
                ENABLE_CONNECT if value > 1 => {
                    return Err(Error::protocol("Invalid HTTP/3 ENABLE_CONNECT_PROTOCOL"));
                }
                ENABLE_CONNECT => extended = value == 1,
                H3_DATAGRAM if value > 1 || value == 1 && !transport_datagrams => {
                    return Err(Error::protocol("Inconsistent HTTP/3 DATAGRAM negotiation"));
                }
                H3_DATAGRAM => datagrams = value == 1,
                MAX_FIELD_SECTION_SIZE => field_limit = value,
                _ => {}
            }
        }
        if require_extended && !extended {
            return Err(Error::protocol("HTTP/3 extended CONNECT unavailable"));
        }
        Ok(Self {
            datagrams: require_extended && datagrams,
            field_limit,
        })
    }
}

pub(crate) struct Incoming {
    pub stream: QuicRecvStream,
    kind: Option<u64>,
    pub buf: BytesMut,
}

impl Incoming {
    fn new(stream: QuicRecvStream) -> Self {
        Self {
            stream,
            kind: None,
            buf: BytesMut::new(),
        }
    }

    pub(crate) fn read(&mut self) -> Result<bool> {
        match self.stream.try_read_buf(&mut self.buf, 4096)? {
            Some(0) => Err(Error::network("HTTP/3 stream closed")),
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }
}

pub(crate) struct Session {
    pub connection: Arc<ClientConnection>,
    local: Vec<QuicSendStream>,
    remote: Vec<Incoming>,
    peer: PeerControl,
}

#[derive(Default)]
struct PeerControl {
    critical: [bool; 4],
    extended: bool,
    transport_datagrams: bool,
    settings: Option<Settings>,
    goaway: Option<u64>,
}

impl PeerControl {
    /// Returns false for an unknown stream type. The caller stops reading
    /// that stream without affecting the three mandatory stream types.
    fn register(&mut self, kind: u64) -> Result<bool> {
        match kind {
            1 => return Err(Error::protocol("Unexpected HTTP/3 push stream")),
            0 | 2 | 3 => (),
            _ => return Ok(false),
        }
        if std::mem::replace(&mut self.critical[kind as usize], true) {
            return Err(Error::protocol("Duplicate HTTP/3 critical stream"));
        }
        Ok(true)
    }

    fn consume(&mut self, stream: u64, buf: &mut BytesMut) -> Result<()> {
        if stream != 0 {
            // Capacity zero permits only Set Dynamic Table Capacity to zero.
            if buf.iter().any(|&b| stream != 2 || b != 0x20) {
                return Err(Error::protocol("Unexpected HTTP/3 QPACK instruction"));
            }
            buf.clear();
            return Ok(());
        }
        while let Some((kind, payload)) = frame(buf, MAX_CONTROL)? {
            if self.settings.is_none() {
                if kind != 4 {
                    return Err(Error::protocol("HTTP/3 SETTINGS must be first"));
                }
                self.settings = Some(Settings::parse(
                    &payload,
                    self.transport_datagrams,
                    self.extended,
                )?);
                continue;
            }
            match kind {
                7 => {
                    let mut bytes = &payload[..];
                    let id = number(&mut bytes)?;
                    if !bytes.is_empty() || id & 3 != 0 || self.goaway.is_some_and(|old| id > old) {
                        return Err(Error::protocol("Invalid HTTP/3 GOAWAY"));
                    }
                    // This connection carries exactly one request, on stream 0.
                    if id == 0 {
                        return Err(Error::protocol("HTTP/3 GOAWAY rejected CONNECT"));
                    }
                    self.goaway = Some(id);
                }
                0..=6 | 8 | 9 | 13 => return Err(Error::protocol("Invalid HTTP/3 control frame")),
                _ => {}
            }
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close();
    }
}

impl Session {
    pub(crate) fn connect(
        mut config: ClientConfig,
        extended: bool,
        end: Instant,
        cancel: Option<&crate::common::CancellationToken>,
        pins: &[[u8; 32]],
    ) -> Result<Self> {
        config.max_concurrent_bidi_streams = 0;
        config.max_concurrent_uni_streams = MAX_UNI as u64;
        config.handshake_timeout = left(end)?;
        let connection = QuicClient::new(config)
            .connect_dedicated(cancel, pins)
            .map_err(super::super::tcp::quic_setup_error)?;
        Self::start(connection, extended, end)
    }

    pub(super) fn start(
        connection: Arc<ClientConnection>,
        extended: bool,
        end: Instant,
    ) -> Result<Self> {
        let mut session = Self {
            peer: PeerControl {
                extended,
                transport_datagrams: connection.supports_datagrams(),
                ..Default::default()
            },
            connection,
            local: Vec::new(),
            remote: Vec::new(),
        };
        let mut local = Vec::with_capacity(7);
        if extended {
            local.extend([H3_DATAGRAM as u8, 1]);
        }
        local.push(MAX_FIELD_SECTION_SIZE as u8);
        local.extend(varint::encode(MAX_FIELDS as u64));
        session.local = setup(&session.connection, &local, end)?;
        while session.peer.settings.is_none() {
            left(end)?;
            if !session.control()? {
                session.connection.input_ready().wait(left(end)?);
            }
        }
        Ok(session)
    }

    pub(crate) fn settings(&self) -> &Settings {
        self.peer
            .settings
            .as_ref()
            .expect("connect waits for SETTINGS")
    }

    // Bound work per call so that a control stream cannot starve DATA.
    pub(crate) fn control(&mut self) -> Result<bool> {
        let mut progress = false;
        for _ in 0..MAX_UNI {
            let Some(stream) = self.connection.try_accept_uni().map_err(network)? else {
                break;
            };
            if self.remote.len() == MAX_UNI {
                return Err(Error::protocol("Too many HTTP/3 streams"));
            }
            self.remote.push(Incoming::new(stream));
        }
        let mut i = 0;
        while i < self.remote.len() {
            let input = &mut self.remote[i];
            progress |= input.read()?;
            if input.kind.is_none() {
                let Ok((kind, len)) = varint::decode(&input.buf) else {
                    i += 1;
                    continue;
                };
                if !self.peer.register(kind)? {
                    self.remote.swap_remove(i);
                    continue;
                }
                input.kind = Some(kind);
                input.buf.advance(len);
            }
            i += 1;
            if !input.buf.is_empty() {
                self.peer.consume(
                    input.kind.expect("registered HTTP/3 stream"),
                    &mut input.buf,
                )?;
            }
        }
        Ok(progress)
    }

    /// The callback returns None for informational responses. Preserve bytes
    /// coalesced with the final HEADERS for the protocol's incremental reader.
    pub(crate) fn request<T>(
        &mut self,
        block: &[u8],
        end: Instant,
        response: impl FnMut(&[u8]) -> Result<Option<T>>,
    ) -> Result<(QuicSendStream, Incoming, T)> {
        self.exchange(block, false, end, response)
    }

    pub(super) fn exchange<T>(
        &mut self,
        block: &[u8],
        finish: bool,
        end: Instant,
        mut response: impl FnMut(&[u8]) -> Result<Option<T>>,
    ) -> Result<(QuicSendStream, Incoming, T)> {
        let (mut send, recv) = self.connection.open_bi_until(Some(end)).map_err(network)?;
        self.control()?;
        if self.peer.goaway.is_some() {
            return Err(Error::protocol("HTTP/3 server is draining"));
        }
        // A server can return a final denial and STOP_SENDING (H3_NO_ERROR)
        // before ACKing HEADERS. The driver sends queued bytes independently.
        // Read the response without waiting for an ACK on the request half.
        send.queue_control(block, end)?;
        if finish {
            send.finish()?;
        }
        let mut input = Incoming::new(recv);
        let mut interim = 0;
        loop {
            left(end)?;
            let progress = self.control()?;
            if !input.read()? && !progress {
                self.connection.input_ready().wait(left(end)?);
            }
            while let Some((kind, payload)) = frame(&mut input.buf, MAX_FIELDS as u64)? {
                match kind {
                    1 => {
                        if let Some(accepted) = response(&payload)? {
                            return Ok((send, input, accepted));
                        }
                        interim += 1;
                        if interim > 16 {
                            return Err(Error::protocol("Too many informational HTTP/3 responses"));
                        }
                    }
                    0..=9 | 13 => {
                        return Err(Error::protocol("Invalid frame before HTTP/3 response"));
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_accepts_fragmented_settings_and_decreasing_goaway() {
        let mut peer = PeerControl::default();
        let mut buf = BytesMut::new();
        // SETTINGS with an explicit field limit, an unknown extension and two GOAWAYs.
        for byte in [4, 3, 6, 0x41, 0x23, 0x21, 1, 42, 7, 1, 8, 7, 1, 4] {
            buf.extend_from_slice(&[byte]);
            peer.consume(0, &mut buf).unwrap();
        }
        assert!(buf.is_empty());
        assert_eq!(peer.settings.as_ref().unwrap().field_limit, 0x123);
        assert_eq!(peer.goaway, Some(4));
        assert!(
            peer.consume(0, &mut BytesMut::from(&[7, 1, 8][..]))
                .is_err()
        );
    }

    #[test]
    fn connect_rejects_invalid_control_frames_and_duplicate_critical_streams() {
        let mut peer = PeerControl::default();
        assert!(!peer.register(u64::MAX).unwrap());
        assert!(peer.register(1).is_err());
        for id in [0, 2, 3] {
            assert!(peer.register(id).unwrap());
            assert!(peer.register(id).is_err());
        }
        peer.consume(2, &mut BytesMut::from(&[0x20][..])).unwrap();
        for (id, wire) in [
            (2, &[0x21][..]),
            (3, &[0x20]),
            (0, &[0x21, 0]),
            (0, &[4, 0, 4, 0]),
            (0, &[4, 0, 0, 0]),
            (0, &[4, 0, 7, 1, 0]),
            (0, &[4, 0, 7, 1, 5]),
            (0, &[4, 0, 7, 2, 4, 4]),
            (0, &[4, 0, 7, 0]),
            (0, &[4, 0x80, 0, 0x40, 1]),
        ] {
            assert!(
                PeerControl::default()
                    .consume(id, &mut BytesMut::from(wire))
                    .is_err(),
                "{wire:?}"
            );
        }
        let mut extended = PeerControl {
            extended: true,
            ..Default::default()
        };
        assert!(
            extended
                .consume(0, &mut BytesMut::from(&[4, 0][..]))
                .is_err()
        );
    }
}
