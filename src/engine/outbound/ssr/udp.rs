//! Native SSR datagrams, following the UDP hooks in shadowsocksrr's `auth.py`.

use super::{
    Arc, Duration, Error, Md5, Result, Sha1, SsrConfig, SsrCrypto, SsrMethod, SsrProtocol,
    TargetAddr, UdpReplySink, UdpSessions, address_header, ct_eq, hmac_truncated,
};
use crate::common::{datagram, socket};
use crate::engine::outbound::udp_sessions::{SessionSink, matches_source, validate};
use parking_lot::Mutex;
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(500);
const IDLE: Duration = Duration::from_secs(90);
const TAG: usize = 4;

struct Auth {
    sha1: bool,
    uid: [u8; 4],
    user_key: Vec<u8>,
}

impl Drop for Auth {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.user_key);
    }
}

impl Auth {
    fn tag(&self, key: &[u8], bytes: &[u8]) -> Vec<u8> {
        if self.sha1 {
            hmac_truncated::<Sha1>(key, bytes, TAG)
        } else {
            hmac_truncated::<Md5>(key, bytes, TAG)
        }
    }
}

struct Codec {
    crypto: SsrCrypto,
    auth: Option<Auth>,
}

impl Codec {
    fn new(
        method: SsrMethod,
        password: &[u8],
        protocol: &SsrProtocol,
        param: &str,
    ) -> Result<Self> {
        let crypto = SsrCrypto::new(method, password);
        let auth = match protocol {
            SsrProtocol::Origin | SsrProtocol::AuthSha1V4 => None,
            SsrProtocol::AuthAes128 { sha1 } => {
                let (uid, user_key) = protocol.credentials(&crypto.key, param)?;
                Some(Auth {
                    sha1: *sha1,
                    uid,
                    user_key,
                })
            }
        };
        Ok(Self { crypto, auth })
    }

    fn packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.encode(target, data, self.crypto.fresh_iv()?)
    }

    fn encode(&self, target: &TargetAddr, data: &[u8], mut wire: Vec<u8>) -> Result<Vec<u8>> {
        validate(target, data.len())?;
        let header = address_header(target)?;
        let start = wire.len();
        let overhead = start + header.len() + if self.auth.is_some() { 4 + TAG } else { 0 };
        if data.len() > datagram::MAX_PAYLOAD - overhead {
            return Err(Error::protocol("SSR UDP datagram too large"));
        }
        wire.reserve(overhead - start + data.len());
        wire.extend_from_slice(&header);
        wire.extend_from_slice(data);
        if let Some(auth) = &self.auth {
            wire.extend_from_slice(&auth.uid);
            let tag = auth.tag(&auth.user_key, &wire[start..]);
            wire.extend_from_slice(&tag);
        }
        let (iv, body) = wire.split_at_mut(start);
        self.crypto
            .cipher(iv)?
            .apply(body)
            .map_err(Error::protocol)?;
        Ok(wire)
    }

    fn decode(&self, target: &TargetAddr, wire: &[u8]) -> Result<(TargetAddr, Vec<u8>)> {
        let (iv, body) = wire
            .split_at_checked(self.crypto.method.iv_len())
            .ok_or_else(|| Error::protocol("Truncated SSR UDP IV"))?;
        let mut plain = body.to_vec();
        self.crypto
            .cipher(iv)?
            .decrypt(&mut plain)
            .map_err(Error::protocol)?;
        if let Some(auth) = &self.auth {
            // Server replies omit the uid and always use the server cipher key.
            let (body, tag) = plain
                .split_last_chunk::<TAG>()
                .ok_or_else(|| Error::protocol("Truncated SSR UDP tag"))?;
            if !ct_eq(tag, &auth.tag(&self.crypto.key, body)) {
                return Err(Error::protocol("Invalid SSR UDP tag"));
            }
            plain.truncate(body.len());
        }
        let (source, consumed) = crate::protocol::Address::read_from(&plain)
            .map_err(|e| Error::protocol(format!("Invalid SSR UDP address: {e}")))?;
        let source = TargetAddr::from(source);
        if !matches_source(target, &source) || plain.len() - consumed > source.udp_payload_limit() {
            return Err(Error::protocol("Unexpected SSR UDP reply source"));
        }
        plain.drain(..consumed);
        Ok((source, plain))
    }
}

fn open(settings: &SsrConfig) -> Result<UdpSocket> {
    let server = socket::resolve_host(&settings.server, settings.port, TIMEOUT)?
        .into_iter()
        .next()
        .ok_or_else(|| Error::network("No address for SSR server"))?;
    let socket = socket::udp_bind_for(([0; 4], 0).into(), POLL, Some(server.ip()))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    socket.connect(server)?;
    Ok(socket)
}

pub(super) struct Relay {
    codec: Arc<Codec>,
    sessions: UdpSessions<Session>,
}

impl Relay {
    pub(super) fn new(
        method: SsrMethod,
        password: &[u8],
        protocol: &SsrProtocol,
        param: &str,
    ) -> Result<Self> {
        Ok(Self {
            codec: Arc::new(Codec::new(method, password, protocol, param)?),
            sessions: UdpSessions::new(),
        })
    }

    pub(super) fn disconnect(&self) {
        self.sessions.disconnect();
    }

    pub(super) fn exchange(
        &self,
        settings: &SsrConfig,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let wire = self.codec.packet(target, data)?;
        let socket = open(settings)?;
        datagram::send(&socket, &wire)?;
        self.receive(&socket, target, TIMEOUT)
    }

    fn receive(
        &self,
        socket: &UdpSocket,
        target: &TargetAddr,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let start = Instant::now();
        loop {
            let packet = datagram::recv(socket, timeout.saturating_sub(start.elapsed()))?;
            if let Ok((_, payload)) = self.codec.decode(target, &packet) {
                return Ok(payload);
            }
        }
    }

    pub(super) fn submit(
        &self,
        settings: &SsrConfig,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        let wire = self.codec.packet(target, data)?;
        let session = self
            .sessions
            .get_or_open(sink, target, "corduit-ssr-udp", |sink| {
                let session = Session {
                    socket: open(settings)?,
                    codec: self.codec.clone(),
                    target: target.clone(),
                    sink,
                    last: Mutex::new(Instant::now()),
                };
                Ok((session, Session::pump))
            })?;
        if !session.sink.active() {
            return Err(Error::network("Stale SSR UDP association"));
        }
        datagram::send(&session.socket, &wire)?;
        *session.last.lock() = Instant::now();
        Ok(())
    }
}

struct Session {
    socket: UdpSocket,
    codec: Arc<Codec>,
    target: TargetAddr,
    sink: SessionSink,
    last: Mutex<Instant>,
}

impl Session {
    fn pump(self: Arc<Self>) {
        while self.sink.active() && self.last.lock().elapsed() < IDLE {
            let packet = match datagram::recv(&self.socket, POLL) {
                Ok(packet) => packet,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            };
            let Ok((source, payload)) = self.codec.decode(&self.target, &packet) else {
                continue;
            };
            let Some(sink) = self.sink.upgrade() else {
                break;
            };
            *self.last.lock() = Instant::now();
            sink.deliver(sink.reply_source(&self.target, &source), &payload);
        }
    }
}

#[cfg(test)]
mod tests;
