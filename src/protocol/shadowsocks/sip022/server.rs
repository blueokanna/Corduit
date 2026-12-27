//! SIP022 request authentication and the first server record.
use super::super::SsReadStage;
use super::{
    BoxStream, CLIENT, Error, FIXED, Handshake, Keys, Result, SERVER, ShadowsocksStream, TAG,
    check_header, now, random,
};
use crate::protocol::Address;
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::time::{Duration, Instant};

// Both endpoints accept timestamps at exactly +/-30 seconds. Retain one
// extra second because the wire clock has only whole-second precision.
const RETAIN: Duration = Duration::from_secs(61);
const CAPACITY: usize = 32_768;

#[derive(Default)]
struct History {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<(Instant, [u8; 32])>,
}

impl History {
    fn insert(&mut self, salt: [u8; 32], time: Instant) -> Result<()> {
        while self
            .order
            .front()
            .is_some_and(|(seen, _)| time.saturating_duration_since(*seen) >= RETAIN)
        {
            let (_, expired) = self.order.pop_front().unwrap();
            self.seen.remove(&expired);
        }
        // Never evict a still-valid salt to admit a new connection.
        if self.seen.len() >= CAPACITY || !self.seen.insert(salt) {
            return Err(Error::protocol("SIP022 request salt rejected"));
        }
        self.order.push_back((time, salt));
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct TcpSalts(Mutex<History>);

impl Keys {
    pub(crate) fn accept(
        &self,
        mut inner: BoxStream,
        salts: &TcpSalts,
        end: Instant,
    ) -> Result<(ShadowsocksStream, Address)> {
        let mut io = Handshake {
            io: &mut *inner,
            end,
        };
        let len = self.spec.salt_len;
        let mut fixed = [0; 32 + FIXED + TAG];
        let prefix = &mut fixed[..len + FIXED + TAG];
        if io.read(prefix)? != prefix.len() {
            return Err(Error::protocol("Short SIP022 request header"));
        }
        let (salt, body) = prefix.split_at_mut(len);
        let mut dec = self.session(salt);
        let (header, tag) = body.split_at_mut(FIXED);
        dec.decrypt_record(header, tag)?;
        check_header(header, CLIENT, now()?)?;
        let mut stored = [0; 32];
        stored[..len].copy_from_slice(salt);
        salts.0.lock().insert(stored, Instant::now())?;

        let size = usize::from(u16::from_be_bytes(*header.last_chunk().unwrap()));
        let mut wire = vec![0; size + TAG];
        io.read_exact(&mut wire)?;
        let (variable, tag) = wire.split_at_mut(size);
        dec.decrypt_record(variable, tag)?;
        let (addr, payload) = super::header::variable(variable)
            .ok_or_else(|| Error::protocol("Invalid SIP022 variable header"))?;
        let address = addr.to_owned();
        let start = size - payload.len();
        let mut response = Vec::with_capacity(2 * len);
        response.resize(len, 0);
        random(&mut response)?;
        let enc = self.session(&response);
        response.extend_from_slice(salt);
        let mut stream = ShadowsocksStream::new(inner, enc, self.spec, Default::default());
        stream.dec = Some(dec);
        stream.chunk_limit = u16::MAX as usize;
        stream.handshake_end.set(Some(end));
        stream.response_salt = Some(response);
        if start < size {
            // The variable header has already been authenticated. Its early
            // bytes share the normal payload drain path, with no ciphertext
            // left over for the next record.
            stream.next_stage(SsReadStage::Payload, wire.len());
            stream.filled = wire.len();
            stream.wire = wire;
            stream.ready = start..size;
        } else {
            stream.next_stage(SsReadStage::Length, 2 + TAG);
        }
        Ok((stream, address))
    }
}

#[cfg(test)]
#[test]
fn live_salts_are_never_evicted_for_capacity() {
    let mut history = History::default();
    let time = Instant::now();
    for i in 0..CAPACITY {
        let mut salt = [0; 32];
        salt[..8].copy_from_slice(&(i as u64).to_be_bytes());
        history.insert(salt, time).unwrap();
    }
    assert!(
        history
            .insert([255; 32], time + Duration::from_secs(60))
            .is_err()
    );
    assert!(
        history
            .insert([0; 32], time + Duration::from_secs(60))
            .is_err()
    );
    history.insert([0; 32], time + RETAIN).unwrap();
    assert_eq!(history.seen.len(), 1);
}

impl ShadowsocksStream {
    // Defer the timestamp until the first write. A destination may remain
    // silent for longer than the timestamp tolerance after accepting TCP.
    pub(in crate::protocol::shadowsocks) fn first_response(
        &mut self,
        frame: &mut Vec<u8>,
        chunk: &[u8],
    ) -> Result<()> {
        let len = self.cipher_spec.salt_len;
        let mut header = [0; FIXED + 32];
        header[0] = SERVER;
        header[1..9].copy_from_slice(&now()?.to_be_bytes());
        header[9..9 + len].copy_from_slice(&frame[len..]);
        header[9 + len..FIXED + len].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
        frame.truncate(len);
        frame.reserve(FIXED + len + chunk.len() + TAG * 2);
        self.enc.append_encrypted(frame, &header[..FIXED + len])?;
        self.enc.append_encrypted(frame, chunk)
    }
}
