//! Mieru v3 TCP transport. Wire layout and limits are specified in
//! <https://github.com/enfein/mieru/blob/v3.41.0/docs/protocol.md>.
use crate::crypto::{
    Digest,
    aead::{AeadInPlace, ChaCha20Poly1305},
    hash::Sha256,
    stream::ChaCha20,
};
use crate::protocol::mieru::{LowEntropy, LowEntropyMode, key_epoch, tcp_key};
use parking_lot::Mutex;
use std::io::{self, ErrorKind, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

const NONCE: usize = 24;
const TAG: usize = 16;
const META: usize = 32;
const SESSION_MAX: usize = 1024;
const MAX_FRAGMENT: usize = 32768;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

pub(super) struct Credentials {
    user: String,
    hash: [u8; 32],
    latest_key: Mutex<Option<EpochKey>>,
}

struct EpochKey {
    epoch: u64,
    key: [u8; 32],
}

impl Drop for EpochKey {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.key);
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.hash);
    }
}

impl Credentials {
    pub(super) fn new(user: &str, password: &str) -> Self {
        let mut hash = Sha256::new();
        hash.update(password.as_bytes());
        hash.update(&[0]);
        hash.update(user.as_bytes());
        Self {
            user: user.to_owned(),
            hash: hash.finalize(),
            latest_key: Mutex::new(None),
        }
    }

    fn key(&self, seconds: u64) -> [u8; 32] {
        let epoch = key_epoch(seconds);
        let mut cached = self.latest_key.lock();
        if let Some(current) = cached.as_ref().filter(|current| current.epoch == epoch) {
            return current.key;
        }
        let key = tcp_key(&self.hash, epoch);
        *cached = Some(EpochKey { epoch, key });
        key
    }

    fn user_id(&self, nonce: &[u8; NONCE]) -> [u8; 4] {
        let mut digest = Sha256::new();
        digest.update(self.user.as_bytes());
        digest.update(&nonce[..16]);
        digest.finalize()[..4].try_into().unwrap()
    }
}

struct Direction {
    key: [u8; 32],
    nonce: [u8; NONCE],
    subkey: [u8; 32],
}

impl Drop for Direction {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.key);
        crate::crypto::util::zeroize(&mut self.subkey);
    }
}

impl Direction {
    fn new(key: [u8; 32], nonce: [u8; NONCE]) -> Self {
        let subkey = ChaCha20::hchacha20(&key, nonce[..16].try_into().unwrap());
        Self { key, nonce, subkey }
    }

    fn next(&mut self) -> io::Result<(ChaCha20Poly1305, [u8; 12])> {
        let cipher = ChaCha20Poly1305::new(&self.subkey);
        let mut iv = [0; 12];
        iv[4..].copy_from_slice(&self.nonce[16..]);
        let counter = u64::from_be_bytes(self.nonce[16..].try_into().unwrap());
        // Both AEAD operations share the 192-bit counter. HChaCha20 depends
        // only on the prefix, so it is needed again only on a carry into it.
        if counter == u64::MAX {
            let prefix = u128::from_be_bytes(self.nonce[..16].try_into().unwrap());
            let prefix = prefix
                .checked_add(1)
                .ok_or_else(|| invalid("Mieru nonce exhausted"))?
                .to_be_bytes();
            self.nonce[..16].copy_from_slice(&prefix);
            self.subkey = ChaCha20::hchacha20(&self.key, &prefix);
        }
        self.nonce[16..].copy_from_slice(&counter.wrapping_add(1).to_be_bytes());
        Ok((cipher, iv))
    }

    fn seal(&mut self, output: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        let (cipher, iv) = self.next()?;
        let start = output.len();
        output.extend_from_slice(data);
        let mut tag = [0; TAG];
        cipher
            .encrypt_in_place_detached(&iv, &[], &mut output[start..], &mut tag)
            .map_err(|_| invalid("Mieru encryption failed"))?;
        output.extend_from_slice(&tag);
        Ok(())
    }

    fn open(&mut self, record: &mut [u8]) -> io::Result<()> {
        let (cipher, iv) = self.next()?;
        let (data, tag) = record.split_at_mut(record.len() - TAG);
        cipher
            .decrypt_in_place_detached(&iv, &[], data, tag)
            .map_err(|_| invalid("Mieru authentication failed"))
    }
}

const OPEN: u8 = 2;
const OPENED: u8 = 3;
const CLOSE: u8 = 4;
const CLOSED: u8 = 5;
const SEND: u8 = 6;
const RECEIVE: u8 = 7;
const SEND_LOW_ENTROPY: u8 = 10;
const RECEIVE_LOW_ENTROPY: u8 = 11;

pub(super) struct Sender {
    cipher: Direction,
    id: u32,
    seq: u32,
    closed: bool,
    low_entropy: Option<(LowEntropyMode, u8)>,
}

impl Sender {
    fn send(&mut self, output: &mut impl Write, kind: u8, data: &[u8]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "Mieru session closed",
            ));
        }
        // Never resume after a partial ciphertext write, including a socket timeout.
        self.closed = true;
        let low_entropy = self.low_entropy.filter(|_| kind == SEND);
        let kind = if low_entropy.is_some() {
            SEND_LOW_ENTROPY
        } else {
            kind
        };
        let mut meta = [0; META];
        meta[0] = kind;
        meta[2..6].copy_from_slice(&((now()? / 60) as u32).to_be_bytes());
        meta[6..10].copy_from_slice(&self.id.to_be_bytes());
        meta[10..14].copy_from_slice(&self.seq.to_be_bytes());
        let length_offset = if matches!(kind, SEND | SEND_LOW_ENTROPY) {
            meta[18..20].copy_from_slice(&4096u16.to_be_bytes());
            22
        } else {
            15
        };
        let mut entropy = [0; 96];
        let random_len = if low_entropy.is_some() { 96 } else { 64 };
        getrandom::fill(&mut entropy[..random_len]).map_err(io::Error::other)?;
        let layout = low_entropy.map(|(mode, rotation)| {
            let mut positions: [u8; 32] = core::array::from_fn(|i| i as u8);
            let mut mask = 0u32;
            for (i, random) in entropy[64..].iter().take(mode.mask_ones()).enumerate() {
                positions.swap(i, i + usize::from(*random) % (32 - i));
                mask |= 1 << positions[i];
            }
            meta[1] = mode as u8;
            meta[25..29].copy_from_slice(&mask.to_be_bytes());
            meta[29..31].copy_from_slice(&(data.len() as u16).to_be_bytes());
            meta[31] = rotation;
            LowEntropy::new(mode, mask, rotation).expect("validated Mieru settings")
        });
        let wire_size = match layout {
            Some(layout) => layout
                .encoded_len(data.len())
                .ok_or_else(|| invalid("Mieru fragment exceeds low-entropy limit"))?,
            None => data.len(),
        };
        meta[length_offset..length_offset + 2].copy_from_slice(&(wire_size as u16).to_be_bytes());
        let suffix = entropy[0] & 63;
        meta[length_offset + 2] = suffix;
        let mut packet = Vec::with_capacity(NONCE + META + TAG * 2 + wire_size + suffix as usize);
        if kind == OPEN {
            packet.extend_from_slice(&self.cipher.nonce);
        }
        self.cipher.seal(&mut packet, &meta)?;
        if !data.is_empty() {
            let start = packet.len();
            self.cipher.seal(&mut packet, data)?;
            if let Some(layout) = layout {
                packet.resize(start + wire_size + TAG, 0);
                packet.copy_within(
                    start + data.len()..start + data.len() + TAG,
                    start + wire_size,
                );
                if !layout.encode(&mut packet[start..start + wire_size], data.len(), false) {
                    return Err(invalid("Invalid Mieru low-entropy record"));
                }
            }
        }
        packet.extend_from_slice(&entropy[1..1 + suffix as usize]);
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("Mieru sequence exhausted"))?;
        output.write_all(&packet)?;
        self.closed = matches!(kind, CLOSE | CLOSED);
        Ok(())
    }

    pub(super) fn write(&mut self, output: &mut impl Write, data: &[u8]) -> io::Result<usize> {
        let limit = self
            .low_entropy
            .map_or(MAX_FRAGMENT, |(mode, _)| mode.max_fragment());
        let n = data.len().min(limit);
        if n != 0 {
            self.send(output, SEND, &data[..n])?;
        }
        Ok(n)
    }

    pub(super) fn close(&mut self, output: &mut impl Write, reply: bool) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.send(output, if reply { CLOSED } else { CLOSE }, &[])
    }
}

struct Header {
    kind: u8,
    prefix: usize,
    size: usize,
    suffix: usize,
    low_entropy: Option<(LowEntropy, usize)>,
}

impl Header {
    fn parse(meta: &[u8], id: u32, seq: u32, minute: u32) -> io::Result<Self> {
        let timestamp = u32::from_be_bytes(meta[2..6].try_into().unwrap());
        if timestamp.abs_diff(minute) > 4
            || meta[6..10] != id.to_be_bytes()
            || meta[10..14] != seq.to_be_bytes()
        {
            return Err(invalid("Unexpected Mieru timestamp, session or sequence"));
        }
        let kind = meta[0];
        let (prefix, offset, limit) = match (kind, seq) {
            (OPENED, 0) | (CLOSE | CLOSED, 1..) => {
                if meta[14] != 0 {
                    return Err(invalid("Mieru peer rejected session"));
                }
                (0, 15, SESSION_MAX)
            }
            (RECEIVE, 1..) => (meta[21] as usize, 22, MAX_FRAGMENT),
            (RECEIVE_LOW_ENTROPY, 1..) => (meta[21] as usize, 22, usize::from(u16::MAX)),
            _ => return Err(invalid("Unexpected Mieru segment type")),
        };
        let size = u16::from_be_bytes([meta[offset], meta[offset + 1]]) as usize;
        if size > limit || (matches!(kind, RECEIVE | RECEIVE_LOW_ENTROPY) && size == 0) {
            return Err(invalid("Invalid Mieru fragment size"));
        }
        let low_entropy = if kind == RECEIVE_LOW_ENTROPY {
            let mode = LowEntropyMode::from_wire(meta[1])
                .ok_or_else(|| invalid("Unknown Mieru low-entropy mode"))?;
            let half_mask = u32::from_be_bytes(meta[25..29].try_into().unwrap());
            let extracted = usize::from(u16::from_be_bytes([meta[29], meta[30]]));
            let layout = LowEntropy::new(mode, half_mask, meta[31])
                .filter(|layout| layout.encoded_len(extracted) == Some(size))
                .ok_or_else(|| invalid("Invalid Mieru low-entropy metadata"))?;
            Some((layout, extracted))
        } else {
            None
        };
        Ok(Self {
            kind,
            prefix,
            size,
            suffix: meta[offset + 2] as usize,
            low_entropy,
        })
    }
}

pub(super) struct Receiver {
    cipher: Direction,
    id: u32,
    seq: u32,
    header: Option<Header>,
    buffer: Vec<u8>,
    filled: usize,
    plain: std::ops::Range<usize>,
    close: Option<u8>,
    closing: bool,
    failed: bool,
}

impl Receiver {
    // The shared relay can time out anywhere in a record. Retain both the
    // partial input and any already authenticated header across retries.
    fn fill(&mut self, input: &mut impl Read, size: usize) -> io::Result<()> {
        self.buffer.resize(size, 0);
        while self.filled < size {
            match input.read(&mut self.buffer[self.filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "Truncated Mieru stream",
                    ));
                }
                Ok(n) => self.filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.filled = 0;
        Ok(())
    }

    fn receive(&mut self, input: &mut impl Read) -> io::Result<()> {
        if self.header.is_none() {
            self.fill(input, META + TAG)?;
            self.cipher.open(&mut self.buffer)?;
            self.header = Some(Header::parse(
                &self.buffer,
                self.id,
                self.seq,
                (now()? / 60) as u32,
            )?);
        }
        let header = self.header.as_ref().unwrap();
        if header.kind == CLOSED && !self.closing {
            return Err(invalid("Unsolicited Mieru close response"));
        }
        let end = header.prefix + header.size;
        let tag = if header.size == 0 { 0 } else { TAG };
        self.fill(input, end + tag + header.suffix)?;
        let header = self.header.take().unwrap();
        let mut plain_end = end;
        if let Some((layout, extracted)) = header.low_entropy {
            if !layout.decode(&mut self.buffer[header.prefix..end], extracted) {
                return Err(invalid("Invalid Mieru low-entropy padding"));
            }
            plain_end = header.prefix + extracted;
            self.buffer.copy_within(end..end + TAG, plain_end);
        }
        if header.size != 0 {
            self.cipher
                .open(&mut self.buffer[header.prefix..plain_end + TAG])?;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("Mieru sequence exhausted"))?;
        self.plain = header.prefix..plain_end;
        if matches!(header.kind, CLOSE | CLOSED) {
            self.close = Some(header.kind);
        }
        Ok(())
    }

    pub(super) fn expect_close_response(&mut self) {
        self.closing = true;
    }

    pub(super) fn close_requested(&self) -> bool {
        self.close == Some(CLOSE)
    }

    pub(super) fn read(&mut self, input: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(invalid("Mieru stream failed"));
        }
        if self.plain.is_empty() {
            if self.close.is_some() {
                return Ok(0);
            }
            if let Err(e) = self.receive(input) {
                self.failed = !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
                return Err(e);
            }
        }
        let n = self.plain.len().min(buf.len());
        buf[..n].copy_from_slice(&self.buffer[self.plain.start..self.plain.start + n]);
        self.plain.start += n;
        Ok(n)
    }
}

pub(super) fn start(
    io: &mut (impl Read + Write),
    credentials: &Credentials,
    request: &[u8],
    low_entropy: Option<(LowEntropyMode, u8)>,
) -> io::Result<(Sender, Receiver)> {
    if request.len() > SESSION_MAX {
        return Err(invalid("Mieru opening payload too large"));
    }
    let mut seed = [0; NONCE];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let id = u32::from_be_bytes(seed[20..].try_into().unwrap()).max(1);
    let hint = credentials.user_id(&seed);
    seed[20..].copy_from_slice(&hint);
    let key = credentials.key(now()?);
    let mut sender = Sender {
        cipher: Direction::new(key, seed),
        id,
        seq: 0,
        closed: false,
        low_entropy,
    };
    sender.send(io, OPEN, request)?;
    io.flush()?;
    let mut nonce = [0; NONCE];
    io.read_exact(&mut nonce)?;
    if nonce[..16] == seed[..16] || nonce[20..] != credentials.user_id(&nonce) {
        return Err(invalid("Invalid Mieru response nonce"));
    }
    let mut receiver = Receiver {
        cipher: Direction::new(key, nonce),
        id,
        seq: 0,
        header: None,
        buffer: Vec::new(),
        filled: 0,
        plain: 0..0,
        close: None,
        closing: false,
        failed: false,
    };
    receiver.receive(io)?;
    Ok((sender, receiver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::codec::hex_decode;

    #[test]
    fn official_v3_41_loopback_records() {
        // Captured with disposable credentials from the official CLIs. Omit
        // cleartext padding between authenticated fields.
        let credentials = Credentials::new("wire", "test-only");
        let key = credentials.key(1_798_088_872);
        let nonce = hex_decode(b"30563847624847e40b7ac2df2b0fa6f04590b2886f5e8522")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(credentials.user_id(&nonce), nonce[20..]);
        let mut tx = Direction::new(key, nonce);
        let mut meta = [0; META];
        meta[..18].copy_from_slice(&[
            2, 0, 1, 201, 71, 19, 97, 5, 32, 48, 0, 0, 0, 0, 0, 0, 10, 51,
        ]);
        let mut encoded = vec![];
        tx.seal(&mut encoded, &meta).unwrap();
        tx.seal(&mut encoded, &[5, 1, 0, 1, 127, 0, 0, 1, 236, 25])
            .unwrap();
        let expected = concat!(
            "089600a0cb9b4e0db240d678b2fa27038c670e376cbe15f2a9ed871348378c5b3dfacfec0db26af28334f81c810bab94",
            "d2d0851fcae5e68093db0da5b40b3dd1c17fbddb45a5b535df59"
        );
        assert_eq!(encoded, hex_decode(expected.as_bytes()).unwrap());

        let nonce = hex_decode(b"4462795956454137a443560549ead9823e1f5a7730e0d6b9")
            .unwrap()
            .try_into()
            .unwrap();
        let mut rx = Direction::new(key, nonce);
        let mut opened = hex_decode(b"ac90d5cff5bda3d99281a6d9b3d045069dad75187e1087037cc715e2ae2f77b606210583ee709816a784d2fbe98f827b").unwrap();
        let mut data = hex_decode(b"a638ceec40ce7513f2381d726081b69cda70bab395f69a1017dd26c4ec70eb90fc23faf6e0e1be87249405f6ce4b3fdf").unwrap();
        let mut body = hex_decode(b"3e4bfbeb7fed7fed4abe700b53e93178ac77b567e57566338d7b").unwrap();
        rx.open(&mut opened).unwrap();
        rx.open(&mut data).unwrap();
        rx.open(&mut body).unwrap();
        let minute = 1_798_088_872 / 60;
        let header = Header::parse(&opened, 0x61052030, 0, minute).unwrap();
        assert_eq!((header.kind, header.size, header.suffix), (OPENED, 0, 63));
        let header = Header::parse(&data, 0x61052030, 1, minute).unwrap();
        assert_eq!((header.kind, header.size, header.prefix), (RECEIVE, 10, 63));
        assert_eq!(&body[..10], &[5, 0, 0, 1, 127, 0, 0, 1, 236, 31]);
    }

    #[test]
    fn socks_gost_mieru_chain_preserves_domains_and_first_payload() {
        use crate::common::CancellationToken;
        use crate::engine::config::Config;
        use crate::engine::outbound::{OutboundManager, TargetAddr, group::chain::tests::accept};
        use std::{net::TcpListener, sync::Arc, thread, time::Duration};

        for eager in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let profile = Config::import_yaml(&format!(r#"
proxies:
  - {{type: socks5, name: entry, server: 127.0.0.1, port: {port}}}
  - {{type: gost-relay, name: middle, server: only-at-entry.invalid, port: 3128, nodelay: {eager}}}
  - {{type: mieru, name: exit, server: exit.invalid, port: 1080, username: wire, password: test-only}}
proxy-groups:
  - {{type: relay, name: path, proxies: [entry, middle, exit]}}
rules: ['MATCH,path']"#)).unwrap();
            let manager =
                OutboundManager::new(Arc::new(parking_lot::RwLock::new(profile.config))).unwrap();
            let worker = thread::spawn(move || {
                let mut io = accept(listener);
                let expected = b"\x01\x01\0\x13\x02\0\x10\x03\x0cexit.invalid\x04\x38";
                let mut request = [0; 23];
                io.read_exact(&mut request).unwrap();
                assert_eq!(&request, expected);
                if eager {
                    io.write_all(&[1, 0, 0, 0]).unwrap();
                }
                let credentials = Credentials::new("wire", "test-only");
                let mut nonce = [0; NONCE];
                io.read_exact(&mut nonce).unwrap();
                assert_eq!(credentials.user_id(&nonce), nonce[20..]);
                let mut meta = [0; META + TAG];
                io.read_exact(&mut meta).unwrap();
                // The OPEN can cross a two-minute key boundary in flight.
                let received = now().unwrap();
                let mut rx = [received, received.saturating_sub(120)]
                    .into_iter()
                    .find_map(|time| {
                        let mut rx = Direction::new(credentials.key(time), nonce);
                        let mut header = meta;
                        rx.open(&mut header).ok()?;
                        meta = header;
                        Some(rx)
                    })
                    .expect("authenticated Mieru OPEN");
                assert_eq!(meta[0], OPEN);
                let len = u16::from_be_bytes([meta[15], meta[16]]) as usize;
                let mut payload = vec![0; len + TAG + meta[17] as usize];
                io.read_exact(&mut payload).unwrap();
                rx.open(&mut payload[..len + TAG]).unwrap();
                assert_eq!(&payload[..len], b"\x05\x01\0\x03\x06origin\x01\xbb");

                let mut reply = if eager { Vec::new() } else { vec![1, 0, 0, 0] };
                nonce[0] ^= 1;
                let hint = credentials.user_id(&nonce);
                nonce[20..].copy_from_slice(&hint);
                reply.extend_from_slice(&nonce);
                let mut tx = Direction::new(rx.key, nonce);
                let data = b"\x05\0\0\x01\x7f\0\0\x01\0\x50ready";
                let mut header = [0; META];
                header[0] = OPENED;
                header[2..14].copy_from_slice(&meta[2..14]);
                header[15..17].copy_from_slice(&(data.len() as u16).to_be_bytes());
                tx.seal(&mut reply, &header).unwrap();
                tx.seal(&mut reply, data).unwrap();
                io.write_all(&reply).unwrap();
                io.read_exact(&mut meta).unwrap();
                rx.open(&mut meta).unwrap();
                assert_eq!(meta[0], SEND);
                assert_eq!(&meta[22..24], &[0, 4]);
                let mut upload = vec![0; 4 + TAG + meta[24] as usize];
                io.read_exact(&mut upload).unwrap();
                rx.open(&mut upload[..4 + TAG]).unwrap();
                assert_eq!(&upload[..4], b"ping");
            });
            let path = manager.get_proxy("path").unwrap();
            let mut tunnel = path
                .tcp_dialer()
                .unwrap()
                .dial_tcp(
                    &CancellationToken::new(),
                    &TargetAddr::Domain("origin".into(), 443),
                )
                .unwrap();
            tunnel
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut greeting = [0; 5];
            tunnel.read_exact(&mut greeting).unwrap();
            assert_eq!(&greeting, b"ready");
            tunnel.write_all(b"ping").unwrap();
            worker.join().unwrap();
        }
    }

    fn direction() -> Direction {
        Direction::new([9; 32], [3; NONCE])
    }

    #[test]
    fn nonce_carry_updates_only_the_next_record_key() {
        let key = [5; 32];
        let mut nonce = [0; NONCE];
        nonce[16..].fill(255);
        let mut direction = Direction::new(key, nonce);
        let expected_old = ChaCha20Poly1305::new(&ChaCha20::hchacha20(&key, &[0; 16]));
        let (cipher, iv) = direction.next().unwrap();
        let mut tag = [0; TAG];
        let mut expected_tag = [0; TAG];
        cipher
            .encrypt_in_place_detached(&iv, &[], &mut [], &mut tag)
            .unwrap();
        expected_old
            .encrypt_in_place_detached(&iv, &[], &mut [], &mut expected_tag)
            .unwrap();
        assert_eq!(tag, expected_tag);
        assert_eq!(direction.nonce[15], 1);
        assert_eq!(&direction.nonce[16..], &[0; 8]);
        assert_eq!(
            direction.subkey,
            ChaCha20::hchacha20(&key, &1u128.to_be_bytes())
        );
        assert!(Direction::new(key, [255; NONCE]).next().is_err());
    }

    fn receiver() -> Receiver {
        Receiver {
            cipher: direction(),
            id: 1,
            seq: 1,
            header: None,
            buffer: Vec::new(),
            filled: 0,
            plain: 0..0,
            close: None,
            closing: false,
            failed: false,
        }
    }

    fn record() -> Vec<u8> {
        let mut meta = [0; META];
        meta[0] = RECEIVE;
        meta[2..6].copy_from_slice(&((now().unwrap() / 60) as u32).to_be_bytes());
        meta[9] = 1;
        meta[13] = 1;
        meta[21..25].copy_from_slice(&[2, 0, 3, 1]);
        let mut out = vec![];
        let mut cipher = direction();
        cipher.seal(&mut out, &meta).unwrap();
        out.extend_from_slice(&[6, 7]);
        cipher.seal(&mut out, b"abc").unwrap();
        out.push(8);
        out
    }

    #[test]
    fn rejects_modified_tags_and_truncation_without_releasing_plaintext() {
        let packet = record();
        for index in [0, 47, 50, 68] {
            let mut bad = packet.clone();
            bad[index] ^= 1;
            let mut rx = receiver();
            let mut buf = [0; 3];
            assert_eq!(
                rx.read(&mut &bad[..], &mut buf).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            assert!(rx.read(&mut &packet[..], &mut buf).is_err());
            assert_eq!(buf, [0; 3]);
        }
        for cut in [0, 47, 48, 55, 69] {
            assert_eq!(
                receiver()
                    .read(&mut &packet[..cut], &mut [0; 3])
                    .unwrap_err()
                    .kind(),
                ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn resumes_across_timeouts_in_header_payload_and_padding() {
        struct Partial<'a>(&'a [u8]);
        impl Read for Partial<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Err(ErrorKind::TimedOut.into());
                }
                self.0.read(buf)
            }
        }
        let packet = record();
        let mut rx = receiver();
        let mut data = [0; 3];
        for part in [&packet[..7], &packet[7..53], &packet[53..69]] {
            assert_eq!(
                rx.read(&mut Partial(part), &mut data).unwrap_err().kind(),
                ErrorKind::TimedOut
            );
        }
        assert_eq!(rx.read(&mut &packet[69..], &mut data[..1]).unwrap(), 1);
        assert_eq!(rx.read(&mut io::empty(), &mut data[1..]).unwrap(), 2);
        assert_eq!(&data, b"abc");
    }

    #[test]
    fn only_accepts_close_responses_after_local_close() {
        let mut packet = vec![];
        let mut tx = Sender {
            cipher: direction(),
            id: 1,
            seq: 1,
            closed: false,
            low_entropy: None,
        };
        tx.close(&mut packet, true).unwrap();
        assert!(tx.write(&mut packet, b"late").is_err());
        let mut buf = [0];
        assert!(receiver().read(&mut &packet[..], &mut buf).is_err());
        let mut rx = receiver();
        rx.expect_close_response();
        assert_eq!(rx.read(&mut &packet[..], &mut buf).unwrap(), 0);
        assert_eq!(rx.read(&mut io::empty(), &mut buf).unwrap(), 0);
        assert!(!rx.close_requested());
    }

    #[test]
    fn writes_bounded_segments_and_never_reuses_a_partial_record() {
        let mut tx = Sender {
            cipher: direction(),
            id: 1,
            seq: 1,
            closed: false,
            low_entropy: None,
        };
        let mut packet = vec![];
        let data = vec![42; MAX_FRAGMENT + 1];
        assert_eq!(tx.write(&mut packet, &data).unwrap(), MAX_FRAGMENT);
        let mut rx = direction();
        rx.open(&mut packet[..META + TAG]).unwrap();
        assert_eq!(packet[0], SEND);
        assert_eq!(&packet[22..24], &32768u16.to_be_bytes());
        let end = packet.len() - packet[24] as usize;
        rx.open(&mut packet[META + TAG..end]).unwrap();
        assert_eq!(&packet[META + TAG..end - TAG], &data[..MAX_FRAGMENT]);
        assert!(tx.write(&mut &mut [0; 12][..], b"x").is_err());
        assert!(tx.write(&mut packet, b"x").is_err());
    }

    #[test]
    fn binds_metadata_to_session_direction_time_sequence_and_limits() {
        let mut meta = [0; META];
        meta[0] = OPENED;
        meta[9] = 42;
        meta[15..17].copy_from_slice(&1024u16.to_be_bytes());
        assert!(Header::parse(&meta, 42, 0, 0).is_ok());
        meta[16] = 1;
        assert!(Header::parse(&meta, 42, 0, 0).is_err());
        meta[16] = 0;
        meta[14] = 1;
        assert!(Header::parse(&meta, 42, 0, 0).is_err());
        meta[0] = RECEIVE;
        meta[13] = 1;
        meta[22..24].copy_from_slice(&32768u16.to_be_bytes());
        assert!(Header::parse(&meta, 42, 1, 0).is_ok());
        for (id, seq, minute) in [(43, 1, 0), (42, 2, 0), (42, 1, 5)] {
            assert!(Header::parse(&meta, id, seq, minute).is_err());
        }
        meta[23] = 1;
        assert!(Header::parse(&meta, 42, 1, 0).is_err());
        meta[23] = 0;
        meta[0] = SEND;
        assert!(Header::parse(&meta, 42, 1, 0).is_err());
    }
}
