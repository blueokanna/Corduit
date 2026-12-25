//! Snell v3 uses an authenticated two-byte length. Versions 4 and 5 use a
//! seven-byte header and interleave padding with the sealed payload. Version 6
//! adds profile-shaped records and distinct unshaped and raw record modes.
use crate::common::error::{Error, Result};
use crate::common::stream::{BoxStream, SyncStream};
use crate::crypto::aead::{AeadInPlace, Aes128Gcm};
use crate::crypto::kdf::{Argon2idParams, argon2id};
use crate::crypto::util::zeroize;
use crate::protocol::salts::SaltHistory;
use crate::protocol::snell_v6::{Chunks, MAX_PAYLOAD as V6_MAX_PAYLOAD, Mode, Profile};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RECORD_TIMEOUT: Duration = Duration::from_secs(30);
/// Version byte of the sealed header.
const HEADER_VERSION: u8 = 0x04;
/// Plaintext header length.
const HEADER_PLAIN_LEN: usize = 7;
/// AEAD tag length.
const AEAD_TAG_LEN: usize = 16;
/// Sealed header length.
const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
/// Salt length prepended to the first record of each direction.
const SALT_LEN: usize = 16;
/// Nonce length for AES-GCM.
const NONCE_LEN: usize = 12;
/// Largest payload one record can describe (`u16`, and the reference caps it at
/// 0x3fff).
pub(crate) const MAX_PAYLOAD_LEN: usize = 0x3fff;
/// First byte of the request body.
pub(crate) const REQUEST_VERSION: u8 = 0x01;
pub(crate) const COMMAND_CONNECT: u8 = 0x01;
pub(crate) const COMMAND_CONNECT_V2: u8 = 0x05;
pub(crate) const COMMAND_UDP: u8 = 0x06;
/// `Ping`, used by health checks.
pub(crate) const COMMAND_PING: u8 = 0x00;
/// First byte of a successful reply.
pub(crate) const REPLY_TUNNEL: u8 = 0x00;
/// First byte of a failed reply, followed by a code and a message.
pub(crate) const REPLY_ERROR: u8 = 0x02;

/// Initial-record padding range from the reference (`0x100..0x200`).
const INITIAL_PADDING_MIN: usize = 0x100;
const INITIAL_PADDING_SPAN: usize = 0x100;
/// Padding range for later records. Non-zero, so the mask is always applied.
const LATER_PADDING_MAX: usize = 64;

/// The AEAD state of one direction: a key, a nonce, and the rule for advancing
/// it.
///
/// The nonce advances once per AEAD operation, so one record consumes two
/// values — the header's and the payload's. That is the detail an
/// implementation is most likely to get wrong, and the reason this is a type
/// with the advance inside `seal`/`open` rather than three free functions.
struct Direction {
    cipher: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
}

impl Direction {
    fn new(mut key: [u8; 16]) -> Self {
        let cipher = Aes128Gcm::new(&key);
        zeroize(&mut key);
        Self {
            cipher,
            nonce: [0u8; NONCE_LEN],
        }
    }

    /// Little-endian byte-wise increment, exactly as the reference does it: the
    /// first byte is incremented, and only a wrap carries onward.
    fn advance(&mut self) {
        for byte in self.nonce.iter_mut() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    /// Seal with the current nonce and advance.
    fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.resize(out.len() + AEAD_TAG_LEN, 0);
        self.seal_with_aad(&[], &mut out[start..])
    }

    fn seal_with_aad(&mut self, aad: &[u8], record: &mut [u8]) -> Result<()> {
        let (body, tag) = record
            .split_last_chunk_mut::<AEAD_TAG_LEN>()
            .expect("tag space");
        self.cipher
            .encrypt_in_place_detached(&self.nonce, aad, body, tag)
            .map_err(|e| Error::protocol(format!("Snell seal failed: {e}")))?;
        self.advance();
        Ok(())
    }

    /// Open with the current nonce and advance.
    ///
    /// The nonce is advanced only after the tag has verified: a record that
    /// fails authentication must not desynchronise the two sides' counters,
    /// because the connection is torn down either way and a half-advanced
    /// counter would make the diagnosis harder.
    fn open<'a>(&mut self, ciphertext: &'a mut [u8]) -> Result<&'a [u8]> {
        self.open_with_aad(&[], ciphertext)
    }

    fn open_with_aad<'a>(&mut self, aad: &[u8], ciphertext: &'a mut [u8]) -> Result<&'a [u8]> {
        let (body, tag) = ciphertext
            .split_last_chunk_mut::<AEAD_TAG_LEN>()
            .ok_or_else(|| Error::protocol("Truncated Snell record"))?;
        self.cipher
            .decrypt_in_place_detached(&self.nonce, aad, body, tag)
            .map_err(|_| Error::protocol("Snell record failed authentication"))?;
        self.advance();
        Ok(body)
    }
}

/// `EVP`-free key derivation: Argon2id over the psk and the record salt.
fn derive_key(psk: &[u8], salt: &[u8]) -> Result<[u8; 16]> {
    let mut tag = argon2id(
        psk,
        salt,
        &[],
        &[],
        Argon2idParams {
            memory_kib: 8,
            iterations: 3,
            lanes: 1,
            tag_len: 32,
        },
    )
    .map_err(|e| Error::protocol(format!("Snell key derivation: {e}")))?;

    let mut key = [0u8; 16];
    key.copy_from_slice(&tag[..16]);
    zeroize(&mut tag);
    Ok(key)
}

/// Exchange the even-indexed bytes of `padding` and `cipher`.
///
/// The operation is its own inverse, which is the whole trick: the writer
/// randomises the low bytes of the record's opening while the payload it masks
/// is still recoverable by the reader, and neither side needs to know the
/// other's padding bytes.
fn swap_even(padding: &mut [u8], cipher: &mut [u8]) {
    let limit = padding.len().min(cipher.len());
    let mut index = 0;
    while index < limit {
        std::mem::swap(&mut padding[index], &mut cipher[index]);
        index += 2;
    }
}

/// The 7-byte plaintext header.
fn encode_header(padding_len: usize, payload_len: usize) -> [u8; HEADER_PLAIN_LEN] {
    let mut header = [0u8; HEADER_PLAIN_LEN];
    header[0] = HEADER_VERSION;
    header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
    header
}

/// The parsed 7-byte header.
fn decode_header(plain: &[u8]) -> Result<(usize, usize)> {
    if plain.len() != HEADER_PLAIN_LEN {
        return Err(Error::protocol(format!(
            "Snell header is {} bytes, expected {HEADER_PLAIN_LEN}",
            plain.len()
        )));
    }
    if plain[0] != HEADER_VERSION {
        return Err(Error::protocol(format!(
            "Snell record header version is 0x{:02x}, expected 0x{HEADER_VERSION:02x}",
            plain[0]
        )));
    }
    // The reference leaves these two bytes zero; anything else means the record
    // is not the shape this implementation understands.
    if plain[1] != 0 || plain[2] != 0 {
        return Err(Error::protocol(format!(
            "Snell header reserved bytes are {:02x} {:02x}, expected zero",
            plain[1], plain[2]
        )));
    }
    let padding_len = usize::from(u16::from_be_bytes([plain[3], plain[4]]));
    let payload_len = usize::from(u16::from_be_bytes([plain[5], plain[6]]));
    if payload_len > MAX_PAYLOAD_LEN
        || padding_len > MAX_PAYLOAD_LEN
        || (payload_len == 0 && padding_len != 0)
    {
        return Err(Error::protocol("Invalid Snell payload or padding length"));
    }
    Ok((padding_len, payload_len))
}

/// Where a record's padding length comes from.
fn padding_len(first: bool) -> Result<usize> {
    let draw =
        getrandom::u32().map_err(|e| Error::network(format!("Snell padding: {e}")))? as usize;
    Ok(if first {
        INITIAL_PADDING_MIN + draw % INITIAL_PADDING_SPAN
    } else {
        1 + draw % LATER_PADDING_MAX
    })
}

enum ReadStage {
    Salt,
    Header,
    Body { padding: usize, len: usize },
    End,
}

#[derive(PartialEq, Eq)]
enum TunnelReply {
    None,
    SendOnReady,
    Awaiting,
    Failed,
}

#[derive(Clone)]
pub(crate) enum V6Codec {
    Shaped(Arc<Profile>),
    Unshaped,
    Raw,
}

impl V6Codec {
    pub(crate) fn new(mode: Mode, psk: &[u8]) -> Self {
        match mode {
            Mode::Default => Self::Shaped(Arc::new(Profile::new(psk))),
            Mode::Unshaped => Self::Unshaped,
            Mode::UnsafeRaw => Self::Raw,
        }
    }

    fn profile(&self) -> Option<&Profile> {
        match self {
            Self::Shaped(profile) => Some(profile),
            Self::Unshaped | Self::Raw => None,
        }
    }

    fn salt_len(&self) -> usize {
        match self {
            Self::Shaped(profile) => profile.salt_size(),
            Self::Unshaped => SALT_LEN,
            Self::Raw => 0,
        }
    }

    fn raw(&self) -> bool {
        matches!(self, Self::Raw)
    }
}

struct V6State {
    codec: V6Codec,
    read_seq: u32,
    write_seq: u32,
    chunks: Chunks,
    output: Vec<u8>,
    datagrams: bool,
    write_closed: bool,
}

/// A Snell session as a duplex stream: records in, records out.
///
/// `read` decodes whole records into a buffer and serves bytes from it;
/// `write` seals each call into one record (splitting at the payload ceiling).
pub(crate) struct SnellStream {
    inner: BoxStream,
    read: Option<Direction>,
    write: Option<Direction>,
    salts: Arc<SaltHistory>,
    pending_salt: Option<[u8; SALT_LEN]>,
    reply: TunnelReply,
    psk: Vec<u8>,
    version: u8,
    v6: Option<Box<V6State>>,
    stage: ReadStage,
    wire: Vec<u8>,
    filled: usize,
    partial_since: Option<Instant>,
    // Only this range of the receive buffer has passed authentication.
    plaintext: std::ops::Range<usize>,
}

impl SnellStream {
    pub(crate) fn new(inner: BoxStream, psk: &[u8], version: u8, salts: Arc<SaltHistory>) -> Self {
        Self {
            inner,
            read: None,
            write: None,
            salts,
            pending_salt: None,
            reply: TunnelReply::None,
            psk: psk.to_vec(),
            version,
            v6: None,
            stage: ReadStage::Salt,
            wire: vec![0; SALT_LEN],
            filled: 0,
            partial_since: None,
            plaintext: 0..0,
        }
    }

    pub(crate) fn new_v6(
        inner: BoxStream,
        psk: &[u8],
        salts: Arc<SaltHistory>,
        codec: V6Codec,
    ) -> Self {
        let mut stream = Self::new(inner, psk, 6, salts);
        if codec.raw() {
            stream.stage = ReadStage::Header;
        } else {
            stream.wire.resize(codec.salt_len(), 0);
        }
        stream.v6 = Some(Box::new(V6State {
            codec,
            read_seq: 0,
            write_seq: 0,
            chunks: Chunks::default(),
            output: Vec::new(),
            datagrams: false,
            write_closed: false,
        }));
        stream
    }

    pub(crate) fn use_datagram_records(&mut self) {
        if let Some(v6) = &mut self.v6 {
            v6.datagrams = true;
        }
    }

    pub(crate) fn write_request(&mut self, request: &[u8]) -> Result<()> {
        if self.v6.is_some() {
            self.write_v6_record(request, true)?;
        } else {
            self.write_all(request)?;
        }
        Ok(())
    }

    pub(crate) fn version(&self) -> u8 {
        self.version
    }

    pub(crate) fn defer_ack(&mut self) {
        self.reply = TunnelReply::SendOnReady;
    }

    /// A CONNECT_V2 server can prepend its verdict to the first downstream
    /// data. Client-first protocols must be able to write before that read.
    pub(crate) fn expect_connect_reply(&mut self) -> Result<()> {
        if self.version == 3 {
            self.read_reply(false)
        } else {
            self.reply = TunnelReply::Awaiting;
            Ok(())
        }
    }

    // A tunnel acknowledgement and the first UDP reply can share a record.
    pub(crate) fn record(&mut self) -> Result<Option<&[u8]>> {
        if self.plaintext.is_empty() && !self.read_record()? {
            return Ok(None);
        }
        Ok(Some(&self.wire[std::mem::take(&mut self.plaintext)]))
    }

    pub(crate) fn read_reply(&mut self, ping: bool) -> Result<()> {
        if !self.read_record()? {
            return Err(Error::protocol("Missing Snell reply"));
        }
        let body = std::mem::take(&mut self.plaintext);
        match &self.wire[body.clone()] {
            [REPLY_TUNNEL, ..] => self.plaintext = body.start + 1..body.end,
            [0x01] if ping => (),
            [REPLY_ERROR, code, len, msg @ ..] if msg.len() == usize::from(*len) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("Snell server refused the request (code {code})"),
                )
                .into());
            }
            _ => return Err(Error::protocol("Invalid Snell reply")),
        }
        Ok(())
    }

    // A relay poll can expire partway through any field. Keep both the bytes
    // and the stage so a retry never opens the same header with the next nonce.
    fn read_record(&mut self) -> Result<bool> {
        let header_len = if let Some(v6) = &self.v6 {
            if v6.codec.raw() {
                HEADER_PLAIN_LEN
            } else {
                HEADER_CIPHER_LEN
                    + v6.codec
                        .profile()
                        .map_or(0, |profile| profile.prefix_len(v6.read_seq))
            }
        } else if self.version == 3 {
            2 + AEAD_TAG_LEN
        } else {
            HEADER_CIPHER_LEN
        };
        debug_assert!(self.plaintext.is_empty());
        while !matches!(self.stage, ReadStage::End) {
            if matches!(self.stage, ReadStage::Header) {
                self.wire.resize(header_len, 0);
            }
            while self.filled < self.wire.len() {
                if self
                    .partial_since
                    .is_some_and(|start| start.elapsed() >= RECORD_TIMEOUT)
                {
                    return Err(Error::network("Snell record deadline exceeded"));
                }
                let n = match self.inner.read(&mut self.wire[self.filled..]) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    other => other?,
                };
                if n == 0 {
                    self.stage = ReadStage::End;
                    if self.partial_since.is_some() {
                        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                    }
                    return Ok(false);
                }
                self.partial_since.get_or_insert_with(Instant::now);
                self.filled += n;
            }
            self.filled = 0;
            match std::mem::replace(&mut self.stage, ReadStage::End) {
                ReadStage::Salt => {
                    let salt = match self.v6.as_ref().and_then(|v6| v6.codec.profile()) {
                        Some(profile) => profile
                            .extract_salt(&self.wire)
                            .expect("profile salt length"),
                        None => self.wire.as_slice().try_into().expect("fixed salt length"),
                    };
                    self.read = Some(Direction::new(derive_key(&self.psk, &salt)?));
                    self.pending_salt = Some(salt);
                }
                ReadStage::Header => {
                    let (padding, len) = if let Some(v6) = &self.v6 {
                        v6.open_header(&mut self.wire, self.read.as_mut())?
                    } else if self.version == 3 {
                        let plain = self
                            .read
                            .as_mut()
                            .expect("salt read")
                            .open(&mut self.wire)?;
                        let length = u16::from_be_bytes([plain[0], plain[1]]);
                        if usize::from(length) > MAX_PAYLOAD_LEN {
                            return Err(Error::protocol("Oversized Snell v3 record"));
                        }
                        (0, usize::from(length))
                    } else {
                        decode_header(
                            self.read
                                .as_mut()
                                .expect("salt read")
                                .open(&mut self.wire)?,
                        )?
                    };
                    if len == 0 && padding == 0 {
                        return Ok(false);
                    }
                    let tag = len != 0 && self.v6.as_ref().is_none_or(|v6| !v6.codec.raw());
                    self.stage = ReadStage::Body { padding, len };
                    self.wire
                        .resize(padding + len + usize::from(tag) * AEAD_TAG_LEN, 0);
                    continue;
                }
                ReadStage::Body { padding, len } => {
                    if len == 0 {
                        return Ok(false);
                    }
                    let (pad, sealed) = self.wire.split_at_mut(padding);
                    match &mut self.v6 {
                        Some(v6) => v6.open_body(pad, sealed, self.read.as_mut())?,
                        None => {
                            swap_even(pad, sealed);
                            self.read.as_mut().expect("salt read").open(sealed)?;
                        }
                    }
                    if let Some(salt) = self.pending_salt.take() {
                        self.salts.remember(&salt)?;
                    }
                    self.plaintext = padding..padding + len;
                    self.partial_since = None;
                    self.stage = ReadStage::Header;
                    return Ok(true);
                }
                ReadStage::End => unreachable!(),
            }
            self.stage = ReadStage::Header;
        }
        Ok(false)
    }

    /// Seal `buf` into one record and write it.
    fn write_record(&mut self, buf: &[u8]) -> Result<usize> {
        if self.v6.is_some() {
            return self.write_v6_record(buf, false);
        }
        let take = buf.len().min(MAX_PAYLOAD_LEN);
        let first = self.write.is_none();

        let padding = if self.version == 3 {
            0
        } else {
            padding_len(first)?
        };
        let mut out = Vec::with_capacity(
            usize::from(first) * SALT_LEN + HEADER_CIPHER_LEN + padding + take + AEAD_TAG_LEN,
        );
        if first {
            let mut salt = [0u8; SALT_LEN];
            getrandom::fill(&mut salt).map_err(|e| Error::network(format!("Snell salt: {e}")))?;
            self.salts.remember(&salt)?;
            self.write = Some(Direction::new(derive_key(&self.psk, &salt)?));
            out.extend_from_slice(&salt);
        }
        let direction = self.write.as_mut().expect("just initialised");

        if self.version == 3 {
            direction.seal(&(take as u16).to_be_bytes(), &mut out)?;
        } else {
            direction.seal(&encode_header(padding, take), &mut out)?;
        }
        let start = out.len();
        out.resize(start + padding, 0);
        if padding != 0 {
            getrandom::fill(&mut out[start..])
                .map_err(|e| Error::network(format!("Snell padding: {e}")))?;
        }
        direction.seal(&buf[..take], &mut out)?;
        let (pad, sealed) = out[start..].split_at_mut(padding);
        swap_even(pad, sealed);

        self.inner.write_all(&out)?;
        Ok(take)
    }

    fn write_v6_record(&mut self, payload: &[u8], whole: bool) -> Result<usize> {
        let state = self.v6.as_mut().expect("Snell v6 state");
        if state.write_closed {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
        }
        let profile = state.codec.profile();
        let first = self.write.is_none() && !state.codec.raw();
        let take = if let Some(profile) = profile {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let limit = state.chunks.payload_limit(profile, state.write_seq, now);
            if whole || state.datagrams {
                payload.len()
            } else {
                payload.len().min(limit)
            }
        } else if whole || state.datagrams {
            payload.len()
        } else {
            payload.len().min(V6_MAX_PAYLOAD)
        };
        let len = u16::try_from(take).map_err(|_| Error::protocol("Oversized Snell v6 record"))?;
        let out = &mut state.output;
        out.clear();
        if first {
            let mut salt = [0; SALT_LEN];
            getrandom::fill(&mut salt).map_err(|e| Error::network(format!("Snell salt: {e}")))?;
            self.salts.remember(&salt)?;
            self.write = Some(Direction::new(derive_key(&self.psk, &salt)?));
            if let Some(profile) = profile {
                out.resize(profile.salt_size(), 0);
                assert!(profile.write_salt(&salt, out));
            } else {
                out.extend_from_slice(&salt);
            }
        }
        let salt_end = out.len();
        let prefix = profile.map_or(0, |profile| profile.prefix_len(state.write_seq));
        let padding = profile.map_or(0, |profile| {
            profile.padding_len(state.write_seq, len, first)
        });
        out.resize(salt_end + prefix, 0);
        if let Some(profile) = profile {
            profile.fill_padding(state.write_seq, &mut out[salt_end..]);
        }
        let header = out.len();
        out.extend_from_slice(&encode_header(padding, take));
        if let Some(direction) = &mut self.write {
            out.resize(out.len() + AEAD_TAG_LEN, 0);
            let (prefix, encrypted) = out[salt_end..].split_at_mut(prefix);
            direction.seal_with_aad(prefix, encrypted)?;
        }
        let pad = out.len();
        debug_assert!(pad > header);
        out.resize(pad + padding, 0);
        if let Some(profile) = profile {
            profile.fill_padding(state.write_seq, &mut out[pad..]);
        }
        out.extend_from_slice(&payload[..take]);
        if let Some(direction) = &mut self.write
            && take != 0
        {
            out.resize(out.len() + AEAD_TAG_LEN, 0);
            let (padding, encrypted) = out[pad..].split_at_mut(padding);
            direction.seal_with_aad(padding, encrypted)?;
            if let Some(profile) = profile {
                profile.mix_payload(state.write_seq, padding, encrypted);
            }
        }
        state.write_seq = state.write_seq.wrapping_add(1);
        self.inner.write_all(out)?;
        Ok(take)
    }
}

impl V6State {
    fn open_header(
        &self,
        wire: &mut [u8],
        direction: Option<&mut Direction>,
    ) -> Result<(usize, usize)> {
        let profile = self.codec.profile();
        let prefix = profile.map_or(0, |profile| profile.prefix_len(self.read_seq));
        let (aad, header) = wire.split_at_mut(prefix);
        let plain = if let Some(direction) = direction {
            direction.open_with_aad(aad, header)?
        } else {
            header
        };
        if plain[0] != HEADER_VERSION || (profile.is_none() && plain[1..3] != [0, 0]) {
            return Err(Error::protocol("Invalid Snell v6 record header"));
        }
        let padding = usize::from(u16::from_be_bytes([plain[3], plain[4]]));
        if profile.is_none() && padding != 0 {
            return Err(Error::protocol("Unexpected Snell v6 record padding"));
        }
        Ok((
            padding,
            usize::from(u16::from_be_bytes([plain[5], plain[6]])),
        ))
    }

    fn open_body(
        &mut self,
        padding: &mut [u8],
        wire: &mut [u8],
        direction: Option<&mut Direction>,
    ) -> Result<()> {
        if let Some(profile) = self.codec.profile() {
            profile.mix_payload(self.read_seq, padding, wire);
        }
        if let Some(direction) = direction {
            direction.open_with_aad(padding, wire)?;
        }
        self.read_seq = self.read_seq.wrapping_add(1);
        Ok(())
    }
}

impl Read for SnellStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.reply == TunnelReply::Awaiting {
            match self.read_reply(false) {
                Ok(()) => self.reply = TunnelReply::None,
                Err(Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(e);
                }
                Err(e) => {
                    self.reply = TunnelReply::Failed;
                    return Err(as_io(e));
                }
            }
        }
        if self.reply == TunnelReply::Failed {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        while self.plaintext.is_empty() {
            match self.read_record() {
                Ok(true) => {}
                // A clean close between records is the end of the stream.
                Ok(false) => return Ok(0),
                Err(e) => return Err(as_io(e)),
            }
        }
        let take = self.plaintext.len().min(buf.len());
        let start = self.plaintext.start;
        buf[..take].copy_from_slice(&self.wire[start..start + take]);
        self.plaintext.start += take;
        Ok(take)
    }
}

fn as_io(error: Error) -> std::io::Error {
    match error {
        Error::Io(e) => e,
        e => std::io::Error::other(e),
    }
}

impl Write for SnellStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.reply == TunnelReply::Failed {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        // The nonce or a partial record may already have reached the wire.
        self.write_record(buf)
            .inspect_err(|_| self.reply = TunnelReply::Failed)
            .map_err(as_io)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Drop for SnellStream {
    fn drop(&mut self) {
        zeroize(&mut self.psk);
    }
}

impl SyncStream for SnellStream {
    fn on_relay_ready(&mut self) -> std::io::Result<()> {
        if self.reply == TunnelReply::SendOnReady {
            self.reply = TunnelReply::None;
            self.write_all(&[REPLY_TUNNEL])?;
            self.flush()?;
        }
        Ok(())
    }

    fn shutdown(&self, how: Shutdown) -> std::io::Result<()> {
        if how == Shutdown::Both {
            self.inner.shutdown(how)
        } else {
            Ok(())
        }
    }

    fn finish_write(&mut self) -> std::io::Result<()> {
        if self.v6.as_ref().is_some_and(|state| !state.write_closed) {
            let result = self.write_v6_record(&[], true);
            self.v6.as_mut().expect("Snell v6 state").write_closed = true;
            result.map_err(as_io)?;
            self.flush()?;
        }
        Ok(())
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_carries_the_lengths_big_endian_in_the_documented_offsets() {
        let header = encode_header(0x0102, 0x0304);
        assert_eq!(header, [0x04, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04]);
        assert_eq!(decode_header(&header).unwrap(), (0x0102, 0x0304));
    }

    #[test]
    fn a_header_that_is_not_this_shape_is_refused() {
        let mut wrong_version = encode_header(0, 10);
        wrong_version[0] = 0x03;
        assert!(decode_header(&wrong_version).is_err());

        let mut reserved = encode_header(0, 10);
        reserved[1] = 1;
        assert!(decode_header(&reserved).is_err());
        assert_eq!(
            decode_header(&encode_header(0, MAX_PAYLOAD_LEN)).unwrap().1,
            MAX_PAYLOAD_LEN
        );
        assert!(decode_header(&[0x04, 0, 0, 0, 0, 0]).is_err());
        assert!(decode_header(&encode_header(1, 0)).is_err());
        assert!(decode_header(&encode_header(MAX_PAYLOAD_LEN + 1, 1)).is_err());
        assert!(decode_header(&encode_header(0, MAX_PAYLOAD_LEN + 1)).is_err());
    }

    #[test]
    fn the_padding_swap_is_its_own_inverse_and_only_touches_even_indices() {
        let mut padding = vec![1u8, 2, 3, 4, 5, 6];
        let mut cipher = vec![9u8, 8, 7, 6, 5];
        let (original_padding, original_cipher) = (padding.clone(), cipher.clone());

        swap_even(&mut padding, &mut cipher);
        assert_eq!(padding[..4], [9, 2, 7, 4], "even indices exchanged");
        assert_eq!(cipher[..4], [1, 8, 3, 6]);
        assert_eq!(padding[4], 5, "beyond the shorter slice stays put");
        assert_eq!(padding[5], 6);

        swap_even(&mut padding, &mut cipher);
        assert_eq!(padding, original_padding, "applying it twice restores");
        assert_eq!(cipher, original_cipher);
    }

    #[test]
    fn the_nonce_advances_once_per_aead_operation() {
        let mut direction = Direction::new([0u8; 16]);
        assert_eq!(direction.nonce, [0u8; NONCE_LEN]);
        let mut out = Vec::new();
        direction.seal(b"header", &mut out).unwrap();
        assert_eq!(direction.nonce[0], 1);
        direction.seal(b"payload", &mut out).unwrap();
        assert_eq!(direction.nonce[0], 2);
        direction.nonce[0] = 0xff;
        direction.advance();
        assert_eq!(direction.nonce[0], 0);
        assert_eq!(direction.nonce[1], 1);
    }

    #[test]
    fn a_record_sealed_with_one_key_does_not_open_with_another() {
        let mut a = Direction::new([1u8; 16]);
        let mut b = Direction::new([2u8; 16]);
        let mut sealed = Vec::new();
        a.seal(b"secret", &mut sealed).unwrap();
        assert!(
            b.open(&mut sealed).is_err(),
            "a different key must fail the tag"
        );
    }

    #[test]
    fn a_failed_open_does_not_advance_the_counter() {
        let mut direction = Direction::new([3u8; 16]);
        assert!(direction.open(&mut [0u8; 32]).is_err());
        assert_eq!(direction.nonce, [0u8; NONCE_LEN]);
    }

    #[test]
    fn key_derivation_is_deterministic_and_salt_dependent() {
        let a = derive_key(b"psk", b"0123456789abcdef").unwrap();
        let b = derive_key(b"psk", b"0123456789abcdef").unwrap();
        assert_eq!(a, b);
        let c = derive_key(b"psk", b"fedcba9876543210").unwrap();
        assert_ne!(a, c);
        let d = derive_key(b"psK", b"0123456789abcdef").unwrap();
        assert_ne!(a, d);
    }
}
