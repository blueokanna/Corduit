//! QUIC v1 client transport (RFC 9000 + RFC 9002) built on courierust's
//! public packet/frame/protection codecs.
//!
//! A single driver thread owns the connected UDP socket and drives the
//! transport. All outbound datagrams are built under the state lock by
//! [`QuicConn::build_outbound`] and sent *after* the lock is released.
//! Inbound packets are un-protected, parsed, and fed into the shared
//! [`ConnState`]; waiters wake on per-stream / per-connection
//! [`Notify`](crate::common::sync::Notify) handles.
//!
//! The synchronous driver waits for incoming packets, a local writer or
//! the next timer. A bounded socket timeout covers platforms without a
//! readiness backend and systems that disable loopback sockets.
//!
//! Loss recovery follows RFC 9002: per-space sent-packet tracking,
//! time-threshold loss detection, PTO probes with exponential backoff, and a
//! NewReno-style AIMD congestion controller. Flow control implements the
//! `MAX_DATA` / `MAX_STREAM_DATA` / `MAX_STREAMS` credit exchange in both
//! directions, and RFC 9221 datagrams are supported.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use courierust::courierust_quic::frame::Frame;
use courierust::courierust_quic::packet::{self, LongType};
use courierust::courierust_quic::protection::{PacketKey, verify_retry_integrity};
use courierust::courierust_tls::crypto::rng::{self, ChaChaRng};

use super::config::{ClientConfig, CongestionControl};
use super::datagram::ReceivedDatagram;
use super::error::{QuicError, Result};
use super::obfs::PacketObfs;
use super::path::Path;
use super::tls13::{Tls13Client, TransportParameters};
use crate::common::driver_wake::{DriverWake, transient};
use crate::common::sync::Notify;
use crate::protocol::quic::{INITIAL_CWND, MAX_PACKET, MAX_UDP_PAYLOAD, MIN_CWND};

mod ack;
mod key_phase;
mod peer_ids;
mod receive;
mod transmit;
use key_phase::KeyPhase;
use receive::{Gaps, ReceiveQueue};
use transmit::{TxFrame, TxPacket};

/// Fallback read timeout and token bucket refill interval.
const DRIVER_POLL: Duration = Duration::from_millis(10);
const MAX_BURST: usize = 32;

/// Maximum in-memory per-stream send buffer before `poll_write` backpressures.
const MAX_SEND_BUFFER: usize = 4 * 1024 * 1024;
/// Maximum buffered receive bytes per stream.
const MAX_RECV_BUFFER: u64 = 16 * 1024 * 1024;
/// Bound on the packet numbers retained for ACK generation. RFC 9000 §19.3.1
/// permits implementations to limit ACK ranges; without a cap a long-lived
/// connection would accumulate every received packet number forever.
const MAX_ACK_QUEUE: usize = 256;
// Bound recovery state independently of the congestion window. Leave room
// for PTO probes even when normal transmission is waiting for ACKs.
const MAX_IN_FLIGHT_PACKETS: usize = 8192;
const PROBE_RESERVE: usize = 16;

/// Finished streams are removed at their last close or ACK.
const MAX_TRACKED_STREAMS: usize = 1024;
/// Bound on queued inbound datagrams; when full the oldest is dropped, the
/// same loss semantics a UDP socket gives a slow reader (RFC 9221 §5).
const MAX_DATAGRAM_QUEUE: usize = 64;
/// Per-packet overhead reserved when sizing a DATAGRAM frame (short header +
/// connection ID + packet number + AEAD tag + frame header). Conservative so
/// an accepted datagram always fits its own packet.
pub(super) const DATAGRAM_OVERHEAD: u64 = 48;
/// Time-threshold loss factor (RFC 9002 §6.1.2).
const LOSS_REDUCTION: f64 = 9.0 / 8.0;
/// The maximum ACK delay we advertise (ms).
const MAX_ACK_DELAY_MS: u64 = 25;
/// The ack delay exponent we advertise.
const ACK_DELAY_EXPONENT: u64 = 3;
/// Default packet number length used when sending.
const PN_LEN: usize = 2;

/// A QUIC packet-number space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PnSpace {
    Initial,
    Handshake,
    Application,
}

impl PnSpace {
    fn index(self) -> usize {
        match self {
            PnSpace::Initial => 0,
            PnSpace::Handshake => 1,
            PnSpace::Application => 2,
        }
    }
}

/// One sent packet, retained for ACK / loss processing.
struct SentPacket {
    pn: u64,
    time: Instant,
    size: usize,
    ack_eliciting: bool,
    in_flight: bool,
    /// Frames carried (for retransmission).
    frames: Vec<TxFrame>,
}

/// One packet-number space.
struct Space {
    next_pn: u64,
    largest_recv_pn: u64,
    ack_queue: BTreeSet<u64>,
    ack_pending: bool,
    sent: VecDeque<SentPacket>,
    /// CRYPTO bytes received (fed to the TLS layer).
    crypto_recv: Vec<u8>,
    crypto_consumed: u64,
    crypto_gaps: Gaps,
    /// CRYPTO bytes queued to send: `[crypto_acked, crypto_written)`.
    crypto_send: Vec<u8>,
    /// Absolute offset of `crypto_send[0]` (acked prefix).
    crypto_acked: u64,
    /// Absolute offset of the first unsent byte.
    crypto_sent: u64,
    /// Absolute offset of the last byte written by the TLS layer.
    crypto_written: u64,
    last_ack_eliciting: Option<Instant>,
    /// Read key (`None` once the space is discarded).
    key: Option<PacketKey>,
    /// Write key.
    write_key: Option<PacketKey>,
}

impl Space {
    fn new() -> Self {
        Self {
            next_pn: 0,
            largest_recv_pn: 0,
            ack_queue: BTreeSet::new(),
            ack_pending: false,
            sent: VecDeque::new(),
            crypto_recv: Vec::new(),
            crypto_consumed: 0,
            crypto_gaps: Gaps::default(),
            crypto_send: Vec::new(),
            crypto_acked: 0,
            crypto_sent: 0,
            crypto_written: 0,
            last_ack_eliciting: None,
            key: None,
            write_key: None,
        }
    }

    fn has_crypto_to_send(&self) -> bool {
        self.crypto_sent < self.crypto_written
    }

    /// CRYPTO offsets are absolute within their encryption level. Retain
    /// out-of-order fragments without allocating for a peer-supplied gap.
    fn receive_crypto(&mut self, offset: u64, data: Vec<u8>) -> Result<()> {
        const LIMIT: u64 = 1024 * 1024;
        if offset.saturating_add(data.len() as u64) > LIMIT {
            return Err(QuicError::Protocol(
                "QUIC handshake exceeds buffer limit".into(),
            ));
        }
        let end = self.crypto_consumed + self.crypto_recv.len() as u64;
        if offset > end {
            if !self.crypto_gaps.insert(offset, data) {
                return Err(QuicError::Protocol("too many CRYPTO fragments".into()));
            }
            return Ok(());
        }
        if self.crypto_recv.is_empty() && offset == end {
            self.crypto_recv = data;
        } else if let Some(tail) = data.get((end - offset) as usize..) {
            self.crypto_recv.extend_from_slice(tail);
        }
        while let Some(bytes) = self
            .crypto_gaps
            .take_ready(self.crypto_consumed + self.crypto_recv.len() as u64)
        {
            self.crypto_recv.extend_from_slice(&bytes);
        }
        Ok(())
    }
}

/// Disjoint half-open stream ranges. Coalescing adjacent ranges keeps an
/// out-of-order ACK train behind a single hole in a single tree entry.
#[derive(Default)]
struct Offsets(BTreeMap<u64, u64>);

impl Offsets {
    fn insert(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        if let Some((&left, &right)) = self.0.range(..=start).next_back()
            && right >= start
        {
            start = left;
            end = end.max(right);
            self.0.remove(&left);
        }
        while let Some((&left, &right)) = self.0.range(start..=end).next() {
            end = end.max(right);
            self.0.remove(&left);
        }
        self.0.insert(start, end);
    }

    fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        while let Some((&left, &right)) = self.0.range(..end).next_back() {
            if right <= start {
                break;
            }
            self.0.remove(&left);
            if left < start {
                self.0.insert(left, start);
            }
            if right > end {
                self.0.insert(end, right);
            }
        }
    }

    fn covers(&self, start: u64, end: u64) -> bool {
        start >= end
            || self
                .0
                .range(..=start)
                .next_back()
                .is_some_and(|(_, &right)| right >= end)
    }

    /// Adjacent ACKs are merged, so one predecessor and one successor
    /// suffice to find the first hole in a half-open range.
    fn first_missing(&self, mut start: u64, end: u64) -> Option<(u64, u64)> {
        if let Some((_, &through)) = self.0.range(..=start).next_back() {
            start = start.max(through);
        }
        if start >= end {
            return None;
        }
        let stop = self.0.range(start..end).next().map_or(end, |(&n, _)| n);
        Some((start, stop))
    }
}

/// Per-stream transport state.
pub(crate) struct StreamState {
    // send side
    send_buf: VecDeque<u8>,
    ack_pos: u64,
    acked_ranges: Offsets,
    lost: Offsets,
    write_pos: u64,
    /// End of the first transmission. Never rewound on packet loss.
    sent_high: u64,
    peer_limit: u64,
    fin_queued: bool,
    fin_sent: bool,
    fin_acked: bool,
    reset_sent: Option<u64>,
    reset_pending: bool,
    stop_after_fin: Option<u64>,
    reset_acked: bool,
    send_dropped: bool,
    reset_recv: Option<u64>,
    send_notify: Arc<Notify>,
    // recv side
    receive: ReceiveQueue,
    recv_contig: u64,
    recv_high: u64,
    recv_dropped: bool,
    stop_pending: bool,
    accepted: bool,
    peer_send_limit: u64,
    fin_recv: bool,
    fin_recv_offset: u64,
    recv_notify: Arc<Notify>,
}

impl StreamState {
    fn new(peer_limit: u64, peer_send_limit: u64) -> Self {
        Self {
            send_buf: VecDeque::new(),
            ack_pos: 0,
            acked_ranges: Offsets::default(),
            lost: Offsets::default(),
            write_pos: 0,
            sent_high: 0,
            peer_limit,
            fin_queued: false,
            fin_sent: false,
            fin_acked: false,
            reset_sent: None,
            reset_pending: false,
            stop_after_fin: None,
            reset_acked: false,
            send_dropped: false,
            reset_recv: None,
            send_notify: Arc::new(Notify::new()),
            receive: ReceiveQueue::default(),
            recv_contig: 0,
            recv_high: 0,
            recv_dropped: false,
            stop_pending: false,
            accepted: false,
            peer_send_limit,
            fin_recv: false,
            fin_recv_offset: 0,
            recv_notify: Arc::new(Notify::new()),
        }
    }

    fn has_send_data(&self) -> bool {
        !self.lost.0.is_empty()
            || self.sent_high < self.write_pos
            || (self.fin_queued && !self.fin_sent && !self.fin_acked)
    }

    fn mark_lost(&mut self, start: u64, end: u64) -> bool {
        let start = start.max(self.ack_pos);
        if self.acked_ranges.covers(start, end) {
            return false;
        }
        self.lost.insert(start, end);
        // A separately acknowledged PTO probe may cover part of this frame.
        let first = self
            .acked_ranges
            .0
            .range(..=start)
            .next_back()
            .map_or(start, |(&left, _)| left);
        for (&left, &right) in self.acked_ranges.0.range(first..end) {
            self.lost.remove(left.max(start), right.min(end));
        }
        true
    }

    fn reset_send(&mut self, code: u64) {
        if self.reset_sent.is_some() || (self.fin_acked && self.ack_pos == self.write_pos) {
            return;
        }
        self.reset_sent = Some(code);
        self.reset_pending = true;
        self.send_buf = VecDeque::new();
        self.acked_ranges.0.clear();
        self.lost.0.clear();
        self.send_notify.notify_waiters();
    }

    // The highest offset, including gaps, consumes connection credit. Once
    // abandoned, each byte can be returned immediately and only once.
    fn discard_recv(&mut self) -> u64 {
        self.receive = ReceiveQueue::default();
        let unread = self.recv_high - self.recv_contig;
        self.recv_contig = self.recv_high;
        self.recv_notify.notify_waiters();
        unread
    }

    // An ACK beyond a missing packet must not discard the missing bytes.
    // Only free a contiguous prefix, even when retransmissions overlap.
    fn acknowledge(&mut self, start: u64, end: u64) -> u64 {
        if end <= self.ack_pos || end <= start || end > self.write_pos {
            return 0;
        }
        let old = self.ack_pos;
        self.lost.remove(start, end);
        if start <= self.ack_pos {
            self.ack_pos = end;
        } else {
            self.acked_ranges.insert(start, end);
        }
        while let Some((&offset, &through)) = self.acked_ranges.0.first_key_value() {
            if offset > self.ack_pos {
                break;
            }
            self.ack_pos = self.ack_pos.max(through);
            self.acked_ranges.0.pop_first();
        }
        let count = self.ack_pos - old;
        self.send_buf.drain(..count as usize);
        count
    }
}

/// The outcome of a non-blocking receive attempt.
pub(crate) enum RecvOutcome {
    Data(usize),
    WouldBlock,
    Eof,
    Reset(u64),
}

/// Aggregate new application bytes using a token bucket. Preserve fractional
/// bytes across frequent refills.
struct UploadLimit {
    bytes_per_sec: u64,
    capacity: u64,
    available: u64,
    fraction: u64,
    last: Instant,
}

impl UploadLimit {
    fn new(mbps: u32, now: Instant) -> Option<Self> {
        let bytes_per_sec = u64::from(mbps) * 125_000;
        let capacity = (bytes_per_sec / 50).clamp(MAX_UDP_PAYLOAD, 65536);
        (mbps != 0).then_some(Self {
            bytes_per_sec,
            capacity,
            available: capacity,
            fraction: 0,
            last: now,
        })
    }

    fn refill(&mut self, now: Instant) {
        let ns = now.saturating_duration_since(self.last).as_nanos();
        self.last = now;
        let earned =
            ns.min(1_000_000_000) * u128::from(self.bytes_per_sec) + u128::from(self.fraction);
        self.available = (self.available + (earned / 1_000_000_000) as u64).min(self.capacity);
        self.fraction = if self.available == self.capacity {
            0
        } else {
            (earned % 1_000_000_000) as u64
        };
    }
}

/// The shared QUIC connection state.
pub(crate) struct ConnState {
    pub(crate) config: ClientConfig,
    pub(crate) tls: Tls13Client,
    pub(crate) scid: Vec<u8>,
    pub(crate) dcid: Vec<u8>,
    original_dcid: Vec<u8>,
    retry_scid: Option<Vec<u8>>,
    retry_token: Vec<u8>,
    peer_ids: Option<peer_ids::PeerIds>,
    used_server_cid: bool,
    spaces: [Space; 3],
    phase: KeyPhase,
    pub(crate) streams: HashMap<u64, StreamState>,
    next_bidi: u64,
    next_uni: u64,
    peer_bidi_limit: u64,
    peer_uni_limit: u64,
    // Server-initiated unidirectional streams use an absolute MAX_STREAMS
    // limit. Retire each consumed ID exactly once, including reordered FINs.
    retired_uni: u64,
    retired_uni_gaps: BTreeSet<u64>,
    pending_uni_credit: bool,
    peer_max_data: u64,
    peer_max_stream_data_bidi: u64,
    peer_max_stream_data_uni: u64,
    total_sent: u64,
    upload: Option<UploadLimit>,
    total_acked: u64,
    my_max_stream_data_bidi_local: u64,
    my_max_stream_data_bidi_remote: u64,
    my_max_stream_data_uni: u64,
    max_data_advertised: u64,
    total_recv: u64,
    total_read: u64,
    /// MAX_* frames queued to send.
    pending_max_data: bool,
    pending_max_stream_data: BTreeSet<u64>,
    /// Outbound datagrams waiting to be sent.
    datagram_tx: VecDeque<Vec<u8>>,
    max_datagram_frame_size: usize,
    datagram_rx: VecDeque<ReceivedDatagram>,
    pub(crate) datagram_notify: Arc<Notify>,
    pub(crate) streams_notify: Arc<Notify>,
    pub(crate) handshake_complete: bool,
    handshake_confirmed: bool,
    path_responses: VecDeque<[u8; 8]>,
    close_packet: Option<TxPacket>,
    /// Keep-alive: a PING has been scheduled (sent on the next flush).
    ping_pending: bool,
    pub(crate) closed: Option<QuicError>,
    handshake_started: Instant,
    idle_since: Instant,
    sent_since_receive: bool,
    keep_alive_next: Instant,
    // congestion / loss
    cwnd: u64,
    ssthresh: u64,
    bytes_in_flight: u64,
    smoothed_rtt: Duration,
    rttvar: Duration,
    latest_rtt: Duration,
    pto_due: Option<Instant>,
    pto_count: u32,
    recovery_start: Option<Instant>,
}

/// The connection handle shared with streams and the facade.
pub(crate) struct QuicConn {
    network: u64,
    pub(crate) peer: SocketAddr,
    pub(crate) state: Mutex<ConnState>,
    pub(super) writer: Path,
    /// Optional packet obfuscation wrapping every datagram on the wire.
    pub(crate) obfs: Option<Arc<PacketObfs>>,
    /// Woken whenever the handshake completes or the connection closes (so
    /// waiters wake and re-check the connection state under the lock).
    pub(crate) handshake: Notify,
}

impl QuicConn {
    pub(crate) fn lock(&self) -> MutexGuard<'_, ConnState> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // The driver and every blocked handshake, stream or datagram reader
        // revisit this lock on wakeup. Retire the socket on the first observer.
        if state.closed.is_none()
            && self.network != courierust::courierust_net::outbound::generation()
        {
            state.datagram_rx.clear();
            state.datagram_tx.clear();
            self.close(
                &mut state,
                Some(QuicError::Io("outbound network changed".into())),
            );
        }
        state
    }

    /// Build a connection over an already-connected UDP socket and start the
    /// driver thread. The initial ClientHello flight is queued immediately.
    pub(crate) fn start(
        udp: UdpSocket,
        peer: SocketAddr,
        config: ClientConfig,
        hello_auth: Option<Arc<dyn super::HelloAuth>>,
        network: u64,
    ) -> Result<Arc<QuicConn>> {
        udp.set_read_timeout(Some(DRIVER_POLL))
            .map_err(|e| QuicError::Io(e.to_string()))?;
        let conn = Self::prepare(
            Path::Socket(udp, DriverWake::new()),
            peer,
            config,
            hello_auth,
            network,
            None,
        )?;
        let driver = conn.clone();
        std::thread::Builder::new()
            .name("corduit-quic-driver".into())
            .spawn(move || driver.run())
            .map_err(|e| QuicError::Io(e.to_string()))?;
        Ok(conn)
    }

    pub(super) fn start_tunnel(
        tunnel: super::Tunnel,
        config: ClientConfig,
        roots: courierust::courierust_tls::RootStore,
        network: u64,
    ) -> Result<Arc<Self>> {
        if config.skip_cert_verify || config.obfs.is_some() || config.max_udp_payload_size > 4096 {
            return Err(QuicError::InvalidConfig(
                "invalid QUIC tunnel settings".into(),
            ));
        }
        let conn = Self::prepare(
            Path::Tunnel(tunnel),
            config.server_addr,
            config,
            None,
            network,
            Some(roots),
        )?;
        let driver = conn.clone();
        // Preserve the parent DNS deadline, recursion guard and exchange slot
        // for outbound protocols whose first UDP submission can block.
        crate::common::socket::dispatch_lookup(move || driver.run())
            .map_err(|e| QuicError::Io(e.to_string()))?;
        Ok(conn)
    }

    fn prepare(
        writer: Path,
        peer: SocketAddr,
        config: ClientConfig,
        hello_auth: Option<Arc<dyn super::HelloAuth>>,
        network: u64,
        roots: Option<courierust::courierust_tls::RootStore>,
    ) -> Result<Arc<Self>> {
        if config.congestion_control != CongestionControl::NewReno {
            return Err(QuicError::InvalidConfig(
                "only NewReno congestion control is available".into(),
            ));
        }
        if !(1200..=65527).contains(&config.max_udp_payload_size)
            || config.initial_max_data >= 1 << 62
            || config.initial_max_stream_data > MAX_RECV_BUFFER
            || config.max_concurrent_uni_streams > MAX_TRACKED_STREAMS as u64
            || config.max_concurrent_bidi_streams > MAX_TRACKED_STREAMS as u64
        {
            return Err(QuicError::InvalidConfig(
                "invalid QUIC stream or UDP limit".into(),
            ));
        }
        let mut rng_seed = [0u8; 44];
        rng::fill_random(&mut rng_seed);
        let mut rng = ChaChaRng::from_seed(&rng_seed);
        let scid = rand_vec(&mut rng, 8);
        let dcid = rand_vec(&mut rng, 8);

        let tp = TransportParameters {
            initial_max_data: config.initial_max_data,
            initial_max_stream_data_bidi_local: config.initial_max_stream_data,
            initial_max_stream_data_bidi_remote: config.initial_max_stream_data,
            initial_max_stream_data_uni: config.initial_max_stream_data,
            initial_max_streams_bidi: config.max_concurrent_bidi_streams,
            initial_max_streams_uni: config.max_concurrent_uni_streams,
            max_udp_payload_size: config.max_udp_payload_size,
            // Some peers size fragments solely from RFC 9221's frame limit.
            // Leave room for the short header, our CID, a 4-byte PN and the tag.
            max_datagram_frame_size: config.max_udp_payload_size - (1 + scid.len() as u64 + 4 + 16),
            ack_delay_exponent: ACK_DELAY_EXPONENT,
            max_ack_delay: MAX_ACK_DELAY_MS,
            max_idle_timeout_ms: config.idle_timeout.as_millis().min((1 << 62) - 1) as u64,
            ..Default::default()
        };

        let roots = if let Some(roots) = roots {
            roots
        } else if config.skip_cert_verify || hello_auth.is_some() {
            courierust::courierust_tls::RootStore::new()
        } else {
            crate::common::roots::system_root_store().clone()
        };

        #[cfg(test)]
        let roots = if let Some(cert) = config.fixture_root {
            let mut store = courierust::courierust_tls::RootStore::new();
            store.add_der(cert.to_vec());
            store
        } else {
            roots
        };
        let tls = Tls13Client::new(&config, roots, unix_now(), &tp, &scid, hello_auth)
            .map_err(|e| QuicError::Tls(e.to_string()))?;

        let config_obfs = config.obfs.clone();
        let mut state = ConnState {
            upload: UploadLimit::new(config.upload_mbps, Instant::now()),
            config,
            tls,
            scid: scid.clone(),
            dcid: dcid.clone(),
            original_dcid: dcid.clone(),
            retry_scid: None,
            retry_token: Vec::new(),
            peer_ids: None,
            used_server_cid: false,
            spaces: [Space::new(), Space::new(), Space::new()],
            phase: KeyPhase::default(),
            streams: HashMap::new(),
            next_bidi: 0,
            next_uni: 2,
            peer_bidi_limit: 0,
            peer_uni_limit: 0,
            retired_uni: 0,
            retired_uni_gaps: BTreeSet::new(),
            pending_uni_credit: false,
            peer_max_data: 0,
            peer_max_stream_data_bidi: 0,
            peer_max_stream_data_uni: 0,
            total_sent: 0,
            total_acked: 0,
            my_max_stream_data_bidi_local: tp.initial_max_stream_data_bidi_local,
            my_max_stream_data_bidi_remote: tp.initial_max_stream_data_bidi_remote,
            my_max_stream_data_uni: tp.initial_max_stream_data_uni,
            max_data_advertised: tp.initial_max_data,
            total_recv: 0,
            total_read: 0,
            pending_max_data: false,
            pending_max_stream_data: BTreeSet::new(),
            datagram_tx: VecDeque::new(),
            max_datagram_frame_size: tp.max_datagram_frame_size as usize,
            datagram_rx: VecDeque::new(),
            datagram_notify: Arc::new(Notify::new()),
            streams_notify: Arc::new(Notify::new()),
            handshake_complete: false,
            handshake_confirmed: false,
            path_responses: VecDeque::new(),
            close_packet: None,
            ping_pending: false,
            closed: None,
            handshake_started: Instant::now(),
            idle_since: Instant::now(),
            sent_since_receive: false,
            keep_alive_next: Instant::now() + Duration::from_secs(60),
            cwnd: INITIAL_CWND,
            ssthresh: u64::MAX,
            bytes_in_flight: 0,
            smoothed_rtt: Duration::from_millis(333),
            rttvar: Duration::from_millis(333 / 2),
            latest_rtt: Duration::from_millis(333),
            pto_due: None,
            pto_count: 0,
            recovery_start: None,
        };

        // Initial keys + the queued ClientHello.
        state.spaces[0].write_key =
            Some(PacketKey::initial(&dcid, false).map_err(|e| QuicError::Protocol(e.to_string()))?);
        state.spaces[0].key =
            Some(PacketKey::initial(&dcid, true).map_err(|e| QuicError::Protocol(e.to_string()))?);
        state.spaces[0]
            .crypto_send
            .clone_from(&state.tls.client_hello);
        state.spaces[0].crypto_written = state.tls.client_hello.len() as u64;

        let conn = Arc::new(QuicConn {
            network,
            writer,
            peer,
            state: Mutex::new(state),
            obfs: config_obfs,
            handshake: Notify::new(),
        });

        Ok(conn)
    }

    // -------------------------------------------------------------------
    // Driver
    // -------------------------------------------------------------------

    /// Prepare the next wait while the queue is still locked. A concurrent
    /// write must either be in this burst or signal the new wait.
    fn run(self: Arc<Self>) {
        let mut buf = [0u8; MAX_PACKET];
        let mut incoming = None;
        loop {
            let (out, stamp, delay) = {
                let mut st = self.lock();
                if st.closed.is_some() {
                    let packet = st.close_packet.take();
                    drop(st);
                    if let Some(packet) = packet {
                        let _ = self.send_all(vec![packet]);
                    }
                    return;
                }
                if Arc::strong_count(&self) == 1 {
                    return;
                }
                if let Some(n) = incoming.take() {
                    let data = &mut buf[..n];
                    let packet = match &self.obfs {
                        Some(obfs) => obfs.decode_in_place(data),
                        None => Some(data),
                    };
                    if let Some(packet) = packet
                        && let Err(e) = self.process_inbound(&mut st, packet)
                    {
                        self.process_fatal(&mut st, e);
                        return;
                    }
                }
                let out = self.build_outbound(&mut st);
                if st.closed.is_some() {
                    return;
                }
                let now = Instant::now();
                let delay = self.writer.arm(st.next_wait(now, out.len()), DRIVER_POLL);
                (out, now, delay)
            };
            if let Err(e) = self.send_all(out) {
                self.process_fatal(&mut self.lock(), QuicError::Io(e.to_string()));
                return;
            }
            match self
                .writer
                .recv(&mut buf, delay.saturating_sub(stamp.elapsed()))
            {
                Ok(packet) => incoming = packet,
                Err(e) if transient(&e) || e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => {
                    self.process_fatal(&mut self.lock(), QuicError::Io(e.to_string()));
                    return;
                }
            }
        }
    }

    fn send_all(&self, datagrams: Vec<TxPacket>) -> io::Result<()> {
        for packet in datagrams {
            if self.network != courierust::courierust_net::outbound::generation() {
                return Err(io::Error::new(
                    io::ErrorKind::NetworkDown,
                    "outbound network changed",
                ));
            }
            match &self.writer {
                Path::Socket(udp, _) => packet.send(udp, self.obfs.as_deref())?,
                Path::Tunnel(tunnel) => (tunnel.send)(&packet.wire())?,
            }
        }
        Ok(())
    }

    fn on_timer(&self, st: &mut ConnState) {
        st.phase.expire(Instant::now());
        if !st.handshake_complete && st.handshake_started.elapsed() >= st.config.handshake_timeout {
            self.process_fatal(st, QuicError::Timeout);
            return;
        }
        if st.handshake_complete
            && st
                .idle_timeout()
                .is_some_and(|timeout| st.idle_since.elapsed() >= timeout)
        {
            self.process_fatal(st, QuicError::IdleTimeout);
            return;
        }
        if st.handshake_complete
            && let Some(_ka) = st.config.keep_alive_interval
            && Instant::now() >= st.keep_alive_next
        {
            st.ping_pending = true;
            st.keep_alive_next =
                Instant::now() + _ka.clamp(Duration::from_millis(100), Duration::from_secs(86400));
        }
    }

    // -------------------------------------------------------------------
    // Inbound
    // -------------------------------------------------------------------

    fn process_inbound(&self, st: &mut ConnState, mut data: &mut [u8]) -> Result<()> {
        // Initial and Handshake packets frequently share one UDP datagram.
        // Parse each length before handing that packet to its own level.
        while data.len() >= 7 && data[0] & 0x80 != 0 {
            if data[0] & 0x30 == 0x30
                || data[1..5] != crate::protocol::quic::QUIC_VERSION.to_be_bytes()
            {
                return self.process_single(st, data, None);
            }
            let Some(bounds) = long_packet_bounds(data) else {
                return Ok(());
            };
            let (packet, tail) = data.split_at_mut(bounds.end);
            self.process_single(st, packet, Some(bounds))?;
            data = tail;
        }
        self.process_single(st, data, None)
    }

    fn process_single(
        &self,
        st: &mut ConnState,
        data: &mut [u8],
        bounds: Option<LongBounds>,
    ) -> Result<()> {
        if st.closed.is_some() || data.is_empty() || data[0] & 0x40 == 0 {
            return Ok(());
        }
        let first = data[0];
        if first & 0x80 != 0 {
            if data.len() < 5 {
                return Ok(());
            }
            let version = u32::from_be_bytes(data[1..5].try_into().unwrap());
            // This client only offers v1 and cannot switch versions. Ignore
            // unauthenticated version negotiation, including after handshake.
            if version != crate::protocol::quic::QUIC_VERSION {
                return Ok(()); // unsupported version: drop
            }
            let ptype = (first >> 4) & 0x03;
            if ptype == 0x03 {
                return self.process_retry(st, data);
            }
            if data.len() < 6 {
                return Ok(());
            }
            let dcid_len = data[5] as usize;
            if dcid_len != st.scid.len()
                || data.len() < 6 + dcid_len
                || &data[6..6 + dcid_len] != st.scid.as_slice()
            {
                return Ok(()); // not addressed to us: drop
            }
            let space = match ptype {
                0x00 => PnSpace::Initial,
                0x01 => return Ok(()), // 0-RTT: not offered
                _ => PnSpace::Handshake,
            };
            let Some(bounds) = bounds else {
                return Ok(());
            };
            return self
                .process_packet(st, data, space, bounds.pn_offset, Some(bounds.scid))
                .map(|_| ());
        }

        let pn_offset = 1 + st.scid.len();
        let opened = data.len() > pn_offset
            && data[1..pn_offset] == *st.scid
            && self.process_packet(st, data, PnSpace::Application, pn_offset, None)?;
        if !opened
            && st
                .peer_ids
                .as_ref()
                .is_some_and(|ids| ids.stateless_reset(data))
        {
            self.close(st, Some(QuicError::StatelessReset));
        }
        Ok(())
    }

    fn process_retry(&self, st: &mut ConnState, data: &[u8]) -> Result<()> {
        if st.retry_scid.is_some() || !st.spaces[0].ack_queue.is_empty() || st.handshake_complete {
            return Ok(());
        }
        let mut pos = 5usize;
        if data.len() < pos + 2 {
            return Ok(());
        }
        let dcid_len = data[pos] as usize;
        pos += 1;
        if data.len() < pos + dcid_len + 1 {
            return Ok(());
        }
        let retry_dcid = &data[pos..pos + dcid_len];
        pos += dcid_len;
        let scid_len = data[pos] as usize;
        pos += 1;
        if scid_len > 20 || data.len() <= pos + scid_len + 16 {
            return Ok(());
        }
        let retry_scid = &data[pos..pos + scid_len];
        pos += scid_len;

        let (retry, tag) = data.split_at(data.len() - 16);
        let token = &retry[pos..];
        if retry_dcid != st.scid.as_slice()
            || retry_scid == st.original_dcid
            || token.len() > 1080
            || !verify_retry_integrity(&st.original_dcid, retry, tag).unwrap_or(false)
        {
            return Ok(());
        }

        st.dcid = retry_scid.to_vec();
        st.retry_scid = Some(retry_scid.to_vec());
        st.retry_token = token.to_vec();
        let next = st.spaces[0].next_pn;
        st.spaces[0] = Space::new();
        st.spaces[0].next_pn = next;
        st.bytes_in_flight = 0;
        st.pto_count = 0;
        st.pto_due = None;
        st.spaces[0].write_key = Some(
            PacketKey::initial(retry_scid, false)
                .map_err(|e| QuicError::Protocol(e.to_string()))?,
        );
        st.spaces[0].key = Some(
            PacketKey::initial(retry_scid, true).map_err(|e| QuicError::Protocol(e.to_string()))?,
        );
        st.spaces[0].crypto_send.clone_from(&st.tls.client_hello);
        st.spaces[0].crypto_written = st.tls.client_hello.len() as u64;
        st.tls.reset_after_retry();
        Ok(())
    }

    fn process_packet(
        &self,
        st: &mut ConnState,
        packet: &mut [u8],
        space: PnSpace,
        pn_offset: usize,
        scid: Option<std::ops::Range<usize>>,
    ) -> Result<bool> {
        if packet.len() < pn_offset + 4 + 16 {
            return Ok(false);
        }
        let key = match &st.spaces[space.index()].key {
            Some(k) => k,
            None => return Ok(false),
        };

        let long = scid.is_some();
        // The provider checks the sample, fixed bit, reserved bits and packet
        // number width. Never act on a header rejection as a peer close.
        let Ok(pn_len) = key.unprotect_header(packet, pn_offset, long) else {
            return Ok(false);
        };

        // The sample check above covers all four packet-number widths. Reuse
        // the validated CID ranges instead of parsing and allocating them again.
        let header_end = pn_offset + pn_len;
        let largest = st.spaces[space.index()].largest_recv_pn;
        let history = &st.spaces[space.index()].ack_queue;
        let expected = if history.is_empty() { 0 } else { largest + 1 };
        let pn = packet::decode_pn(&packet[pn_offset..header_end], expected, pn_len);
        if pn >= 1 << 62 || (pn <= largest && history.contains(&pn)) {
            return Ok(false);
        }
        if history.len() >= MAX_ACK_QUEUE && history.first().is_some_and(|&first| pn < first) {
            return Ok(false); // very old
        }

        let (header, body) = packet.split_at(header_end);
        let plain = if long {
            key.open(pn, header, body).ok()
        } else {
            let pto = self.pto_period(st);
            st.phase
                .open(&mut st.spaces[space.index()], pn, header, body, pto)?
        };
        let Some(mut plain) = plain else {
            return Ok(false);
        };
        if let Some(range) = scid {
            let source = &header[range];
            if space == PnSpace::Initial && st.spaces[0].ack_queue.is_empty() {
                st.dcid.clear();
                st.dcid.extend_from_slice(source);
            } else if source != st.dcid {
                return Ok(false);
            }
        }
        st.idle_since = Instant::now();
        st.sent_since_receive = false;
        let mut ack_eliciting = !long && st.phase.ack_required();
        // A successful take consumes the entire plaintext. The normal loop
        // still validates mixed packets, invalid lengths and oversized frames.
        if space == PnSpace::Application
            && let Some(packet) =
                ReceivedDatagram::take_single(&mut plain, st.max_datagram_frame_size)
        {
            st.enqueue_datagram(packet);
            ack_eliciting = true;
        }
        let mut pos = 0usize;
        while pos < plain.len() {
            let (frame, used) =
                Frame::decode(&plain[pos..]).map_err(|e| QuicError::Protocol(e.to_string()))?;
            // Count the actual wire encoding, including a non-minimal length varint.
            if used > st.max_datagram_frame_size && matches!(frame, Frame::Datagram { .. }) {
                return Err(QuicError::Protocol("oversized QUIC DATAGRAM frame".into()));
            }
            pos += used;
            if space != PnSpace::Application
                && !matches!(
                    frame,
                    Frame::Ack { .. }
                        | Frame::Crypto { .. }
                        | Frame::Ping
                        | Frame::Padding(_)
                        | Frame::ConnectionClose { .. }
                )
            {
                return Err(QuicError::Protocol(
                    "invalid frame at QUIC handshake level".into(),
                ));
            }
            ack_eliciting |= !matches!(
                frame,
                Frame::Ack { .. } | Frame::Padding(_) | Frame::ConnectionClose { .. }
            );
            self.process_frame(st, space, pn, frame)?;
            if st.closed.is_some() {
                return Ok(true);
            }
        }

        if st.closed.is_none() {
            if pn > st.spaces[space.index()].largest_recv_pn {
                st.spaces[space.index()].largest_recv_pn = pn;
            }
            st.spaces[space.index()].ack_queue.insert(pn);
            st.spaces[space.index()].ack_pending |= ack_eliciting;
            let q = &mut st.spaces[space.index()].ack_queue;
            while q.len() > MAX_ACK_QUEUE {
                let oldest = *q.iter().next().expect("non-empty queue");
                q.remove(&oldest);
            }
        }
        Ok(true)
    }

    fn process_frame(
        &self,
        st: &mut ConnState,
        space: PnSpace,
        pn: u64,
        frame: Frame,
    ) -> Result<()> {
        match frame {
            Frame::Ack {
                largest_acked,
                ack_delay,
                ranges,
                ..
            } => {
                if space == PnSpace::Application {
                    st.phase.acknowledge(pn, largest_acked)?;
                }
                self.on_ack(st, space, largest_acked, ack_delay, ranges)
            }
            Frame::Crypto { offset, data } => self.on_crypto(st, space, offset, data),
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
                ..
            } => self.on_stream(st, stream_id, offset.unwrap_or(0), data, fin),
            Frame::MaxData(max) => {
                if max > st.peer_max_data {
                    st.peer_max_data = max;
                    wake_senders(st);
                }
                Ok(())
            }
            Frame::MaxStreamData { stream_id, max } => {
                if let Some(s) = st.streams.get_mut(&stream_id)
                    && max > s.peer_limit
                {
                    s.peer_limit = max;
                    s.send_notify.notify_waiters();
                }
                Ok(())
            }
            Frame::MaxStreams {
                unidirectional,
                max,
            } => {
                if max > (1 << 60) {
                    return Err(QuicError::Protocol("invalid MAX_STREAMS".into()));
                }
                if unidirectional {
                    if max > st.peer_uni_limit {
                        st.peer_uni_limit = max;
                    }
                } else if max > st.peer_bidi_limit {
                    st.peer_bidi_limit = max;
                }
                st.streams_notify.notify_waiters();
                Ok(())
            }
            Frame::ResetStream {
                stream_id,
                app_error_code,
                final_size,
            } => {
                if self.receive_end(st, stream_id, final_size, true)? {
                    let s = st.streams.get_mut(&stream_id).unwrap();
                    s.reset_recv.get_or_insert(app_error_code);
                    st.total_read += s.discard_recv();
                    bump_recv_credit(st, stream_id);
                    st.streams_notify.notify_waiters();
                    self.retire_stream(st, stream_id);
                }
                Ok(())
            }
            Frame::StopSending {
                stream_id,
                app_error_code,
            } => {
                if match stream_id & 3 {
                    0 => stream_id >= st.next_bidi,
                    1 => stream_id / 4 >= st.config.max_concurrent_bidi_streams,
                    2 => stream_id >= st.next_uni,
                    _ => true,
                } {
                    return Err(QuicError::Protocol("invalid STOP_SENDING stream".into()));
                }
                if stream_id & 3 == 1 {
                    self.receive_end(st, stream_id, 0, false)?;
                }
                if let Some(s) = st.streams.get_mut(&stream_id) {
                    // RFC 9000 §3.5. In Data Sent, wait for loss before
                    // resetting. A peer may stop reading prior to its ACK.
                    if s.fin_sent && s.lost.0.is_empty() {
                        s.stop_after_fin.get_or_insert(app_error_code);
                    } else {
                        s.reset_send(app_error_code);
                    }
                }
                Ok(())
            }
            Frame::ConnectionClose {
                error_code, reason, ..
            } => {
                if space == PnSpace::Initial {
                    return Ok(());
                }
                self.close(
                    st,
                    Some(QuicError::ClosedByPeer {
                        error_code,
                        reason: String::from_utf8_lossy(&reason).into_owned(),
                    }),
                );
                Ok(())
            }
            Frame::HandshakeDone => {
                st.handshake_confirmed = true;
                for space in &mut st.spaces[..2] {
                    for sent in &space.sent {
                        st.bytes_in_flight = st.bytes_in_flight.saturating_sub(sent.size as u64);
                    }
                    *space = Space::new();
                }
                st.tls.hs_read = None;
                st.tls.hs_write = None;
                if st.bytes_in_flight == 0 {
                    st.pto_due = None;
                }
                Ok(())
            }
            Frame::Datagram { data, .. } => {
                st.enqueue_datagram(data.into());
                Ok(())
            }
            Frame::PathChallenge(data) => {
                // Only authenticated 1-RTT frames reach here. The connected
                // socket (or tunnel association) is the reply path.
                const MAX_PENDING_RESPONSES: usize = 64;
                if st.path_responses.len() < MAX_PENDING_RESPONSES
                    && !st.path_responses.contains(&data)
                {
                    st.path_responses.push_back(data);
                }
                Ok(())
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                connection_id,
                stateless_reset_token,
            } => st
                .peer_ids
                .as_mut()
                .ok_or_else(|| QuicError::Protocol("connection ID before authentication".into()))?
                .receive(
                    sequence,
                    retire_prior_to,
                    connection_id,
                    stateless_reset_token,
                ),
            Frame::RetireConnectionId(_) => Err(QuicError::Protocol(
                "peer tried to retire the active or an unissued client connection ID".into(),
            )),
            Frame::NewToken { .. }
            | Frame::PathResponse(_)
            | Frame::Padding(_)
            | Frame::DataBlocked(_)
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::Ping => Ok(()),
        }
    }

    fn on_crypto(
        &self,
        st: &mut ConnState,
        space: PnSpace,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<()> {
        let sp = &mut st.spaces[space.index()];
        if space == PnSpace::Application && st.handshake_complete {
            return Ok(());
        }
        sp.receive_crypto(offset, data)?;
        let consumed = st.tls.consume_crypto(&sp.crypto_recv)?;
        sp.crypto_recv.drain(..consumed);
        sp.crypto_consumed += consumed as u64;

        let pending = st.tls.take_crypto_pending();
        if !pending.is_empty() {
            let hsp = &mut st.spaces[PnSpace::Handshake.index()];
            hsp.crypto_send.extend_from_slice(&pending);
            hsp.crypto_written += pending.len() as u64;
        }
        install_keys(st);
        if st.tls.is_complete() && !st.handshake_complete {
            let tp = st
                .tls
                .peer_tp
                .as_ref()
                .ok_or_else(|| QuicError::Protocol("missing QUIC parameters".into()))?;
            if tp.initial_source_connection_id != st.dcid
                || tp.original_destination_connection_id.as_ref() != Some(&st.original_dcid)
                || tp.retry_source_connection_id != st.retry_scid
                || !st
                    .config
                    .alpn
                    .iter()
                    .any(|p| Some(p.as_bytes()) == st.tls.negotiated_alpn.as_deref())
            {
                return Err(QuicError::Protocol(
                    "QUIC connection ID or ALPN mismatch".into(),
                ));
            }
            st.peer_ids = Some(peer_ids::PeerIds::new(
                st.dcid.clone(),
                tp.stateless_reset_token,
                st.used_server_cid,
            ));
            st.peer_bidi_limit = tp.initial_max_streams_bidi;
            st.peer_uni_limit = tp.initial_max_streams_uni;
            st.peer_max_data = tp.initial_max_data;
            st.peer_max_stream_data_bidi = tp.initial_max_stream_data_bidi_remote;
            st.peer_max_stream_data_uni = tp.initial_max_stream_data_uni;
            st.handshake_complete = true;
            if let Some(interval) = st.config.keep_alive_interval {
                st.keep_alive_next = Instant::now()
                    + interval.clamp(Duration::from_millis(100), Duration::from_secs(86400));
            }
            self.handshake.notify_waiters();
        }
        Ok(())
    }

    // STREAM and RESET_STREAM share direction, final-size and flow-control
    // checks. A late frame on an already retired stream is harmless.
    fn receive_end(&self, st: &mut ConnState, stream_id: u64, end: u64, fin: bool) -> Result<bool> {
        let recv_window = recv_window_for(st, stream_id);
        if match stream_id & 3 {
            0 => stream_id >= st.next_bidi,
            1 => stream_id / 4 >= st.config.max_concurrent_bidi_streams,
            2 => true,
            _ => stream_id / 4 >= st.uni_limit(),
        } {
            return Err(QuicError::Protocol("invalid QUIC receive stream".into()));
        }
        if stream_id & 3 == 3
            && (stream_id / 4 < st.retired_uni || st.retired_uni_gaps.contains(&(stream_id / 4)))
        {
            return Ok(false);
        }
        if !st.streams.contains_key(&stream_id) {
            if stream_id & 1 == 0 {
                return Ok(false);
            }
            if st.streams.len() >= MAX_TRACKED_STREAMS {
                return Err(QuicError::Protocol(
                    "peer stream table limit reached".into(),
                ));
            }
            st.streams
                .insert(stream_id, StreamState::new(0, recv_window));
        }
        let s = st
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| QuicError::Protocol("stream vanished".into()))?;

        let received = st
            .total_recv
            .saturating_add(end.saturating_sub(s.recv_high));
        if received > st.max_data_advertised {
            return Err(QuicError::Protocol(
                "connection flow-control violation".into(),
            ));
        }
        if (s.fin_recv && (end > s.fin_recv_offset || (fin && end != s.fin_recv_offset)))
            || (fin && end < s.recv_high)
        {
            return Err(QuicError::Protocol("inconsistent QUIC final size".into()));
        }
        if end >= 1 << 62 || end > s.peer_send_limit {
            return Err(QuicError::Protocol("stream flow-control violation".into()));
        }
        if fin {
            s.fin_recv = true;
            s.fin_recv_offset = end;
            s.stop_pending = false;
            st.pending_max_stream_data.remove(&stream_id);
        }
        s.recv_high = s.recv_high.max(end);
        st.total_recv = received;
        Ok(true)
    }

    fn on_stream(
        &self,
        st: &mut ConnState,
        stream_id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
    ) -> Result<()> {
        let end = offset.saturating_add(data.len() as u64);
        if !self.receive_end(st, stream_id, end, fin)? {
            return Ok(());
        }
        let s = st.streams.get_mut(&stream_id).unwrap();
        if s.recv_dropped || s.reset_recv.is_some() {
            st.total_read += s.discard_recv();
            bump_recv_credit(st, stream_id);
            self.retire_stream(st, stream_id);
            return Ok(());
        }
        let was_empty = s.receive.is_empty();
        if end.saturating_sub(s.recv_contig) > MAX_RECV_BUFFER
            || !s.receive.insert(s.recv_contig, offset, data)
        {
            return Err(QuicError::Protocol("receive buffer overflow".into()));
        }

        // Readers check the queue under this same lock before parking. A
        // gap or an already readable stream needs no extra wake. FIN can
        // make a peer stream acceptable even before a missing prefix arrives.
        if fin || (was_empty && !s.receive.is_empty()) {
            s.recv_notify.notify_waiters();
            st.streams_notify.notify_waiters();
        }
        Ok(())
    }

    fn on_ack(
        &self,
        st: &mut ConnState,
        space: PnSpace,
        largest_acked: u64,
        ack_delay: u64,
        ranges: Vec<(u64, u64)>,
    ) -> Result<()> {
        if largest_acked >= st.spaces[space.index()].next_pn {
            return Err(QuicError::Protocol("acknowledged unsent packet".into()));
        }
        let mut intervals = ack::intervals(largest_acked, ranges)
            .ok_or_else(|| QuicError::Protocol("invalid ACK range".into()))?;
        let mut acked_count: u64 = 0;
        let mut acked_frames = Vec::new();
        let mut lost_frames = Vec::new();
        let mut newest_acked_time = None;
        let now = Instant::now();
        let mut lost = false;
        let rtt_base = st.smoothed_rtt.max(st.latest_rtt);
        let loss_delay = Duration::from_secs_f64(rtt_base.as_secs_f64() * LOSS_REDUCTION)
            .max(Duration::from_millis(1));

        {
            let sp = &mut st.spaces[space.index()];
            // Sent packets are ordered by increasing number, ACK intervals
            // by decreasing number. Walk both once without rebuilding the queue.
            sp.sent.retain_mut(|p| {
                while intervals.last().is_some_and(|&(_, hi)| hi < p.pn) {
                    intervals.pop();
                }
                if intervals.last().is_some_and(|&(lo, _)| lo <= p.pn) {
                    acked_count += 1;
                    if p.in_flight {
                        st.bytes_in_flight = st.bytes_in_flight.saturating_sub(p.size as u64);
                    }
                    if p.ack_eliciting && p.pn == largest_acked {
                        newest_acked_time = Some(p.time);
                    }
                    acked_frames.append(&mut p.frames);
                } else if p.in_flight
                    && p.pn < largest_acked
                    && (largest_acked - p.pn >= 3 || now.duration_since(p.time) > loss_delay)
                {
                    st.bytes_in_flight = st.bytes_in_flight.saturating_sub(p.size as u64);
                    lost = true;
                    lost_frames.append(&mut p.frames);
                } else {
                    return true;
                }
                false
            });
        }

        for f in acked_frames {
            self.on_acked_frame(st, space, f);
        }
        for f in lost_frames {
            self.on_lost_frame(st, space, f);
        }
        if lost {
            self.on_loss(st);
        }

        if acked_count > 0 {
            self.on_acks_cc(st, acked_count);
        }

        if let Some(sent_at) = newest_acked_time {
            let latest = sent_at.elapsed();
            let delay = match (&st.tls.peer_tp, space) {
                (Some(tp), PnSpace::Application) => {
                    Duration::from_micros(ack_delay.saturating_mul(1 << tp.ack_delay_exponent))
                        .min(Duration::from_millis(tp.max_ack_delay))
                }
                _ => Duration::ZERO,
            };
            let adj = latest.saturating_sub(delay);
            if st.rttvar == Duration::from_millis(333 / 2)
                && st.smoothed_rtt == Duration::from_millis(333)
            {
                st.smoothed_rtt = latest;
                st.rttvar = latest / 2;
            } else {
                let diff = st.smoothed_rtt.abs_diff(adj);
                st.rttvar = (st.rttvar * 3 + diff) / 4;
                st.smoothed_rtt = (st.smoothed_rtt * 7 + adj) / 8;
            }
            st.latest_rtt = latest;
        }
        if acked_count > 0 {
            st.pto_count = 0;
            st.pto_due = (st.bytes_in_flight > 0).then(|| Instant::now() + self.pto_period(st));
        }
        Ok(())
    }

    fn on_acked_frame(&self, st: &mut ConnState, space: PnSpace, f: TxFrame) {
        match f {
            TxFrame::Stream {
                stream_id,
                start,
                end,
                fin,
            } => {
                if let Some(s) = st.streams.get_mut(&stream_id)
                    && s.reset_sent.is_none()
                {
                    st.total_acked = st.total_acked.saturating_add(s.acknowledge(start, end));
                    if fin && end == s.write_pos {
                        s.fin_acked = true;
                        s.fin_sent = true;
                    }
                    s.send_notify.notify_waiters();
                    self.retire_stream(st, stream_id);
                }
            }
            TxFrame::Other(Frame::ResetStream { stream_id, .. }) => {
                if let Some(s) = st.streams.get_mut(&stream_id) {
                    s.reset_acked = true;
                    s.reset_pending = false;
                    self.retire_stream(st, stream_id);
                }
            }
            TxFrame::Other(Frame::Crypto { offset, data }) => {
                let sp = &mut st.spaces[space.index()];
                let end = offset + data.len() as u64;
                if offset <= sp.crypto_acked && end > sp.crypto_acked && end <= sp.crypto_written {
                    let drain = (end - sp.crypto_acked) as usize;
                    sp.crypto_acked = end;
                    sp.crypto_sent = sp.crypto_sent.max(end);
                    sp.crypto_send.drain(..drain);
                }
            }
            TxFrame::Other(Frame::RetireConnectionId(sequence)) => {
                if let Some(ids) = &mut st.peer_ids {
                    ids.acknowledged_retirement(sequence);
                }
            }
            _ => {}
        }
    }

    fn on_lost_frame(&self, st: &mut ConnState, space: PnSpace, f: TxFrame) {
        match f {
            TxFrame::Stream {
                stream_id,
                start,
                end,
                fin,
            } => {
                if let Some(s) = st.streams.get_mut(&stream_id)
                    && s.reset_sent.is_none()
                {
                    let missing = s.mark_lost(start, end);
                    if let Some(code) = s.stop_after_fin
                        && (missing || fin && !s.fin_acked)
                    {
                        s.reset_send(code);
                    }
                    if fin && !s.fin_acked {
                        s.fin_sent = false;
                    }
                    s.send_notify.notify_waiters();
                }
            }
            TxFrame::Other(Frame::Crypto { offset, .. }) => {
                let sp = &mut st.spaces[space.index()];
                if offset < sp.crypto_sent {
                    sp.crypto_sent = offset.max(sp.crypto_acked);
                }
            }
            TxFrame::Other(Frame::StopSending { stream_id, .. }) => {
                if let Some(s) = st.streams.get_mut(&stream_id) {
                    s.stop_pending = !s.fin_recv;
                }
            }
            TxFrame::Other(Frame::ResetStream { stream_id, .. }) => {
                if let Some(s) = st.streams.get_mut(&stream_id) {
                    s.reset_pending = !s.reset_acked;
                }
            }
            TxFrame::Other(Frame::MaxData(_)) => st.pending_max_data = true,
            TxFrame::Other(Frame::RetireConnectionId(sequence)) => {
                if let Some(ids) = &mut st.peer_ids {
                    ids.lost_retirement(sequence);
                }
            }
            TxFrame::Other(Frame::MaxStreams {
                unidirectional: true,
                ..
            }) => st.pending_uni_credit = true,
            TxFrame::Other(Frame::MaxStreamData { stream_id, .. }) => {
                if let Some(s) = st.streams.get(&stream_id)
                    && !s.fin_recv
                    && !s.recv_dropped
                {
                    st.pending_max_stream_data.insert(stream_id);
                }
            }
            _ => {}
        }
    }

    fn on_loss(&self, st: &mut ConnState) {
        let in_recovery = st
            .recovery_start
            .map(|t| {
                Instant::now().duration_since(t) < st.smoothed_rtt.max(Duration::from_millis(1))
            })
            .unwrap_or(false);
        if !in_recovery {
            st.ssthresh = (st.cwnd / 2).max(MIN_CWND);
            st.cwnd = st.ssthresh;
            st.recovery_start = Some(Instant::now());
        }
    }

    fn on_acks_cc(&self, st: &mut ConnState, num_acked: u64) {
        let mss = 1200u64;
        if st.cwnd < st.ssthresh {
            st.cwnd = st.cwnd.saturating_add(mss * num_acked);
        } else {
            let inc = (mss * mss * num_acked) / st.cwnd.max(mss);
            st.cwnd = st.cwnd.saturating_add(inc);
        }
        if st.bytes_in_flight < st.cwnd / 2 {
            // Fast recovery ended.
            st.recovery_start = None;
        }
    }

    // -------------------------------------------------------------------
    // Outbound
    // -------------------------------------------------------------------

    /// Build all pending outbound datagrams. Must be called with the state
    /// lock held; the returned datagrams are sent by the caller after the
    /// lock is released.
    fn build_outbound(&self, st: &mut ConnState) -> Vec<TxPacket> {
        self.on_timer(st);
        if st.closed.is_some() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let max_datagram = st.peer_max_udp_payload().min(MAX_UDP_PAYLOAD);
        if let Some(rate) = &mut st.upload {
            rate.refill(Instant::now());
        }

        // A PTO probe is permitted even at a full congestion window. It
        // does not declare the original packet lost or debit data twice.
        if st.pto_due.is_some_and(|due| Instant::now() >= due) {
            self.send_probe(st, max_datagram, &mut out);
            if st.closed.is_some() {
                return Vec::new();
            }
        }
        for space in [PnSpace::Initial, PnSpace::Handshake, PnSpace::Application] {
            let idx = space.index();
            if st.spaces[idx].write_key.is_none() {
                continue;
            }

            if st.spaces[idx].ack_pending
                && let Some(ack) = build_ack(&st.spaces[idx])
            {
                st.spaces[idx].ack_pending = false;
                let mut frames = vec![TxFrame::Other(ack)];
                if !self.send_one(st, space, &mut frames, false, max_datagram, &mut out) {
                    return Vec::new();
                }
                if space == PnSpace::Application {
                    st.phase.ack_sent();
                }
            }

            loop {
                let cwnd_avail = st.cwnd.saturating_sub(st.bytes_in_flight);
                if cwnd_avail < 40 || st.spaces[idx].sent.len() >= MAX_IN_FLIGHT_PACKETS {
                    break;
                }

                if space == PnSpace::Application && !st.path_responses.is_empty() {
                    if cwnd_avail < 1200 || out.len() >= MAX_BURST {
                        break;
                    }
                    let challenge = st
                        .path_responses
                        .pop_front()
                        .expect("pending path response");
                    let mut frames = vec![TxFrame::Other(Frame::PathResponse(challenge))];
                    if !self.send_one(st, space, &mut frames, true, max_datagram, &mut out) {
                        return Vec::new();
                    }
                    continue;
                }

                if space == PnSpace::Application
                    && st.datagram_tx.front().is_some_and(|d| {
                        st.upload
                            .as_ref()
                            .is_none_or(|rate| rate.available >= d.len() as u64)
                    })
                    && let Some(d) = st.datagram_tx.pop_front()
                {
                    if d.len() as u64 > max_datagram.saturating_sub(DATAGRAM_OVERHEAD) {
                        st.datagram_tx.push_front(d);
                    } else {
                        if let Some(rate) = &mut st.upload {
                            rate.available -= d.len() as u64;
                        }
                        let mut frames = vec![TxFrame::Other(Frame::Datagram {
                            length: Some(d.len() as u64),
                            data: d,
                        })];
                        if !self.send_one(st, space, &mut frames, true, max_datagram, &mut out) {
                            return Vec::new();
                        }
                        if out.len() >= MAX_BURST {
                            break;
                        }
                        continue;
                    }
                }

                let mut frames = Vec::new();
                let mut ack_eliciting = false;

                // CRYPTO (Initial / Handshake). Chunked so a single frame
                // always fits inside one QUIC packet.
                if space != PnSpace::Application && st.spaces[idx].has_crypto_to_send() {
                    let sp = &st.spaces[idx];
                    let start = (sp.crypto_sent - sp.crypto_acked) as usize;
                    let take = (max_datagram as usize).saturating_sub(80 + st.retry_token.len());
                    let data: Vec<u8> = sp
                        .crypto_send
                        .iter()
                        .skip(start)
                        .take(take)
                        .copied()
                        .collect();
                    if !data.is_empty() {
                        frames.push(TxFrame::Other(Frame::Crypto {
                            offset: sp.crypto_sent,
                            data,
                        }));
                        ack_eliciting = true;
                    }
                }

                // STREAM + flow-control frames (application space).
                if space == PnSpace::Application {
                    self.collect_stream_frames(st, &mut frames, max_datagram, &mut ack_eliciting);
                }

                // Keep-alive PING (ack-eliciting, so the peer replies).
                if space == PnSpace::Application && st.ping_pending {
                    frames.push(TxFrame::Other(Frame::Ping));
                    ack_eliciting = true;
                    st.ping_pending = false;
                }

                if frames.is_empty() {
                    break;
                }

                if !self.send_one(
                    st,
                    space,
                    &mut frames,
                    ack_eliciting,
                    max_datagram,
                    &mut out,
                ) {
                    return Vec::new();
                }
                if out.len() >= MAX_BURST {
                    break;
                }
            }
        }
        out
    }

    /// A packet construction failure closes the connection. Never continue
    /// after the stream cursor advanced past unsent bytes.
    /// Only ack-eliciting packets consume congestion-window credit and are
    /// tracked for loss recovery.
    fn send_one(
        &self,
        st: &mut ConnState,
        space: PnSpace,
        frames: &mut Vec<TxFrame>,
        ack_eliciting: bool,
        max_datagram: u64,
        out: &mut Vec<TxPacket>,
    ) -> bool {
        let idx = space.index();
        if st.spaces[idx].next_pn >= 1 << 62 {
            self.process_fatal(
                st,
                QuicError::Protocol("QUIC packet numbers exhausted".into()),
            );
            return false;
        }
        if space == PnSpace::Application
            && let Err(error) = st
                .phase
                .prepare_write(&mut st.spaces[idx], st.handshake_confirmed)
        {
            self.process_fatal(st, error);
            return false;
        }
        let mut payload = Vec::with_capacity(max_datagram as usize);
        for f in frames.iter() {
            if let Err(e) = f.encode(st, &mut payload) {
                self.process_fatal(st, e);
                return false;
            }
        }

        // Long header Length includes the packet number and authentication
        // tag. Initial packets are padded inside the protected payload so
        // every client Initial datagram reaches 1200 bytes (RFC 9000 §14.1).
        const TAG_LEN: usize = 16;
        let mut wire_len = PN_LEN + payload.len() + TAG_LEN;
        let path_response = matches!(frames.as_slice(), [TxFrame::Other(Frame::PathResponse(_))]);
        if path_response {
            // The connected path is available to the client without a server
            // anti-amplification budget. Validate the full 1200-byte MTU.
            wire_len = wire_len.max(1200 - 1 - st.application_dcid().len());
        }
        if space == PnSpace::Initial {
            let prefix = 7
                + st.dcid.len()
                + st.scid.len()
                + courierust::courierust_quic::varint::encode(st.retry_token.len() as u64).len()
                + st.retry_token.len()
                + 2;
            wire_len = wire_len.max(1200usize.saturating_sub(prefix));
        }
        wire_len = wire_len.max(4 + TAG_LEN);
        payload.resize(wire_len - PN_LEN - TAG_LEN, 0);
        let (header, pn_offset, long) = match build_packet_header(st, space, wire_len as u64) {
            Ok(h) => h,
            Err(error) => {
                self.process_fatal(st, error);
                return false;
            }
        };
        let pn = st.spaces[idx].next_pn;
        let key = match &st.spaces[idx].write_key {
            Some(k) => k,
            None => {
                self.process_fatal(st, QuicError::Closed);
                return false;
            }
        };
        let sealed = match key.seal(pn, &header, &payload) {
            Ok(s) => s,
            Err(e) => {
                self.process_fatal(st, QuicError::Protocol(e.to_string()));
                return false;
            }
        };

        if (header.len() + sealed.len()) as u64 > max_datagram {
            self.process_fatal(st, QuicError::DatagramTooLarge);
            return false;
        }
        let datagram = match TxPacket::protect(key, header, pn_offset, long, sealed) {
            Ok(packet) => packet,
            Err(error) => {
                self.process_fatal(st, error);
                return false;
            }
        };
        st.spaces[idx].next_pn += 1;
        if let Some(ids) = &mut st.peer_ids {
            if space == PnSpace::Application || ids.current() == st.dcid {
                ids.mark_used();
            }
        } else if !st.spaces[PnSpace::Initial.index()].ack_queue.is_empty() {
            st.used_server_cid = true;
        }

        // Advance CRYPTO sent offset.
        if space != PnSpace::Application {
            for f in frames.iter() {
                if let TxFrame::Other(Frame::Crypto { offset, data }) = f {
                    st.spaces[idx].crypto_sent =
                        st.spaces[idx].crypto_sent.max(*offset + data.len() as u64);
                }
            }
        }

        if ack_eliciting {
            if st.handshake_complete && !st.sent_since_receive {
                st.sent_since_receive = true;
                st.idle_since = Instant::now();
            }
            st.bytes_in_flight = st.bytes_in_flight.saturating_add(datagram.len() as u64);
            st.spaces[idx].last_ack_eliciting = Some(Instant::now());
            // DATAGRAM and PATH_RESPONSE participate in congestion control.
            // A lost response is replaced only by a fresh peer challenge.
            let recovery = match frames.as_slice() {
                [TxFrame::Other(Frame::Datagram { .. } | Frame::PathResponse(_))] => Vec::new(),
                _ => std::mem::take(frames),
            };
            st.spaces[idx].sent.push_back(SentPacket {
                pn,
                time: Instant::now(),
                size: datagram.len(),
                ack_eliciting: true,
                in_flight: true,
                frames: recovery,
            });
            if st.pto_due.is_none() {
                st.pto_due = Some(Instant::now() + self.pto_period(st));
            }
        }
        out.push(datagram);
        true
    }

    fn collect_stream_frames(
        &self,
        st: &mut ConnState,
        frames: &mut Vec<TxFrame>,
        max_datagram: u64,
        ack_eliciting: &mut bool,
    ) {
        let mut budget = max_datagram.saturating_sub(50);

        if let Some(ids) = &mut st.peer_ids {
            while budget >= 9
                && let Some(sequence) = ids.take_retirement()
            {
                frames.push(TxFrame::Other(Frame::RetireConnectionId(sequence)));
                budget -= 9;
            }
        }

        // Flow-control credit updates first.
        if std::mem::take(&mut st.pending_uni_credit) {
            frames.push(TxFrame::Other(Frame::MaxStreams {
                unidirectional: true,
                max: st.uni_limit(),
            }));
            budget -= 9;
        }
        if std::mem::take(&mut st.pending_max_data) {
            frames.push(TxFrame::Other(Frame::MaxData(st.max_data_advertised)));
            budget -= 9;
        }
        while budget >= 17
            && let Some(sid) = st.pending_max_stream_data.pop_first()
        {
            let Some(s) = st.streams.get(&sid) else {
                continue;
            };
            budget -= 17;
            frames.push(TxFrame::Other(Frame::MaxStreamData {
                stream_id: sid,
                max: s.peer_send_limit,
            }));
        }

        // Cancel first, even when a different stream is continuously writable.
        for (&id, s) in &mut st.streams {
            if budget >= 25 && std::mem::take(&mut s.reset_pending) {
                frames.push(TxFrame::Other(Frame::ResetStream {
                    stream_id: id,
                    app_error_code: s.reset_sent.unwrap(),
                    final_size: s.sent_high,
                }));
                budget -= 25;
            }
            if budget >= 17
                && (id & 1 == 1 || s.sent_high != 0 || s.fin_sent || s.reset_sent.is_some())
                && std::mem::take(&mut s.stop_pending)
            {
                frames.push(TxFrame::Other(Frame::StopSending {
                    stream_id: id,
                    app_error_code: 0,
                }));
                budget -= 17;
            }
        }
        *ack_eliciting |= !frames.is_empty();
        for (&id, s) in &mut st.streams {
            // Reserve a type byte, two maximal varints and a length.
            if budget < 20 {
                break;
            }
            if !s.has_send_data() || s.reset_sent.is_some() {
                continue;
            }
            // Reserve tokens for the next datagram so a busy TCP stream
            // cannot starve an indivisible UDP message.
            let new_credit = st.upload.as_ref().map_or(u64::MAX, |rate| {
                rate.available
                    .saturating_sub(st.datagram_tx.front().map_or(0, |d| d.len() as u64))
            });
            let (offset, avail) = if let Some((&start, &end)) = s.lost.0.first_key_value() {
                (start, end - start)
            } else {
                (
                    s.sent_high,
                    s.peer_limit
                        .min(s.write_pos)
                        .saturating_sub(s.sent_high)
                        .min(st.peer_max_data.saturating_sub(st.total_sent))
                        .min(new_credit),
                )
            };
            let take = avail.min(budget - 19);
            if take > 0 {
                let new_through = offset + take;
                let fresh = new_through.saturating_sub(s.sent_high);
                st.total_sent += fresh;
                if let Some(rate) = &mut st.upload {
                    rate.available -= fresh;
                }
                if fresh == 0 {
                    s.lost.remove(offset, new_through);
                }
                s.sent_high = s.sent_high.max(new_through);
                budget -= take + 19;
                let fin = s.fin_queued && !s.fin_sent && !s.fin_acked && new_through == s.write_pos;
                if fin {
                    s.fin_sent = true;
                }
                frames.push(TxFrame::Stream {
                    stream_id: id,
                    start: offset,
                    end: new_through,
                    fin,
                });
                *ack_eliciting = true;
            } else if s.fin_queued && !s.fin_sent && !s.fin_acked && s.sent_high == s.write_pos {
                s.fin_sent = true;
                budget -= 19;
                frames.push(TxFrame::Stream {
                    stream_id: id,
                    start: s.sent_high,
                    end: s.sent_high,
                    fin: true,
                });
                *ack_eliciting = true;
            }
        }
    }

    fn pto_period(&self, st: &ConnState) -> Duration {
        st.base_pto() * (1u32 << st.pto_count.min(10))
    }

    fn send_probe(&self, st: &mut ConnState, max_datagram: u64, out: &mut Vec<TxPacket>) {
        st.pto_due = None;
        let candidate = [PnSpace::Initial, PnSpace::Handshake, PnSpace::Application]
            .into_iter()
            .filter_map(|space| {
                let sp = &st.spaces[space.index()];
                sp.write_key.as_ref()?;
                sp.sent.front().map(|packet| (space, packet))
            })
            .min_by_key(|(_, packet)| packet.time);
        let Some((space, packet)) = candidate else {
            return;
        };
        if st.spaces[space.index()].sent.len() >= MAX_IN_FLIGHT_PACKETS + PROBE_RESERVE {
            self.process_fatal(st, QuicError::Timeout);
            return;
        }
        let mut frames: Vec<_> = packet.frames.iter().filter_map(|f| f.probe(st)).collect();
        if frames.is_empty() {
            frames.push(TxFrame::Other(Frame::Ping));
        }
        st.pto_count = st.pto_count.saturating_add(1);
        self.send_one(st, space, &mut frames, true, max_datagram, out);
    }

    fn process_fatal(&self, st: &mut ConnState, err: QuicError) {
        self.close(st, Some(err));
    }

    // -------------------------------------------------------------------
    // Public API used by streams / facade
    // -------------------------------------------------------------------

    pub(crate) fn open_bi(&self, st: &mut ConnState) -> Result<u64> {
        self.open_stream(st, false)
    }

    pub(crate) fn open_uni(&self, st: &mut ConnState) -> Result<u64> {
        self.open_stream(st, true)
    }

    fn open_stream(&self, st: &mut ConnState, uni: bool) -> Result<u64> {
        if let Some(e) = &st.closed {
            return Err(e.clone());
        }
        if st.streams.len() >= MAX_TRACKED_STREAMS {
            return Err(QuicError::StreamLimit);
        }
        let id = if uni {
            let n = st.next_uni;
            if (n / 4) >= st.peer_uni_limit {
                return Err(QuicError::StreamLimit);
            }
            st.next_uni += 4;
            n
        } else {
            let n = st.next_bidi;
            if (n / 4) >= st.peer_bidi_limit {
                return Err(QuicError::StreamLimit);
            }
            st.next_bidi += 4;
            n
        };
        let peer_limit = if uni {
            st.peer_max_stream_data_uni
        } else {
            st.peer_max_stream_data_bidi
        };
        st.streams
            .insert(id, StreamState::new(peer_limit, recv_window_for(st, id)));
        Ok(id)
    }

    pub(crate) fn accept_uni_ready(&self, st: &mut ConnState) -> Option<u64> {
        st.streams
            .iter_mut()
            .find(|(id, s)| *id & 3 == 3 && !s.accepted && (!s.receive.is_empty() || s.fin_recv))
            .map(|(id, s)| {
                s.accepted = true;
                *id
            })
    }

    pub(crate) fn streams_notify_handle(&self) -> Arc<Notify> {
        self.lock().streams_notify.clone()
    }

    pub(crate) fn datagram_notify_handle(&self) -> Arc<Notify> {
        self.lock().datagram_notify.clone()
    }

    /// Whether the caller may open another bidi/uni stream (used for async
    /// open_* waiting).
    pub(crate) fn can_open(&self, st: &ConnState, uni: bool) -> bool {
        let n = if uni { st.next_uni } else { st.next_bidi };
        let limit = if uni {
            st.peer_uni_limit
        } else {
            st.peer_bidi_limit
        };
        (n / 4) < limit
    }

    pub(crate) fn send_data(
        &self,
        st: &mut ConnState,
        stream_id: u64,
        data: &[u8],
    ) -> Result<usize> {
        if let Some(e) = &st.closed {
            return Err(e.clone());
        }
        let s = st
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| QuicError::Protocol("unknown stream".into()))?;
        if let Some(error_code) = s.reset_sent {
            return Err(QuicError::StreamReset { error_code });
        }
        if s.fin_queued {
            return Err(QuicError::Closed);
        }
        let buffered = (s.write_pos - s.ack_pos) as usize;
        if buffered >= MAX_SEND_BUFFER {
            return Err(QuicError::StreamLimit);
        }
        let take = data.len().min(MAX_SEND_BUFFER - buffered);
        s.send_buf.extend(data[..take].iter().copied());
        s.write_pos += take as u64;
        Ok(take)
    }

    pub(crate) fn send_buffered(&self, st: &ConnState, stream_id: u64) -> Result<usize> {
        match st.streams.get(&stream_id) {
            Some(s) => match s.reset_sent {
                // Hysteria ends the request half with NO_ERROR after the
                // destination closes. Its reply remains readable even if
                // the ACK for the last request bytes arrives later.
                Some(0) if s.sent_high == s.write_pos => Ok(0),
                Some(error_code) => Err(QuicError::StreamReset { error_code }),
                None => Ok(s.send_buf.len()),
            },
            None => Ok(0),
        }
    }

    pub(crate) fn stream_send_notify(&self, st: &ConnState, stream_id: u64) -> Arc<Notify> {
        st.streams
            .get(&stream_id)
            .map(|s| s.send_notify.clone())
            .unwrap_or_else(|| Arc::new(Notify::new()))
    }

    pub(crate) fn fin_stream(&self, st: &mut ConnState, stream_id: u64) -> Result<()> {
        if let Some(e) = &st.closed {
            return Err(e.clone());
        }
        let s = st
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| QuicError::Protocol("unknown stream".into()))?;
        if let Some(error_code) = s.reset_sent {
            return Err(QuicError::StreamReset { error_code });
        }
        s.fin_queued = true;
        s.send_notify.notify_waiters();
        Ok(())
    }

    pub(crate) fn drop_send(&self, stream_id: u64) {
        let mut st = self.lock();
        if let Some(s) = st.streams.get_mut(&stream_id) {
            s.send_dropped = true;
            if !s.fin_queued {
                s.reset_send(0);
            }
            self.retire_stream(&mut st, stream_id);
            self.writer.notify();
        }
    }

    pub(crate) fn drop_recv(&self, stream_id: u64) {
        let mut st = self.lock();
        if let Some(s) = st.streams.get_mut(&stream_id)
            && !s.recv_dropped
        {
            s.recv_dropped = true;
            s.stop_pending = !s.fin_recv;
            st.total_read += s.discard_recv();
            st.pending_max_stream_data.remove(&stream_id);
            bump_recv_credit(&mut st, stream_id);
            self.retire_stream(&mut st, stream_id);
            self.writer.notify();
        }
    }

    fn retire_stream(&self, st: &mut ConnState, id: u64) {
        let Some(s) = st.streams.get(&id) else { return };
        let send_done = id & 3 == 3
            || s.send_dropped && (s.reset_acked || (s.fin_acked && s.ack_pos == s.write_pos));
        let recv_done = id & 3 == 2 || s.recv_dropped && s.fin_recv;
        if !send_done || !recv_done {
            return;
        }
        st.streams.remove(&id);
        st.pending_max_stream_data.remove(&id);
        if id & 3 == 3 {
            st.retired_uni_gaps.insert(id / 4);
            while st.retired_uni_gaps.remove(&st.retired_uni) {
                st.retired_uni += 1;
                st.pending_uni_credit = true;
            }
            self.writer.notify();
        }
        st.streams_notify.notify_waiters();
    }

    pub(crate) fn recv_into(
        &self,
        st: &mut ConnState,
        stream_id: u64,
        buf: &mut [u8],
    ) -> RecvOutcome {
        self.recv_buf(st, stream_id, buf, usize::MAX)
    }

    pub(super) fn recv_buf(
        &self,
        st: &mut ConnState,
        stream_id: u64,
        buf: impl bytes::BufMut,
        limit: usize,
    ) -> RecvOutcome {
        let Some(s) = st.streams.get_mut(&stream_id) else {
            return RecvOutcome::Eof;
        };
        if s.recv_dropped {
            return RecvOutcome::Eof;
        }
        if let Some(code) = s.reset_recv {
            return RecvOutcome::Reset(code);
        }
        if !s.receive.is_empty() {
            let n = s.receive.read(buf, limit);
            s.recv_contig += n as u64;
            st.total_read += n as u64;
            bump_recv_credit(st, stream_id);
            if st.pending_max_data || !st.pending_max_stream_data.is_empty() {
                self.writer.notify();
            }
            return RecvOutcome::Data(n);
        }
        if s.fin_recv && s.recv_contig >= s.fin_recv_offset {
            s.recv_dropped = true;
            self.retire_stream(st, stream_id);
            return RecvOutcome::Eof;
        }
        RecvOutcome::WouldBlock
    }

    pub(crate) fn stream_recv_notify(&self, st: &ConnState, stream_id: u64) -> Arc<Notify> {
        st.streams
            .get(&stream_id)
            .map(|s| s.recv_notify.clone())
            .unwrap_or_else(|| Arc::new(Notify::new()))
    }

    pub(crate) fn send_datagram(&self, st: &mut ConnState, data: Vec<u8>) -> Result<()> {
        if let Some(e) = &st.closed {
            return Err(e.clone());
        }
        let max_datagram = st.peer_max_udp_payload().min(MAX_UDP_PAYLOAD);
        let frame_limit = st
            .tls
            .peer_tp
            .as_ref()
            .map_or(0, |tp| tp.max_datagram_frame_size);
        if frame_limit == 0 {
            return Err(QuicError::Protocol(
                "peer did not negotiate QUIC DATAGRAM".into(),
            ));
        }
        if st.datagram_tx.len() >= MAX_DATAGRAM_QUEUE {
            return Err(QuicError::Io("QUIC datagram queue full".into()));
        }
        // The packet limit below bounds the length varint to one or two bytes.
        let frame_header = if data.len() < 64 { 2 } else { 3 };
        if data.len() as u64 > max_datagram.saturating_sub(DATAGRAM_OVERHEAD)
            || data.len() as u64 + frame_header > frame_limit
        {
            return Err(QuicError::DatagramTooLarge);
        }
        st.datagram_tx.push_back(data);
        Ok(())
    }

    pub(crate) fn pop_datagram(&self, st: &mut ConnState) -> Option<ReceivedDatagram> {
        st.datagram_rx.pop_front()
    }

    pub(crate) fn close(&self, st: &mut ConnState, err: Option<QuicError>) {
        if st.closed.is_none() {
            st.closed = Some(err.unwrap_or(QuicError::Closed));
            self.handshake.notify_waiters();
            wake_all(st);
            st.datagram_notify.notify_waiters();
            st.streams_notify.notify_waiters();
            st.datagram_tx = VecDeque::new();
            st.datagram_rx = VecDeque::new();
            st.path_responses = VecDeque::new();
            st.streams = HashMap::new();
            st.spaces = [Space::new(), Space::new(), Space::new()];
        }
        self.writer.notify();
    }

    pub(crate) fn close_local(&self, st: &mut ConnState, application: Option<(u64, &str)>) {
        if st.closed.is_some() {
            return;
        }
        if st.handshake_complete {
            let (error_code, frame_type, reason) = match application {
                Some((code, reason)) => (code.min((1 << 62) - 1), None, reason),
                None => (0, Some(0), ""),
            };
            let close = Frame::ConnectionClose {
                error_code,
                frame_type,
                reason: reason.as_bytes()[..reason.floor_char_boundary(512)].to_vec(),
            };
            let mut out = Vec::new();
            self.send_one(
                st,
                PnSpace::Application,
                &mut vec![TxFrame::Other(close)],
                false,
                st.peer_max_udp_payload().min(MAX_UDP_PAYLOAD),
                &mut out,
            );
            st.close_packet = out.pop();
        }
        self.close(st, None);
    }

    /// The current smoothed RTT estimate.
    pub(crate) fn smoothed_rtt(&self, st: &ConnState) -> Duration {
        st.smoothed_rtt
    }

    pub(crate) fn remote_address(&self) -> SocketAddr {
        self.peer
    }
}

impl ConnState {
    fn application_dcid(&self) -> &[u8] {
        self.peer_ids
            .as_ref()
            .map_or(&self.dcid, peer_ids::PeerIds::current)
    }

    fn base_pto(&self) -> Duration {
        self.smoothed_rtt
            + (self.rttvar * 4).max(Duration::from_millis(1))
            + Duration::from_millis(
                self.tls
                    .peer_tp
                    .as_ref()
                    .map_or(MAX_ACK_DELAY_MS, |tp| tp.max_ack_delay),
            )
    }

    fn idle_timeout(&self) -> Option<Duration> {
        let peer = Duration::from_millis(
            self.tls
                .peer_tp
                .as_ref()
                .map_or(0, |tp| tp.max_idle_timeout_ms),
        );
        [self.config.idle_timeout, peer]
            .into_iter()
            .filter(|timeout| !timeout.is_zero())
            .min()
            .map(|timeout| timeout.max(3 * self.base_pto()))
    }

    fn enqueue_datagram(&mut self, packet: ReceivedDatagram) {
        if self.datagram_rx.len() >= MAX_DATAGRAM_QUEUE {
            self.datagram_rx.pop_front();
        }
        self.datagram_rx.push_back(packet);
        self.datagram_notify.notify_waiters();
        self.streams_notify.notify_waiters();
    }

    fn next_wait(&self, now: Instant, burst: usize) -> Duration {
        if burst >= MAX_BURST {
            return Duration::ZERO;
        }
        // Recheck owner lifetime even when the peer sends nothing and all
        // protocol timers have been disabled.
        let mut delay = Duration::from_secs(1);
        let (timeout, since) = if self.handshake_complete {
            (self.idle_timeout(), self.idle_since)
        } else {
            (Some(self.config.handshake_timeout), self.handshake_started)
        };
        if let Some(timeout) = timeout {
            delay = delay.min(timeout.saturating_sub(now.saturating_duration_since(since)));
        }
        if let Some(due) = self.pto_due {
            delay = delay.min(due.saturating_duration_since(now));
        }
        if let Some(due) = self.phase.expiry() {
            delay = delay.min(due.saturating_duration_since(now));
        }
        if self.handshake_complete && self.config.keep_alive_interval.is_some() {
            delay = delay.min(self.keep_alive_next.saturating_duration_since(now));
        }
        if self
            .upload
            .as_ref()
            .is_some_and(|rate| rate.available < rate.capacity)
        {
            delay = delay.min(DRIVER_POLL);
        }
        delay
    }

    fn uni_limit(&self) -> u64 {
        (self.retired_uni + self.config.max_concurrent_uni_streams).min(1 << 60)
    }

    fn peer_max_udp_payload(&self) -> u64 {
        self.tls
            .peer_tp
            .as_ref()
            .map(|tp| {
                if tp.max_udp_payload_size >= 1200 {
                    tp.max_udp_payload_size
                } else {
                    1200
                }
            })
            .unwrap_or(1200)
    }
}

fn recv_window_for(st: &ConnState, stream_id: u64) -> u64 {
    if stream_id & 1 == 0 {
        st.my_max_stream_data_bidi_local
    } else if stream_id & 2 != 0 {
        st.my_max_stream_data_uni
    } else {
        st.my_max_stream_data_bidi_remote
    }
}

fn wake_all(st: &mut ConnState) {
    for s in st.streams.values() {
        s.send_notify.notify_waiters();
        s.recv_notify.notify_waiters();
    }
}

/// Sync the TLS-layer keys into the packet-number spaces as the handshake
/// progresses.
fn install_keys(st: &mut ConnState) {
    if let Some(k) = &st.tls.hs_write
        && st.spaces[PnSpace::Handshake.index()].write_key.is_none()
    {
        st.spaces[PnSpace::Handshake.index()].write_key = Some(k.clone());
    }
    if let Some(k) = &st.tls.hs_read
        && st.spaces[PnSpace::Handshake.index()].key.is_none()
    {
        st.spaces[PnSpace::Handshake.index()].key = Some(k.clone());
    }
    if st.tls.is_complete() {
        if let Some(k) = st.tls.app_write.take() {
            st.spaces[PnSpace::Application.index()].write_key = Some(k);
        }
        if let Some(k) = st.tls.app_read.take() {
            st.spaces[PnSpace::Application.index()].key = Some(k);
        }
    }
}

fn wake_senders(st: &mut ConnState) {
    for s in st.streams.values() {
        s.send_notify.notify_waiters();
    }
}

/// Bump the peer's send credit for `stream_id` and the global data credit
/// when the advertised windows are more than half consumed.
fn bump_recv_credit(st: &mut ConnState, stream_id: u64) {
    let window = recv_window_for(st, stream_id);
    let Some(s) = st.streams.get_mut(&stream_id) else {
        return;
    };
    if !s.recv_dropped
        && !s.fin_recv
        && s.peer_send_limit.saturating_sub(s.recv_contig) <= window / 2
    {
        let new_limit = s.recv_contig.saturating_add(window).min((1 << 62) - 1);
        s.peer_send_limit = new_limit;
        st.pending_max_stream_data.insert(stream_id);
    }
    if st.max_data_advertised.saturating_sub(st.total_read) <= st.config.initial_max_data / 2 {
        let new_max = st
            .total_read
            .saturating_add(st.config.initial_max_data)
            .min((1 << 62) - 1);
        st.max_data_advertised = new_max;
        st.pending_max_data = true;
    }
}

/// Build an ACK frame from a space's ack queue.
fn build_ack(sp: &Space) -> Option<Frame> {
    let largest = *sp.ack_queue.last()?;
    let ranges = ack::encode(&sp.ack_queue);
    Some(Frame::Ack {
        largest_acked: largest,
        ack_delay: 0,
        ranges,
        ecn: None,
    })
}

struct LongBounds {
    scid: std::ops::Range<usize>,
    pn_offset: usize,
    end: usize,
}

/// All offsets are relative to the first packet of the remaining datagram.
fn long_packet_bounds(data: &[u8]) -> Option<LongBounds> {
    if data.len() < 7 {
        return None;
    }
    let mut pos = 5usize;
    let dcid_len = data[pos] as usize;
    pos += 1;
    if dcid_len > 20 || data.len() < pos + dcid_len + 1 {
        return None;
    }
    pos += dcid_len;
    let scid_len = data[pos] as usize;
    pos += 1;
    if scid_len > 20 || data.len() < pos + scid_len {
        return None;
    }
    let scid = pos..pos + scid_len;
    pos += scid_len;
    let ptype = (data[0] >> 4) & 0x03;
    if ptype == 0x00 {
        let (token_len, used) = courierust::courierust_quic::varint::decode(&data[pos..]).ok()?;
        pos += used;
        pos = pos.checked_add(usize::try_from(token_len).ok()?)?;
        if pos > data.len() {
            return None;
        }
    }
    let (plen, used) = courierust::courierust_quic::varint::decode(&data[pos..]).ok()?;
    pos += used;
    let end = pos.checked_add(usize::try_from(plen).ok()?)?;
    (plen >= 20 && end <= data.len()).then_some(LongBounds {
        scid,
        pn_offset: pos,
        end,
    })
}

/// Build a packet header; returns `(header_with_pn, pn_offset, is_long)`.
fn build_packet_header(
    st: &ConnState,
    space: PnSpace,
    wire_len: u64,
) -> Result<(Vec<u8>, usize, bool)> {
    let pn = st.spaces[space.index()].next_pn;
    match space {
        PnSpace::Initial => {
            let header = packet::encode_long(
                LongType::Initial,
                &st.dcid,
                &st.scid,
                pn,
                PN_LEN,
                &st.retry_token,
                wire_len,
            )
            .map_err(|e| QuicError::Protocol(e.to_string()))?;
            let pn_offset = header.len() - PN_LEN;
            Ok((header, pn_offset, true))
        }
        PnSpace::Handshake => {
            let header = packet::encode_long(
                LongType::Handshake,
                &st.dcid,
                &st.scid,
                pn,
                PN_LEN,
                &[],
                wire_len,
            )
            .map_err(|e| QuicError::Protocol(e.to_string()))?;
            let pn_offset = header.len() - PN_LEN;
            Ok((header, pn_offset, true))
        }
        PnSpace::Application => {
            let header =
                packet::encode_short(st.application_dcid(), pn, PN_LEN, st.phase.write_bit())
                    .map_err(|e| QuicError::Protocol(e.to_string()))?;
            let pn_offset = header.len() - PN_LEN;
            Ok((header, pn_offset, false))
        }
    }
}

fn rand_vec(rng: &mut ChaChaRng, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rng.fill(&mut out);
    out
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared(disable_sni: bool) -> Arc<QuicConn> {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = udp.local_addr().unwrap();
        let mut config = ClientConfig::new(peer, "quic.test.invalid".into());
        config.disable_sni = disable_sni;
        config.max_concurrent_uni_streams = 2;
        QuicConn::prepare(
            Path::Socket(udp, DriverWake::new()),
            peer,
            config,
            None,
            crate::common::socket::transport::begin_dial(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn a_stale_socket_cannot_flush_a_burst_or_read_queued_data() {
        let mut conn = prepared(false);
        let burst = conn.build_outbound(&mut conn.lock());
        assert!(!burst.is_empty());
        {
            let mut st = conn.lock();
            st.datagram_rx.push_back(vec![1].into());
            st.datagram_tx.push_back(vec![2]);
        }
        // Simulate an old binding without changing the network for other tests.
        Arc::get_mut(&mut conn).unwrap().network ^= 1;
        assert_eq!(
            conn.send_all(burst).unwrap_err().kind(),
            io::ErrorKind::NetworkDown
        );
        let mut recv = super::super::stream::QuicRecvStream::new(conn.clone(), 0);
        assert!(
            recv.read_with_deadline(&mut [0], Instant::now() + Duration::from_secs(5))
                .is_err()
        );
        let st = conn.lock();
        assert!(matches!(st.closed, Some(QuicError::Io(_))));
        assert!(st.datagram_rx.is_empty() && st.datagram_tx.is_empty());
    }

    #[test]
    fn coalesced_packets_have_independent_headers_and_authentication() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let cid = st.scid.clone();
        let peer = b"peer";
        let key = st.spaces[0].key.clone().unwrap();
        let packet = |pn, width| {
            let mut bytes = packet::encode_long(
                LongType::Initial,
                &cid,
                peer,
                pn,
                width,
                &[],
                (width + 20) as u64,
            )
            .unwrap();
            let offset = bytes.len() - width;
            let sealed = key.seal(pn, &bytes, &[1, 0, 0, 0]).unwrap();
            bytes.extend_from_slice(&sealed);
            key.protect_header(&mut bytes, offset, true).unwrap();
            bytes
        };
        let mut bad = packet(1, 2);
        *bad.last_mut().unwrap() ^= 1;
        let mut bytes = [packet(0, 1), bad, packet(2, 3), packet(3, 4)].concat();
        conn.process_inbound(&mut st, &mut bytes).unwrap();
        assert_eq!(st.spaces[0].ack_queue, [0, 2, 3].into());
        assert_eq!(st.dcid, peer);
        for pos in [5, 6 + cid.len()] {
            let mut invalid = packet(4, 2);
            invalid[pos] = 21;
            assert!(long_packet_bounds(&invalid).is_none());
        }
    }

    #[test]
    fn truncated_numbers_use_the_next_expected_number_and_invalid_headers_never_advance_it() {
        use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;
        let conn = prepared(false);
        let mut st = conn.lock();
        let app = PnSpace::Application.index();
        let key = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[1; 32]).unwrap();
        st.spaces[app].key = Some(key.clone());
        let cid = st.scid.clone();
        let packet = |pn, flags| {
            let mut bytes = packet::encode_short(&cid, pn, 1, false).unwrap();
            bytes[0] ^= flags;
            let sealed = key.seal(pn, &bytes, &[1, 0, 0, 0]).unwrap();
            bytes.extend_from_slice(&sealed);
            key.protect_header(&mut bytes, 1 + cid.len(), false)
                .unwrap();
            bytes
        };
        for pn in [0, 129, 257] {
            conn.process_inbound(&mut st, &mut packet(pn, 0)).unwrap();
        }
        assert_eq!(st.spaces[app].ack_queue, [0, 129, 257].into());
        conn.process_inbound(&mut st, &mut packet(258, 0x40))
            .unwrap();
        let mut forged = packet(258, 0x08);
        *forged.last_mut().unwrap() ^= 1;
        conn.process_inbound(&mut st, &mut forged).unwrap();
        assert_eq!(st.spaces[app].largest_recv_pn, 257);
        conn.process_inbound(&mut st, &mut packet(258, 0x08))
            .unwrap();
        assert_eq!(st.spaces[app].largest_recv_pn, 257);
        conn.process_inbound(&mut st, &mut packet(258, 0)).unwrap();
        assert_eq!(st.spaces[app].largest_recv_pn, 258);
    }

    #[test]
    fn protected_datagrams_survive_reordering_and_replay_across_a_key_update() {
        use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;

        let conn = prepared(false);
        let mut st = conn.lock();
        st.handshake_complete = true;
        conn.process_frame(&mut st, PnSpace::Application, 0, Frame::HandshakeDone)
            .unwrap();
        let app = PnSpace::Application.index();
        let rx = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[1; 32]).unwrap();
        let tx = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[2; 32]).unwrap();
        st.spaces[app].key = Some(rx.clone());
        st.spaces[app].write_key = Some(tx.clone());
        let cid = st.scid.clone();
        let packet = |key: &PacketKey, pn: u64, bit: bool| {
            let mut header = packet::encode_short(&cid, pn, PN_LEN, bit).unwrap();
            let mut frame = Vec::new();
            Frame::Datagram {
                length: Some(1),
                data: vec![pn as u8],
            }
            .encode(&mut frame);
            let body = key.seal(pn, &header, &frame).unwrap();
            header.extend_from_slice(&body);
            key.protect_header(&mut header, cid.len() + 1, false)
                .unwrap();
            header
        };
        let early = packet(&rx, 1, false);
        let late = packet(&rx, 2, false);
        let fresh = packet(&rx.next_key_phase().unwrap(), 3, true);
        let mut damaged = fresh.clone();
        *damaged.last_mut().unwrap() ^= 1;
        conn.process_inbound(&mut st, &mut early.clone()).unwrap();
        conn.process_inbound(&mut st, &mut damaged).unwrap();
        assert!(!st.phase.write_bit());
        assert_eq!(st.spaces[app].largest_recv_pn, 1);
        for bytes in [&fresh, &fresh, &late, &early, &late] {
            conn.process_inbound(&mut st, &mut bytes.clone()).unwrap();
        }
        for expected in [1, 3, 2] {
            assert_eq!(st.datagram_rx.pop_front().unwrap().into_vec(0), [expected]);
        }
        assert!(st.datagram_rx.is_empty());
        assert!(st.phase.ack_required());
        let mut replies = conn.build_outbound(&mut st);
        assert_eq!(replies.len(), 1);
        assert!(!st.phase.ack_required());
        let mut reply = replies.pop().unwrap().wire();
        let offset = st.dcid.len() + 1;
        tx.unprotect_header(&mut reply, offset, false).unwrap();
        assert_ne!(reply[0] & 4, 0);
        let (header, body) = reply.split_at(offset + PN_LEN);
        let plain = tx.next_key_phase().unwrap().open(0, header, body).unwrap();
        assert!(matches!(
            Frame::decode(&plain).unwrap().0,
            Frame::Ack {
                largest_acked: 3,
                ..
            }
        ));
    }

    #[test]
    fn path_response_uses_the_authenticated_challenge_and_minimum_datagram_size() {
        use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;
        let conn = prepared(false);
        let mut st = conn.lock();
        st.handshake_complete = true;
        let app = PnSpace::Application.index();
        st.spaces[PnSpace::Initial.index()] = Space::new();
        let key = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[2; 32]).unwrap();
        st.spaces[app].write_key = Some(key.clone());
        let challenge = [17; 8];
        conn.process_frame(
            &mut st,
            PnSpace::Application,
            0,
            Frame::PathChallenge(challenge),
        )
        .unwrap();
        let mut packets = conn.build_outbound(&mut st);
        assert_eq!(packets.len(), 1);
        let mut response = packets.pop().unwrap().wire();
        assert_eq!(response.len(), 1200);
        let offset = 1 + st.application_dcid().len();
        let pn_len = key.unprotect_header(&mut response, offset, false).unwrap();
        let (header, body) = response.split_at(offset + pn_len);
        let plain = key.open(0, header, body).unwrap();
        let (frame, used) = Frame::decode(&plain).unwrap();
        assert!(matches!(frame, Frame::PathResponse(bytes) if bytes == challenge));
        assert!(plain[used..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn driver_wait_tracks_the_earliest_active_deadline_and_burst_limit() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let now = Instant::now();
        st.idle_since = now;
        st.handshake_started = now;
        st.config.handshake_timeout = Duration::from_millis(400);
        assert_eq!(st.next_wait(now, 0), Duration::from_millis(400));
        st.handshake_complete = true;
        st.config.idle_timeout = Duration::ZERO;
        assert_eq!(st.next_wait(now, 0), Duration::from_secs(1));
        st.config.idle_timeout = Duration::from_millis(300);
        st.smoothed_rtt = Duration::from_millis(10);
        st.rttvar = Duration::from_millis(5);
        assert_eq!(
            st.next_wait(now + Duration::from_millis(50), 1),
            Duration::from_millis(250)
        );
        st.config.keep_alive_interval = Some(Duration::from_millis(200));
        st.keep_alive_next = now + Duration::from_millis(200);
        assert_eq!(st.next_wait(now, 0), Duration::from_millis(200));
        st.pto_due = Some(now + Duration::from_millis(100));
        assert_eq!(st.next_wait(now, 0), Duration::from_millis(100));
        assert_eq!(
            st.next_wait(now + Duration::from_millis(100), 0),
            Duration::ZERO
        );
        st.upload = UploadLimit::new(1, now);
        st.upload.as_mut().unwrap().available = 0;
        assert_eq!(st.next_wait(now, 0), DRIVER_POLL);
        assert_eq!(st.next_wait(now, MAX_BURST), Duration::ZERO);
    }

    #[test]
    fn peer_close_wakes_a_reader_waiting_for_streams_or_datagrams() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let input = st.streams_notify.clone();
        assert!(!input.notified());
        conn.process_frame(
            &mut st,
            PnSpace::Application,
            0,
            Frame::Datagram {
                length: Some(1),
                data: vec![0],
            },
        )
        .unwrap();
        assert!(input.notified());
        conn.process_frame(
            &mut st,
            PnSpace::Application,
            1,
            Frame::ConnectionClose {
                error_code: 0,
                frame_type: None,
                reason: Vec::new(),
            },
        )
        .unwrap();
        assert!(input.notified());
        assert!(st.closed.is_some());
    }

    #[test]
    fn suppressing_sni_preserves_the_verification_name() {
        let name = b"quic.test.invalid";
        for disabled in [false, true] {
            let conn = prepared(disabled);
            let state = conn.lock();
            assert_eq!(state.config.server_name.as_bytes(), name);
            assert!(!state.config.skip_cert_verify);
            assert_eq!(
                state
                    .tls
                    .client_hello
                    .windows(name.len())
                    .any(|p| p == name),
                !disabled
            );
        }
    }

    #[test]
    fn retry_matches_rfc9001_appendix_a4_and_is_applied_once() {
        let conn = prepared(false);
        let mut st = conn.lock();
        st.scid.clear();
        st.original_dcid = vec![0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let mut packet = [
            0xff, 0, 0, 0, 1, 0, 8, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f,
            0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb,
            0x3f, 0x0f, 0x24, 0x96, 0xba,
        ];
        assert_eq!(conn.build_outbound(&mut st)[0].len(), 1200);
        packet[15] ^= 1;
        conn.process_inbound(&mut st, &mut packet).unwrap();
        assert!(st.retry_scid.is_none());
        packet[15] ^= 1;
        conn.process_inbound(&mut st, &mut packet).unwrap();
        assert_eq!(st.retry_token, b"token");
        assert_eq!(st.dcid, &packet[7..15]);
        assert_eq!(st.spaces[0].next_pn, 1);
        assert_eq!(st.bytes_in_flight, 0);
        let next = conn.build_outbound(&mut st);
        assert_eq!(next[0].len(), 1200);
        assert_eq!(long_packet_bounds(&next[0].wire()).unwrap().end, 1200);
        conn.process_inbound(&mut st, &mut packet).unwrap();
        assert_eq!(st.bytes_in_flight, 1200);
        assert!(conn.build_outbound(&mut st).is_empty());
    }

    #[test]
    fn full_window_probe_and_handshake_retirement_preserve_accounting() {
        let conn = prepared(false);
        let mut st = conn.lock();
        st.cwnd = 1200;
        let first = conn.build_outbound(&mut st);
        assert_eq!(first[0].len(), 1200);
        st.pto_due = Some(Instant::now());
        let second = conn.build_outbound(&mut st);
        assert_eq!(second[0].len(), 1200);
        assert_eq!(st.spaces[0].crypto_sent, st.spaces[0].crypto_written);
        assert_eq!(st.bytes_in_flight, 2400);
        assert!(
            conn.on_ack(&mut st, PnSpace::Initial, 2, 0, vec![(0, 0)])
                .is_err()
        );
        conn.process_frame(&mut st, PnSpace::Application, 0, Frame::HandshakeDone)
            .unwrap();
        assert_eq!(st.bytes_in_flight, 0);
        assert!(st.pto_due.is_none());
        assert!(st.spaces[0].sent.is_empty());
    }

    #[test]
    fn datagram_loss_reduces_the_window_without_retaining_or_replaying_payloads() {
        use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;
        let conn = prepared(false);
        let mut st = conn.lock();
        let space = PnSpace::Application;
        let app = space.index();
        st.spaces[app].write_key =
            Some(PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[2; 32]).unwrap());
        st.smoothed_rtt = Duration::from_secs(10);
        let mut wire = Vec::new();
        for i in 0..6 {
            let mut frames = vec![TxFrame::Other(Frame::Datagram {
                length: Some(256),
                data: vec![i; 256],
            })];
            assert!(conn.send_one(
                &mut st,
                space,
                &mut frames,
                true,
                MAX_UDP_PAYLOAD,
                &mut wire
            ));
        }
        let size = wire[0].len() as u64;
        assert_eq!(st.bytes_in_flight, size * 6);
        assert!(st.spaces[app].sent.iter().all(|p| p.frames.capacity() == 0));
        let window = st.cwnd;
        let capacity = st.spaces[app].sent.capacity();
        // ACK 4 and 2. The packet threshold declares 0 and 1 lost.
        conn.on_ack(&mut st, space, 4, 0, vec![(0, 0), (0, 0)])
            .unwrap();
        assert_eq!(st.spaces[app].sent.capacity(), capacity);
        assert_eq!(
            st.spaces[app].sent.iter().map(|p| p.pn).collect::<Vec<_>>(),
            [3, 5]
        );
        assert_eq!(st.bytes_in_flight, size * 2);
        assert!(st.cwnd < window && st.datagram_tx.is_empty());
        conn.on_ack(&mut st, space, 5, 0, vec![(0, 5)]).unwrap();
        assert_eq!(st.bytes_in_flight, 0);
        assert!(st.spaces[app].sent.is_empty() && st.pto_due.is_none());
    }

    #[test]
    fn ack_ranges_reuse_storage_and_validate_the_tail_before_retiring_packets() {
        let ranges = vec![(0, 0); 300];
        let ptr = ranges.as_ptr();
        let intervals = ack::intervals(598, ranges).unwrap();
        assert_eq!(ptr, intervals.as_ptr());
        assert_eq!(intervals.last(), Some(&(0, 0)));
        assert!(ack::intervals(597, vec![(0, 0); 300]).is_none());
        assert!(ack::intervals(1, Vec::new()).is_none());
        assert!(ack::intervals(1, vec![(1, 0)]).is_none());
        assert!(ack::intervals(u64::MAX, vec![(0, 0), (u64::MAX, 0)]).is_none());

        let conn = prepared(false);
        let mut st = conn.lock();
        assert_eq!(conn.build_outbound(&mut st).len(), 1);
        let before = (st.bytes_in_flight, st.pto_due, st.spaces[0].crypto_sent);
        assert!(matches!(
            conn.on_ack(&mut st, PnSpace::Initial, 0, 0, vec![(0, 0), (0, 0)]),
            Err(QuicError::Protocol(_))
        ));
        assert_eq!(st.spaces[0].sent.len(), 1);
        assert_eq!(st.spaces[0].crypto_acked, 0);
        assert_eq!(
            before,
            (st.bytes_in_flight, st.pto_due, st.spaces[0].crypto_sent)
        );
    }

    #[test]
    fn outstanding_packet_limit_allows_bounded_probes_and_resumes_after_ack() {
        let conn = prepared(false);
        let mut st = conn.lock();
        st.cwnd = u64::MAX;
        let limit = MAX_IN_FLIGHT_PACKETS as u64;
        st.spaces[0].next_pn = limit;
        st.spaces[0].sent.extend((0..limit).map(|pn| SentPacket {
            pn,
            time: Instant::now(),
            size: 1200,
            ack_eliciting: true,
            in_flight: true,
            frames: Vec::new(),
        }));
        st.bytes_in_flight = limit * 1200;
        assert!(conn.build_outbound(&mut st).is_empty());
        assert_eq!(st.spaces[0].crypto_sent, 0);
        for count in 1..=PROBE_RESERVE {
            st.pto_due = Some(Instant::now());
            assert_eq!(conn.build_outbound(&mut st).len(), 1);
            assert_eq!(st.spaces[0].sent.len(), MAX_IN_FLIGHT_PACKETS + count);
        }
        let largest = limit + PROBE_RESERVE as u64 - 1;
        conn.on_ack(&mut st, PnSpace::Initial, largest, 0, vec![(0, largest)])
            .unwrap();
        assert_eq!(st.bytes_in_flight, 0);
        assert_eq!(conn.build_outbound(&mut st).len(), 1);
        assert!(st.spaces[0].crypto_sent > 0);
    }

    #[test]
    fn advertised_datagram_fits_a_protected_packet_and_bounds_received_frames() {
        use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;

        let conn = prepared(false);
        let mut st = conn.lock();
        let tp = super::super::tls13::client_transport_parameters(&st.tls.client_hello);
        let limit = tp.max_datagram_frame_size as usize;
        assert_eq!(tp.max_udp_payload_size, 1200);
        assert_eq!(tp.initial_source_connection_id, st.scid);
        let key = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[1; 32]).unwrap();
        let app = PnSpace::Application.index();
        st.spaces[app].key = Some(key.clone());
        let packet = |pn, width, frame: &[u8]| {
            let cid = &tp.initial_source_connection_id;
            let mut bytes = packet::encode_short(cid, pn, width, false).unwrap();
            let body = key.seal(pn, &bytes, frame).unwrap();
            bytes.extend_from_slice(&body);
            key.protect_header(&mut bytes, 1 + cid.len(), false)
                .unwrap();
            bytes
        };
        let mut frame = vec![0x30; limit]; // DATAGRAM without LEN
        let mut full = packet(1, 4, &frame);
        assert_eq!(full.len() as u64, tp.max_udp_payload_size);
        conn.process_inbound(&mut st, &mut full).unwrap();
        assert_eq!(&*st.datagram_rx.pop_front().unwrap(), &frame[1..]);
        assert!(st.spaces[app].ack_pending);
        assert!(st.datagram_notify.notified() && st.streams_notify.notified());

        // The same payload fits with a two-byte LEN. A four-byte encoding
        // exceeds the frame limit even though the whole packet still fits.
        let size = limit - 3;
        frame[0] = 0x31;
        frame[1..3].copy_from_slice(&(0x4000 | size as u16).to_be_bytes());
        conn.process_inbound(&mut st, &mut packet(2, 1, &frame))
            .unwrap();
        assert_eq!(&*st.datagram_rx.pop_front().unwrap(), &frame[3..]);
        frame.splice(1..3, (0x8000_0000 | size as u32).to_be_bytes());
        let mut oversized = packet(3, 1, &frame);
        assert!(oversized.len() as u64 <= tp.max_udp_payload_size);
        assert!(matches!(
            conn.process_inbound(&mut st, &mut oversized),
            Err(QuicError::Protocol(_))
        ));
        assert!(st.datagram_rx.is_empty());
        assert_eq!(st.spaces[app].largest_recv_pn, 2);
    }

    #[test]
    fn mixed_and_single_datagrams_share_order_eviction_and_acknowledgement() {
        use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;

        let conn = prepared(false);
        let mut st = conn.lock();
        let key = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[1; 32]).unwrap();
        let app = PnSpace::Application.index();
        st.spaces[app].key = Some(key.clone());
        let mut receive = |pn: u64, frame: &[u8]| {
            let mut header = packet::encode_short(&st.scid, pn, 4, false).unwrap();
            let body = key.seal(pn, &header, frame).unwrap();
            header.extend_from_slice(&body);
            key.protect_header(&mut header, 1 + st.scid.len(), false)
                .unwrap();
            conn.process_inbound(&mut st, &mut header)
        };
        for pn in 0..MAX_DATAGRAM_QUEUE as u64 {
            receive(pn, &[0x30, pn as u8]).unwrap();
        }
        let next = MAX_DATAGRAM_QUEUE as u64;
        receive(next, &[0x31, 1, 0xaa, 1, 0x30, 0xbb]).unwrap();
        receive(next + 1, &[0x31, 0]).unwrap();
        receive(next + 1, &[0x30, 0xcc]).unwrap(); // duplicate packet number
        assert!(receive(next + 2, &[0x31, 2, 1]).is_err());
        assert_eq!(st.spaces[app].largest_recv_pn, next + 1);
        assert_eq!(st.datagram_rx.len(), MAX_DATAGRAM_QUEUE);
        for i in 3..MAX_DATAGRAM_QUEUE {
            assert_eq!(&*conn.pop_datagram(&mut st).unwrap(), &[i as u8]);
        }
        assert_eq!(&*conn.pop_datagram(&mut st).unwrap(), &[0xaa]);
        assert_eq!(&*conn.pop_datagram(&mut st).unwrap(), &[0xbb]);
        assert!(conn.pop_datagram(&mut st).unwrap().is_empty());
        assert!(conn.pop_datagram(&mut st).is_none());
    }

    #[test]
    fn datagrams_require_negotiation_and_bounded_queue_space() {
        let conn = prepared(false);
        let mut st = conn.lock();
        assert!(conn.send_datagram(&mut st, vec![0]).is_err());
        for size in [0, 1, 63, 64] {
            let frame = Frame::Datagram {
                length: Some(size as u64),
                data: vec![1; size],
            };
            st.tls.peer_tp = Some(TransportParameters {
                max_datagram_frame_size: frame.to_bytes().len() as u64,
                ..Default::default()
            });
            conn.send_datagram(&mut st, vec![1; size]).unwrap();
            assert_eq!(st.datagram_tx.pop_front().unwrap().len(), size);
            st.tls.peer_tp.as_mut().unwrap().max_datagram_frame_size -= 1;
            assert!(matches!(
                conn.send_datagram(&mut st, vec![1; size]),
                Err(QuicError::DatagramTooLarge)
            ));
        }
        st.tls.peer_tp = Some(TransportParameters {
            max_datagram_frame_size: 103,
            ..Default::default()
        });
        assert!(conn.send_datagram(&mut st, vec![0; 101]).is_err());
        for _ in 0..MAX_DATAGRAM_QUEUE {
            conn.send_datagram(&mut st, vec![1; 100]).unwrap();
        }
        assert!(conn.send_datagram(&mut st, vec![0]).is_err());
        assert_eq!(st.datagram_tx.len(), MAX_DATAGRAM_QUEUE);
    }

    #[test]
    fn bounded_append_and_slice_reads_share_stream_credit_and_fin() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let mut buf = bytes::BytesMut::from(&b"prefix"[..]);
        let mut append = |st: &mut ConnState, limit| conn.recv_buf(st, 3, &mut buf, limit);
        conn.on_stream(&mut st, 3, 1024, vec![2; 1024], true)
            .unwrap();
        assert!(matches!(append(&mut st, 1025), RecvOutcome::WouldBlock));
        assert_eq!(st.total_read, 0);
        conn.on_stream(&mut st, 3, 0, vec![1; 1024], false).unwrap();
        assert!(matches!(append(&mut st, 1025), RecvOutcome::Data(1025)));
        assert_eq!(st.total_read, 1025);
        let mut next = [0; 7];
        assert!(matches!(
            conn.recv_into(&mut st, 3, &mut next),
            RecvOutcome::Data(7)
        ));
        assert_eq!(next, [2; 7]);
        assert!(matches!(append(&mut st, 4096), RecvOutcome::Data(1016)));
        assert!(matches!(append(&mut st, 4096), RecvOutcome::Eof));
        assert_eq!(st.total_read, 2048);
        assert_eq!(&buf[..6], b"prefix");
        assert_eq!(&buf[6..1030], &[1; 1024]);
        assert_eq!(&buf[1030..], &[2; 1017]);
    }

    #[test]
    fn nonblocking_append_keeps_idle_storage_empty_and_respects_reset() {
        use crate::protocol::quic::QuicRecvStream;
        let conn = prepared(false);
        conn.on_stream(&mut conn.lock(), 3, 2, b"cd".to_vec(), false)
            .unwrap();
        let mut recv = QuicRecvStream::new(conn.clone(), 3);
        let mut dst = Vec::<u8>::new();
        assert_eq!(recv.try_read_buf(&mut dst, 1024).unwrap(), None);
        assert_eq!(dst.capacity(), 0);
        conn.on_stream(&mut conn.lock(), 3, 0, b"ab".to_vec(), false)
            .unwrap();
        assert_eq!(
            recv.try_read_buf(&mut dst, 0).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            recv.try_read(&mut []).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(conn.lock().total_read, 0);
        assert_eq!(recv.try_read_buf(&mut dst, 1).unwrap(), Some(1));
        assert_eq!(dst, b"a");
        conn.process_frame(
            &mut conn.lock(),
            PnSpace::Application,
            0,
            Frame::ResetStream {
                stream_id: 3,
                app_error_code: 11,
                final_size: 4,
            },
        )
        .unwrap();
        assert!(recv.try_read_buf(&mut dst, 1024).is_err());
        assert_eq!(dst, b"a");
        assert_eq!(conn.lock().total_read, 4);
    }

    #[test]
    fn stream_wakes_readers_on_new_readable_data_and_fin() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let input = st.streams_notify.clone();
        conn.on_stream(&mut st, 3, 2, b"cd".to_vec(), false)
            .unwrap();
        let reader = conn.stream_recv_notify(&st, 3);
        let check = |expected| {
            assert_eq!(input.notified(), expected);
            assert_eq!(reader.notified(), expected);
        };
        check(false);
        assert_eq!(conn.accept_uni_ready(&mut st), None);
        conn.on_stream(&mut st, 3, 0, b"ab".to_vec(), false)
            .unwrap();
        check(true);
        assert_eq!(conn.accept_uni_ready(&mut st), Some(3));
        conn.on_stream(&mut st, 3, 4, b"ef".to_vec(), false)
            .unwrap();
        check(false);
        let mut buf = [0; 6];
        assert!(matches!(
            conn.recv_into(&mut st, 3, &mut buf),
            RecvOutcome::Data(6)
        ));
        assert_eq!(&buf, b"abcdef");
        conn.on_stream(&mut st, 3, 4, b"ef".to_vec(), false)
            .unwrap();
        check(false);
        conn.on_stream(&mut st, 3, 6, vec![], true).unwrap();
        check(true);
        assert!(matches!(
            conn.recv_into(&mut st, 3, &mut buf),
            RecvOutcome::Eof
        ));

        // An out-of-order FIN wakes accept, then filling the hole wakes read.
        input.notified();
        conn.on_stream(&mut st, 7, 1, b"b".to_vec(), true).unwrap();
        assert!(input.notified());
        assert_eq!(conn.accept_uni_ready(&mut st), Some(7));
        assert!(matches!(
            conn.recv_into(&mut st, 7, &mut buf),
            RecvOutcome::WouldBlock
        ));
        let reader = conn.stream_recv_notify(&st, 7);
        assert!(reader.notified());
        conn.on_stream(&mut st, 7, 0, b"a".to_vec(), false).unwrap();
        assert!(reader.notified() && input.notified());
        assert!(matches!(
            conn.recv_into(&mut st, 7, &mut buf),
            RecvOutcome::Data(2)
        ));
        assert_eq!(&buf[..2], b"ab");
    }

    #[test]
    fn stream_credit_returns_once_after_out_of_order_consumption() {
        let conn = prepared(false);
        let mut st = conn.lock();
        assert!(conn.on_stream(&mut st, 11, 0, vec![0], true).is_err());
        assert!(conn.on_stream(&mut st, 2, 0, vec![], true).is_err());
        for id in [7, 3] {
            conn.on_stream(&mut st, id, 4, b"ef".to_vec(), true)
                .unwrap();
            conn.on_stream(&mut st, id, 2, b"cd".to_vec(), false)
                .unwrap();
            conn.on_stream(&mut st, id, 0, b"abc".to_vec(), false)
                .unwrap();
            assert_eq!(conn.accept_uni_ready(&mut st), Some(id));
            assert_eq!(conn.accept_uni_ready(&mut st), None);
            let mut data = [0; 8];
            assert!(matches!(
                conn.recv_into(&mut st, id, &mut data),
                RecvOutcome::Data(6)
            ));
            assert_eq!(&data[..6], b"abcdef");
            assert!(matches!(
                conn.recv_into(&mut st, id, &mut data),
                RecvOutcome::Eof
            ));
            conn.on_stream(&mut st, id, 0, b"abcdef".to_vec(), true)
                .unwrap();
            assert_eq!(conn.accept_uni_ready(&mut st), None);
        }
        assert_eq!((st.total_recv, st.total_read), (12, 12));
        assert_eq!(st.uni_limit(), 4);
        let mut frames = Vec::new();
        let mut eliciting = false;
        conn.collect_stream_frames(&mut st, &mut frames, 1200, &mut eliciting);
        assert!(matches!(
            &frames[..],
            [TxFrame::Other(Frame::MaxStreams {
                unidirectional: true,
                max: 4
            })]
        ));
        assert!(eliciting);
        assert!(st.streams.is_empty());
    }

    #[test]
    fn resets_account_for_gaps_once_and_leave_the_other_half_writable() {
        let conn = prepared(false);
        let mut st = conn.lock();
        st.peer_bidi_limit = 1;
        let id = conn.open_bi(&mut st).unwrap();
        st.config.initial_max_data = 16;
        st.max_data_advertised = 16;
        conn.on_stream(&mut st, id, 0, vec![1; 4], false).unwrap();
        conn.on_stream(&mut st, id, 8, vec![2; 2], false).unwrap();
        assert!(matches!(
            conn.recv_into(&mut st, id, &mut [0; 2]),
            RecvOutcome::Data(2)
        ));
        let reset = |st: &mut ConnState, stream_id, final_size| {
            conn.process_frame(
                st,
                PnSpace::Application,
                0,
                Frame::ResetStream {
                    stream_id,
                    app_error_code: 11,
                    final_size,
                },
            )
        };
        assert!(reset(&mut st, id, 9).is_err());
        assert!(reset(&mut st, id, 17).is_err());
        assert!(reset(&mut st, 2, 0).is_err());
        assert!(reset(&mut st, 4, 0).is_err());
        assert_eq!((st.total_recv, st.total_read), (10, 2));
        reset(&mut st, id, 12).unwrap();
        reset(&mut st, id, 12).unwrap();
        assert!(reset(&mut st, id, 13).is_err());
        conn.on_stream(&mut st, id, 4, vec![0; 4], false).unwrap();
        assert!(conn.on_stream(&mut st, id, 12, vec![1], false).is_err());
        assert_eq!(
            (st.total_recv, st.total_read, st.max_data_advertised),
            (12, 12, 28)
        );
        assert!(matches!(
            conn.recv_into(&mut st, id, &mut [0]),
            RecvOutcome::Reset(11)
        ));
        assert_eq!(conn.send_data(&mut st, id, b"ok").unwrap(), 2);
        reset(&mut st, 3, 3).unwrap();
        assert_eq!(conn.accept_uni_ready(&mut st), Some(3));
        assert!(matches!(
            conn.recv_into(&mut st, 3, &mut [0]),
            RecvOutcome::Reset(11)
        ));
        drop(st);
        conn.drop_recv(3);
        let mut st = conn.lock();
        reset(&mut st, 3, 3).unwrap();
        assert_eq!((st.total_recv, st.total_read, st.uni_limit()), (15, 15, 3));
    }

    fn collect(conn: &QuicConn, st: &mut ConnState) -> Vec<TxFrame> {
        let mut frames = vec![];
        let mut eliciting = false;
        conn.collect_stream_frames(st, &mut frames, 1200, &mut eliciting);
        assert_eq!(eliciting, !frames.is_empty());
        frames
    }

    #[test]
    fn stop_sending_retransmits_a_reset_with_the_actual_sent_offset() {
        let conn = prepared(false);
        let mut st = conn.lock();
        st.peer_bidi_limit = 1;
        st.peer_max_stream_data_bidi = 8;
        st.peer_max_data = 3;
        let id = conn.open_bi(&mut st).unwrap();
        conn.send_data(&mut st, id, b"abcdefgh").unwrap();
        let sent = collect(&conn, &mut st).pop().unwrap();
        let space = PnSpace::Application;
        let stop = |st: &mut ConnState, stream_id| {
            conn.process_frame(
                st,
                space,
                0,
                Frame::StopSending {
                    stream_id,
                    app_error_code: 9,
                },
            )
        };
        assert!(stop(&mut st, 3).is_err());
        assert!(stop(&mut st, 2).is_err());
        stop(&mut st, id).unwrap();
        stop(&mut st, id).unwrap();
        conn.on_acked_frame(&mut st, space, sent);
        assert!(st.streams[&id].send_buf.is_empty());
        assert!(matches!(
            conn.send_data(&mut st, id, b"x"),
            Err(QuicError::StreamReset { error_code: 9 })
        ));
        assert!(conn.send_buffered(&st, id).is_err());
        assert!(conn.fin_stream(&mut st, id).is_err());
        conn.on_stream(&mut st, id, 0, b"ok".to_vec(), true)
            .unwrap();
        assert!(matches!(
            conn.recv_into(&mut st, id, &mut [0; 2]),
            RecvOutcome::Data(2)
        ));
        let reset = collect(&conn, &mut st).pop().unwrap();
        conn.on_lost_frame(&mut st, space, reset);
        let reset = collect(&conn, &mut st).pop().unwrap();
        assert!(matches!(
            reset,
            TxFrame::Other(Frame::ResetStream {
                final_size: 3,
                app_error_code: 9,
                ..
            })
        ));
        conn.on_acked_frame(&mut st, space, reset);
        assert_eq!(st.total_sent, 3);
        drop(st);
        conn.drop_recv(id);
        conn.drop_send(id);
        assert!(conn.lock().streams.is_empty());
    }

    #[test]
    fn stream_probes_read_the_unacked_suffix_across_ring_wrap_and_preserve_fin() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let mut stream = StreamState::new(64, 64);
        stream.send_buf = VecDeque::with_capacity(8);
        stream.send_buf.extend(b"abcdef");
        stream.write_pos = 6;
        stream.sent_high = 6;
        assert_eq!(stream.acknowledge(0, 4), 4);
        stream.send_buf.extend(b"ghijkl");
        stream.write_pos = 12;
        stream.sent_high = 12;
        assert!(!stream.send_buf.as_slices().1.is_empty());
        st.streams.insert(0, stream);
        let sent = TxFrame::Stream {
            stream_id: 0,
            start: 4,
            end: 12,
            fin: true,
        };
        for (acked, expected) in [(4, &b"efghijkl"[..]), (7, b"hijkl"), (9, b"jkl"), (12, b"")] {
            st.streams.get_mut(&0).unwrap().acknowledge(0, acked);
            let probe = sent.probe(&st).unwrap();
            let mut wire = Vec::new();
            probe.encode(&st, &mut wire).unwrap();
            let (decoded, used) = Frame::decode(&wire).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(
                decoded,
                Frame::Stream {
                    stream_id: 0,
                    offset: Some(acked),
                    length: Some(12 - acked),
                    data: expected.to_vec(),
                    fin: true,
                }
            );
        }
        assert!(sent.encode(&st, &mut Vec::new()).is_err());
        st.streams.get_mut(&0).unwrap().fin_acked = true;
        assert!(sent.probe(&st).is_none());
        st.streams.clear();
        assert!(sent.probe(&st).is_none());
    }

    #[test]
    fn timeout_probes_skip_disjoint_acks_and_keep_the_original_final_size() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let mut stream = StreamState::new(64, 64);
        stream.send_buf.extend(b"0123456789abcdef");
        stream.write_pos = 16;
        stream.sent_high = 16;
        stream.acknowledge(2, 6);
        stream.acknowledge(10, 13);
        st.streams.insert(0, stream);
        let frame = |start, end, fin| TxFrame::Stream {
            stream_id: 0,
            start,
            end,
            fin,
        };
        let sent = frame(3, 16, true);
        assert_eq!(sent.probe(&st), Some(frame(6, 10, false)));
        st.streams.get_mut(&0).unwrap().acknowledge(6, 10);
        assert_eq!(sent.probe(&st), Some(frame(13, 16, true)));
        st.streams.get_mut(&0).unwrap().acknowledge(13, 16);
        assert_eq!(sent.probe(&st), Some(frame(16, 16, true)));
        assert_eq!(frame(0, 16, false).probe(&st), Some(frame(0, 2, false)));
    }

    #[test]
    fn loss_requeues_only_unacknowledged_bytes_and_late_acks_cancel_them() {
        let mut s = StreamState::new(16, 16);
        s.send_buf.extend(b"0123456789abcdef");
        s.write_pos = 16;
        s.sent_high = 16;
        s.acknowledge(5, 7);
        s.acknowledge(7, 10);
        assert_eq!(s.acked_ranges.0.len(), 1);
        assert!(!s.mark_lost(6, 9));
        assert!(s.mark_lost(3, 13));
        assert!(s.mark_lost(10, 14));
        assert_eq!(s.lost.0, BTreeMap::from([(3, 5), (10, 14)]));
        s.acknowledge(11, 13);
        assert_eq!(s.lost.0, BTreeMap::from([(3, 5), (10, 11), (13, 14)]));
        assert_eq!(s.acknowledge(0, 14), 14);
        assert!(!s.has_send_data());
        assert!(!s.mark_lost(0, 14));
    }

    #[test]
    fn upload_limit_shares_credit_and_exempts_retransmission() {
        let conn = prepared(false);
        let mut st = conn.lock();
        let now = Instant::now();
        st.upload = UploadLimit::new(1, now);
        st.peer_uni_limit = 2;
        st.peer_max_stream_data_uni = 65536;
        st.peer_max_data = 65536;
        for _ in 0..2 {
            let id = conn.open_uni(&mut st).unwrap();
            conn.send_data(&mut st, id, &[9; 4096]).unwrap();
        }
        let first = collect(&conn, &mut st).pop().unwrap();
        while !collect(&conn, &mut st).is_empty() {}
        assert_eq!(st.total_sent, 2500);
        conn.on_lost_frame(&mut st, PnSpace::Application, first.clone());
        assert_eq!(collect(&conn, &mut st), vec![first]);
        assert!(collect(&conn, &mut st).is_empty());
        assert_eq!(st.total_sent, 2500);
        let rate = st.upload.as_mut().unwrap();
        rate.refill(now + Duration::from_micros(4));
        assert_eq!(rate.available, 0);
        rate.refill(now + Duration::from_micros(8));
        assert_eq!(rate.available, 1);
        rate.refill(now + Duration::from_millis(4));
        assert_eq!(rate.available, 500);
        st.datagram_tx.push_back(vec![0; 600]);
        assert!(collect(&conn, &mut st).is_empty());
        assert_eq!(st.total_sent, 2500);
        st.datagram_tx.clear();
        while !collect(&conn, &mut st).is_empty() {}
        assert_eq!(st.total_sent, 3000);
        let rate = st.upload.as_mut().unwrap();
        rate.refill(now + Duration::from_secs(86400));
        assert_eq!(rate.available, 2500);
        assert!(UploadLimit::new(0, now).is_none());
    }

    #[test]
    fn peer_done_reading_before_ack_keeps_complete_responses_readable() {
        let conn = prepared(false);
        let mut st = conn.lock();
        st.peer_bidi_limit = 3;
        st.peer_max_stream_data_bidi = 16;
        st.peer_max_data = 48;
        let space = PnSpace::Application;
        for (finish, lost) in [(false, false), (true, false), (true, true)] {
            let id = conn.open_bi(&mut st).unwrap();
            conn.send_data(&mut st, id, b"request").unwrap();
            if finish {
                conn.fin_stream(&mut st, id).unwrap();
            }
            let packet = collect(&conn, &mut st).pop().unwrap();
            conn.process_frame(
                &mut st,
                space,
                0,
                Frame::StopSending {
                    stream_id: id,
                    app_error_code: 0,
                },
            )
            .unwrap();
            if lost {
                conn.on_lost_frame(&mut st, space, packet);
            } else {
                if !finish {
                    assert_eq!(conn.send_buffered(&st, id).unwrap(), 0);
                }
                conn.on_acked_frame(&mut st, space, packet);
            }
            assert!(conn.send_data(&mut st, id, b"x").is_err());
            assert_eq!(collect(&conn, &mut st).len(), usize::from(!finish || lost));
            conn.on_stream(&mut st, id, 0, b"response".to_vec(), true)
                .unwrap();
            let mut buf = [0; 8];
            assert!(matches!(
                conn.recv_into(&mut st, id, &mut buf),
                RecvOutcome::Data(8)
            ));
            assert_eq!(&buf, b"response");
        }
    }

    #[test]
    fn abandoned_reads_release_credit_on_late_data_and_final_size() {
        use crate::protocol::quic::QuicRecvStream;
        let conn = prepared(false);
        let mut st = conn.lock();
        conn.on_stream(&mut st, 3, 0, vec![7; 16], false).unwrap();
        assert_eq!(conn.accept_uni_ready(&mut st), Some(3));
        drop(st);
        drop(QuicRecvStream::new(conn.clone(), 3));
        let mut st = conn.lock();
        assert_eq!(st.total_read, 16);
        let stop = collect(&conn, &mut st).pop().unwrap();
        assert!(matches!(
            stop,
            TxFrame::Other(Frame::StopSending { stream_id: 3, .. })
        ));
        conn.on_lost_frame(&mut st, PnSpace::Application, stop);
        assert_eq!(collect(&conn, &mut st).len(), 1);
        for offset in [64, 64, 32] {
            conn.on_stream(&mut st, 3, offset, vec![6; 8], false)
                .unwrap();
        }
        assert_eq!((st.total_read, st.total_recv), (72, 72));
        assert!(st.streams[&3].receive.is_released());
        conn.on_stream(&mut st, 3, 80, vec![], true).unwrap();
        assert_eq!((st.total_read, st.total_recv, st.uni_limit()), (80, 80, 3));
        assert!(st.streams.is_empty());
    }

    #[test]
    fn repeated_partial_responses_release_stream_state_without_a_table_sweep() {
        use crate::protocol::quic::{QuicRecvStream, QuicSendStream, QuicStreamPair};
        use std::io::{Read, Write};
        let conn = prepared(false);
        let mut st = conn.lock();
        st.peer_bidi_limit = 2048;
        st.peer_max_stream_data_bidi = 16;
        st.peer_max_data = 65536;
        for _ in 0..2048 {
            let id = conn.open_bi(&mut st).unwrap();
            conn.on_stream(&mut st, id, 0, vec![1; 128], true).unwrap();
            drop(st);
            let mut stream = QuicStreamPair::new(
                QuicSendStream::new(conn.clone(), id),
                QuicRecvStream::new(conn.clone(), id),
            );
            stream.write_all(b"request").unwrap();
            stream.read_exact(&mut [0; 1]).unwrap();
            drop(stream);
            st = conn.lock();
            let frames = collect(&conn, &mut st);
            assert!(matches!(
                frames.as_slice(),
                [TxFrame::Stream { fin: true, .. }]
            ));
            for frame in frames {
                conn.on_acked_frame(&mut st, PnSpace::Application, frame);
            }
            assert!(st.streams.is_empty());
            assert_eq!(st.total_recv, st.total_read);
        }
    }

    #[test]
    fn out_of_order_handshake_data_and_stream_acks_release_contiguous_bytes() {
        let mut space = Space::new();
        space.receive_crypto(4, b"ef".to_vec()).unwrap();
        space.receive_crypto(2, b"cd".to_vec()).unwrap();
        space.receive_crypto(0, b"abc".to_vec()).unwrap();
        assert_eq!(space.crypto_recv, b"abcdef");
        assert!(space.receive_crypto(u64::MAX, vec![1]).is_err());
        let mut stream = StreamState::new(8, 8);
        stream.send_buf.extend(b"abcdefgh");
        stream.write_pos = 8;
        assert_eq!(stream.acknowledge(4, 8), 0);
        assert_eq!(stream.acknowledge(0, 2), 2);
        assert_eq!(stream.acknowledge(0, 5), 6);
        assert_eq!(stream.acknowledge(1, 6), 0);
        assert!(stream.send_buf.is_empty());
        let acked = BTreeSet::from([0, 1, 4, 7, 8, 9]);
        let ranges = ack::encode(&acked);
        assert_eq!(ranges, [(0, 2), (1, 0), (1, 1)]);
        assert_eq!(ack::intervals(9, ranges).unwrap(), [(7, 9), (4, 4), (0, 1)]);
        assert!(ack::intervals(0, vec![(0, 0), (0, 0)]).is_none());
    }
}
