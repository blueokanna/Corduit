//! TCP connection management

use super::receive::Reassembly;
use super::send::{Segment, SendQueue};
use super::stats::StackStats;
use crate::netstack::solidtcp::error::Result;
use crate::netstack::solidtcp::nat::NatKey;
use crate::netstack::solidtcp::packet::{DEFAULT_MSS_V4, DEFAULT_MSS_V6, TcpInfo};
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::io::{self, IoSlice, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Waker;
use std::time::{Duration, Instant};
use tracing::{info, trace};

/// The largest receive window a TCP header can carry.
///
/// No window scaling is negotiated, so a value above this would be silently
/// truncated on the wire: the window we compute and the window the peer acts
/// on would disagree, and nothing would report the difference.
pub const MAX_RECV_WINDOW: u16 = 65535;
const MAX_PROXY_CHUNKS: usize = 128;

#[derive(Default)]
struct ProxyQueue {
    bytes: AtomicUsize,
    chunks: AtomicUsize,
    alive: AtomicBool,
}

impl ProxyQueue {
    fn submit(&self, tx: &mpsc::Sender<Vec<u8>>, data: Vec<u8>) -> bool {
        let len = data.len();
        self.bytes.fetch_add(len, Ordering::Relaxed);
        self.chunks.fetch_add(1, Ordering::Relaxed);
        if tx.send(data).is_err() {
            self.bytes.fetch_sub(len, Ordering::Relaxed);
            self.chunks.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

/// What the proxy writer owns on a connection's behalf.
///
/// Two things have to travel with the writer thread, and both are about the
/// same hazard: this stack acknowledges a segment when it arrives, not when the
/// proxy has taken it.
///
/// * the in-flight counter, released as the writer drains it, so the receive
///   window reflects what is still queued rather than what is acknowledged;
/// * the liveness flag, cleared on the way out of every path — including an
///   early `break` — because "the channel is closed" is only discoverable by
///   trying to send, and by then the bytes are already acknowledged.
///
/// The release is in `Drop` for that reason: a writer that stops early has to
/// hand its bytes back to the window, or the connection would sit at a window
/// of zero for the rest of its life.
pub struct ProxyWriter {
    queue: Arc<ProxyQueue>,
    held: usize,
}

impl ProxyWriter {
    /// Register one dequeued chunk until its bytes have been written.
    pub fn take(&mut self, bytes: usize) {
        self.take_batch(bytes, 1);
    }

    /// Register `chunks` dequeued messages containing `bytes` bytes in total.
    pub fn take_batch(&mut self, bytes: usize, chunks: usize) {
        let available = self
            .queue
            .bytes
            .load(Ordering::Relaxed)
            .saturating_sub(self.held);
        if bytes == 0
            || bytes > available
            || chunks == 0
            || chunks > self.queue.chunks.load(Ordering::Relaxed)
        {
            return;
        }
        self.queue.chunks.fetch_sub(chunks, Ordering::Relaxed);
        self.held += bytes;
    }

    /// The bytes taken so far have been written; they no longer occupy the
    /// window.
    pub fn written(&mut self) {
        self.release_held();
    }

    /// Bytes currently taken but not written.
    pub fn held(&self) -> usize {
        self.held
    }

    fn release_held(&mut self) {
        if self.held > 0 {
            self.queue.bytes.fetch_sub(self.held, Ordering::Relaxed);
            self.held = 0;
        }
    }
}

impl Drop for ProxyWriter {
    fn drop(&mut self) {
        self.release_held();
        self.queue.alive.store(false, Ordering::Release);
    }
}

/// TCP state (RFC 793)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl std::fmt::Display for TcpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// TCP action to take after processing a segment
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpAction {
    None,
    SendAck,
    SendFin,
    SendFinAck,
    SendRst,
    SendData(Vec<u8>),
    Established,
    Close,
}

/// TCP configuration
#[derive(Debug, Clone)]
pub struct TcpConfig {
    pub recv_window: u16,
    pub mss: u16,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub time_wait: Duration,
    pub websocket_timeout: Duration,
    pub max_recv_buffer: usize,
    pub max_send_buffer: usize,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            recv_window: 65535,
            mss: 1360,
            idle_timeout: Duration::from_secs(90),
            connect_timeout: Duration::from_secs(30),
            time_wait: Duration::from_secs(10),
            websocket_timeout: Duration::from_secs(90),
            max_recv_buffer: 128 * 1024,
            max_send_buffer: 80 * 1024,
        }
    }
}

enum Reader {
    Thread(std::thread::Thread),
    Relay(Waker),
}

/// TCP connection
pub struct TcpConnection {
    pub key: NatKey,
    state: TcpState,
    snd_nxt: u32,
    snd_una: u32,
    rcv_nxt: u32,
    mss: u16,
    config: Arc<TcpConfig>,
    reader: Option<Reader>,
    sender: SendQueue,
    last_active: Instant,
    bytes_tx: u64,
    bytes_rx: u64,
    pub domain: Option<String>,
    proxy_tx: Option<mpsc::Sender<Vec<u8>>>,
    proxy_socket: Option<std::net::TcpStream>,
    fin_recv: bool,
    pending_data: VecDeque<u8>,
    reassembly: Reassembly,
    is_websocket: bool,
    upgrade_prefix: [u8; 2],
    /// Last advertised window. A transition from zero needs an explicit ACK.
    recv_window: u32,
    /// Accounting for embedders that supply a channel through `set_proxy_tx`.
    /// Native socket relays consume the ring directly.
    proxy: Option<Arc<ProxyQueue>>,
    /// Set when a send to the writer's channel fails. Redundant with
    /// `proxy.alive` except for the instant between the channel being dropped
    /// and the writer's guard running, which is exactly the window in which a
    /// segment would otherwise be accepted and thrown away.
    proxy_dead: bool,
}

impl TcpConnection {
    pub fn new_passive(
        key: NatKey,
        their_seq: u32,
        their_mss: Option<u16>,
        domain: Option<String>,
        config: TcpConfig,
    ) -> Self {
        Self::with_config(key, their_seq, their_mss, domain, Arc::new(config))
    }

    fn with_config(
        key: NatKey,
        their_seq: u32,
        their_mss: Option<u16>,
        domain: Option<String>,
        config: Arc<TcpConfig>,
    ) -> Self {
        let mut iss = [0u8; 4];
        getrandom::fill(&mut iss).expect("OS RNG unavailable");
        let iss = u32::from_le_bytes(iss);
        let fallback_mss = match key.dst.ip() {
            IpAddr::V4(_) => DEFAULT_MSS_V4,
            IpAddr::V6(_) => DEFAULT_MSS_V6,
        };
        let mss = their_mss
            .unwrap_or(fallback_mss)
            .min(config.mss)
            .min(fallback_mss)
            .max(1);
        let window = usize::from(config.recv_window).min(config.max_recv_buffer) as u32;

        Self {
            key,
            state: TcpState::SynReceived,
            snd_nxt: iss.wrapping_add(1),
            snd_una: iss,
            rcv_nxt: their_seq.wrapping_add(1),
            mss,
            sender: SendQueue::new(iss.wrapping_add(1), config.max_send_buffer),
            reader: None,
            config,
            last_active: Instant::now(),
            bytes_tx: 0,
            bytes_rx: 0,
            domain,
            proxy_tx: None,
            proxy_socket: None,
            fin_recv: false,
            pending_data: VecDeque::new(),
            reassembly: Reassembly::default(),
            is_websocket: false,
            upgrade_prefix: [0; 2],
            recv_window: window,
            proxy: None,
            proxy_dead: false,
        }
    }

    /// Own a shutdown handle independently of relay threads. Removing a flow
    /// must interrupt blocked socket reads, not just remove the table entry.
    pub fn set_proxy_socket(&mut self, socket: std::net::TcpStream) -> bool {
        if self.is_closed() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
            return false;
        }
        self.proxy_socket = Some(socket);
        true
    }

    pub fn abort(&mut self) {
        self.state = TcpState::Closed;
        if let Some(socket) = self.proxy_socket.take() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        self.proxy_tx.take();
        if let Some(proxy) = &self.proxy {
            proxy.alive.store(false, Ordering::Release);
        }
        self.sender.clear();
        self.wake_reader();
        self.reader = None;
        self.pending_data = VecDeque::new();
        self.reassembly = Reassembly::default();
    }

    pub fn set_websocket(&mut self, is_ws: bool) {
        self.is_websocket = is_ws;
        if is_ws {
            info!("Connection marked as WebSocket: {:?}", self.key);
        }
    }

    pub fn is_websocket(&self) -> bool {
        self.is_websocket
    }
    pub fn recv_window(&self) -> u32 {
        self.recv_window
    }

    /// Everything accepted from the peer that the proxy has not written yet.
    ///
    /// This is the queue the receive window exists to bound: bytes that have
    /// been acknowledged but not consumed. The reassembly buffers count, and
    /// so does what the proxy writer has taken but not written — leaving that
    /// out is what let a slow proxy grow the queue without limit.
    pub fn queued_bytes(&self) -> usize {
        self.ordered_bytes().saturating_add(self.reassembly.bytes())
    }

    fn ordered_bytes(&self) -> usize {
        self.pending_data.len().saturating_add(
            self.proxy
                .as_ref()
                .map_or(0, |p| p.bytes.load(Ordering::Relaxed)),
        )
    }

    /// Whether the flow can still carry anything.
    ///
    /// A connection with no proxy yet is *not* gone: its bytes are buffered
    /// until the SOCKS5 handshake finishes. A connection whose writer has
    /// exited is, and so is one whose channel rejected a send.
    fn proxy_is_gone(&self) -> bool {
        self.proxy_dead || (self.proxy_tx.is_some() && !self.writer_alive())
    }

    fn writer_alive(&self) -> bool {
        self.proxy
            .as_ref()
            .is_some_and(|p| p.alive.load(Ordering::Acquire))
    }

    fn chunks_full(&self) -> bool {
        self.proxy
            .as_ref()
            .is_some_and(|p| p.chunks.load(Ordering::Relaxed) >= MAX_PROXY_CHUNKS)
    }

    /// Bound the right edge, including holes. Reassembled bytes already lie
    /// inside this span and must not be charged again when the gap arrives.
    fn receive_span(&self) -> usize {
        if self.chunks_full() || self.proxy_is_gone() {
            return 0;
        }
        self.config
            .max_recv_buffer
            .saturating_sub(self.ordered_bytes())
            .min(usize::from(self.config.recv_window))
    }

    /// The segment size to round windows to, never zero.
    fn segment_size(&self) -> usize {
        usize::from(self.mss)
            .min(self.config.max_recv_buffer)
            .min(usize::from(self.config.recv_window))
            .max(1)
    }

    fn update_recv_window(&mut self) {
        let available = if self.chunks_full() {
            0
        } else {
            self.config
                .max_recv_buffer
                .saturating_sub(self.queued_bytes())
        };
        let limit = usize::from(self.config.recv_window);
        let segment = self.segment_size();
        // Most active flows have room for the entire unscaled window.
        self.recv_window = if available >= limit + segment - 1 {
            limit
        } else if available < segment && self.reassembly.bytes() > 0 {
            // A sub-MSS hole may be the only way to release the buffered suffix.
            available
        } else {
            (available / segment * segment).min(limit)
        } as u32;
    }

    /// Recompute the window and report whether the peer has to be told.
    ///
    /// True only for the transition from "closed" to "open": a peer that ran
    /// out of window has no other way to learn that it may resume, since the
    /// segment that would carry our ACK is the one it is waiting to send.
    fn window_update_due(&mut self) -> bool {
        let was_closed = self.recv_window == 0;
        self.update_recv_window();
        was_closed && self.recv_window != 0
    }

    pub(super) fn reopen_window(&mut self) -> Option<Result<Vec<u8>>> {
        use super::packet::{TcpFlags, build_tcp};
        if self.recv_window != 0
            || !matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            )
            || !self.window_update_due()
        {
            return None;
        }
        Some(build_tcp(
            self.key.dst.ip(),
            self.key.src.ip(),
            self.key.dst.port(),
            self.key.src.port(),
            self.snd_nxt,
            self.rcv_nxt,
            TcpFlags::ack_only(),
            self.recv_window as u16,
            &[],
            None,
        ))
    }

    pub fn state(&self) -> TcpState {
        self.state
    }
    pub fn is_established(&self) -> bool {
        self.state == TcpState::Established
    }
    pub fn is_closed(&self) -> bool {
        matches!(self.state, TcpState::Closed | TcpState::TimeWait)
    }

    /// In-order bytes still owned by the flow, and whether the peer sent FIN.
    pub(super) fn pending_client_data(&mut self) -> (&[u8], bool) {
        (self.pending_data.make_contiguous(), self.fin_recv)
    }

    pub(super) fn consume_upload(&mut self, n: usize) {
        self.pending_data.drain(..n);
    }

    pub(super) fn attach_relay(&mut self, waker: Waker) {
        self.proxy_socket = None;
        self.reader = Some(Reader::Relay(waker));
    }

    pub(super) fn upload_ready(&self) -> bool {
        !self.pending_data.is_empty()
    }

    pub(super) fn upload_finished(&self) -> bool {
        self.fin_recv && self.pending_data.is_empty()
    }

    pub(super) fn write_upload(&mut self, socket: &mut impl Write) -> io::Result<usize> {
        const LIMIT: usize = 16 * 1024;
        let (front, back) = self.pending_data.as_slices();
        let front = &front[..front.len().min(LIMIT)];
        let back = &back[..back.len().min(LIMIT - front.len())];
        let n = if back.is_empty() {
            socket.write(front)?
        } else {
            socket.write_vectored(&[IoSlice::new(front), IoSlice::new(back)])?
        };
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.consume_upload(n);
        Ok(n)
    }

    fn has_idle_storage(&self) -> bool {
        (self.pending_data.is_empty() && self.pending_data.capacity() != 0)
            || self.sender.has_idle_storage()
            || self.reassembly.has_idle_storage()
    }

    fn release_idle_storage(&mut self) {
        if self.pending_data.is_empty() {
            self.pending_data = VecDeque::new();
        }
        self.sender.release_idle_storage();
        self.reassembly.release_idle_storage();
    }

    /// Attach the proxy writer's channel, flushing anything buffered while it
    /// was being set up.
    ///
    /// Returns the handle the writer owns: it releases the in-flight counter as
    /// it drains, and clears the liveness flag when it exits, so the receive
    /// window reflects what is still queued rather than what is acknowledged.
    pub fn set_proxy_tx(&mut self, tx: mpsc::Sender<Vec<u8>>) -> ProxyWriter {
        self.proxy_tx = (!self.fin_recv).then(|| tx.clone());
        let queue = Arc::<ProxyQueue>::default();
        queue.alive.store(true, Ordering::Release);
        self.proxy_dead = !self.pending_data.is_empty()
            && !queue.submit(&tx, std::mem::take(&mut self.pending_data).into());
        self.proxy = Some(Arc::clone(&queue));
        ProxyWriter { queue, held: 0 }
    }

    pub fn snd_nxt(&self) -> u32 {
        self.snd_nxt
    }
    pub fn rcv_nxt(&self) -> u32 {
        self.rcv_nxt
    }
    pub fn mss(&self) -> u16 {
        self.mss
    }

    pub fn advance_snd_nxt(&mut self, len: u32) {
        self.snd_nxt = self.snd_nxt.wrapping_add(len);
        self.bytes_tx += len as u64;
    }

    pub fn process(&mut self, seg: &TcpInfo, payload: &[u8]) -> Result<TcpAction> {
        self.last_active = Instant::now();
        if seg.flags.rst {
            info!("TCP RST: {:?}", self.key);
            self.state = TcpState::Closed;
            return Ok(TcpAction::Close);
        }
        let previous = self.state;
        let had_upload = self.upload_ready();
        let action = match self.state {
            TcpState::SynReceived => self.on_syn_recv(seg, payload),
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 => {
                self.on_stream(seg, payload)
            }
            TcpState::CloseWait => self.on_close_wait(seg),
            TcpState::Closing => self.on_closing(seg),
            TcpState::LastAck => self.on_last_ack(seg),
            TcpState::TimeWait => self.on_time_wait(seg),
            _ => Ok(TcpAction::None),
        };
        let resume = seg.flags.ack
            && self.sender.on_ack(
                seg.seq,
                seg.ack,
                seg.window,
                payload.is_empty() && !seg.flags.syn && !seg.flags.fin && seg.seq == self.rcv_nxt,
                self.last_active,
            );
        // A nonempty relay upload already has a wakeup or a write interest.
        // DNS and sniffing readers may be waiting for the rest of a prefix.
        if self.state != previous
            || (!had_upload && self.upload_ready())
            || resume
            || matches!(self.reader, Some(Reader::Thread(_)))
        {
            self.wake_reader();
        }
        action
    }

    fn on_syn_recv(&mut self, seg: &TcpInfo, payload: &[u8]) -> Result<TcpAction> {
        if seg.flags.ack && self.valid_ack(seg.ack) {
            self.snd_una = seg.ack;
            self.state = TcpState::Established;
            tracing::debug!("TCP ESTABLISHED: {:?}", self.key);
            if !payload.is_empty() || seg.flags.fin {
                return self.on_stream(seg, payload);
            }
            return Ok(TcpAction::Established);
        }
        Ok(TcpAction::None)
    }

    fn on_stream(&mut self, seg: &TcpInfo, payload: &[u8]) -> Result<TcpAction> {
        if seg.flags.ack {
            self.process_ack(seg.ack);
            if self.state == TcpState::FinWait1 && self.sender.fin_sent() && seg.ack == self.snd_nxt
            {
                self.state = TcpState::FinWait2;
            }
        }
        if seg.flags.fin {
            let fin = seg.seq.wrapping_add(payload.len() as u32);
            self.reassembly
                .remember_fin(self.rcv_nxt, fin, self.receive_span());
        }
        if !payload.is_empty() && self.process_data(seg.seq, payload)? == TcpAction::SendRst {
            return Ok(TcpAction::SendRst);
        }
        if self.reassembly.take_fin(self.rcv_nxt) {
            self.fin_recv = true;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.proxy_tx.take();
            self.state = match self.state {
                TcpState::FinWait1 => TcpState::Closing,
                TcpState::FinWait2 => TcpState::TimeWait,
                _ => TcpState::CloseWait,
            };
        }
        if seg.flags.fin
            || !payload.is_empty()
            || (self.recv_window == 0 && self.window_update_due())
        {
            Ok(TcpAction::SendAck)
        } else {
            Ok(TcpAction::None)
        }
    }

    fn on_close_wait(&mut self, seg: &TcpInfo) -> Result<TcpAction> {
        if seg.flags.ack {
            self.process_ack(seg.ack);
        }
        Ok(if seg.flags.fin {
            TcpAction::SendAck
        } else {
            TcpAction::None
        })
    }

    fn on_closing(&mut self, seg: &TcpInfo) -> Result<TcpAction> {
        if seg.flags.ack && self.valid_ack(seg.ack) {
            self.state = TcpState::TimeWait;
        }
        self.on_time_wait(seg)
    }

    fn on_last_ack(&mut self, seg: &TcpInfo) -> Result<TcpAction> {
        if seg.flags.ack && self.valid_ack(seg.ack) {
            // Both FINs can be acknowledged before a blocked proxy has drained
            // the upload. Keep the relay alive until its final write completes.
            if self.upload_ready() || self.writer_alive() {
                self.state = TcpState::TimeWait;
            } else {
                self.state = TcpState::Closed;
                return Ok(TcpAction::Close);
            }
        }
        self.on_time_wait(seg)
    }

    fn on_time_wait(&mut self, seg: &TcpInfo) -> Result<TcpAction> {
        if seg.flags.fin {
            return Ok(TcpAction::SendAck);
        }
        Ok(TcpAction::None)
    }

    fn valid_ack(&self, ack: u32) -> bool {
        let (una, nxt) = (self.snd_una, self.snd_nxt);
        if una <= nxt {
            ack > una && ack <= nxt
        } else {
            ack > una || ack <= nxt
        }
    }

    fn process_ack(&mut self, ack: u32) {
        if self.valid_ack(ack) {
            self.snd_una = ack;
        }
    }

    fn process_data(&mut self, seq: u32, data: &[u8]) -> Result<TcpAction> {
        if data.is_empty() {
            return Ok(TcpAction::None);
        }
        if self.proxy_is_gone() {
            self.state = TcpState::Closed;
            return Ok(TcpAction::SendRst);
        }

        let mut fresh = self
            .reassembly
            .accept(self.rcv_nxt, seq, data, self.receive_span());
        if !fresh.is_empty() {
            while let Some((gap, part)) = self.reassembly.pop_ready(self.rcv_nxt, fresh.len()) {
                if gap != 0 {
                    self.append_upload(&fresh[..gap]);
                }
                self.append_upload(&part);
                fresh = &fresh[(gap + part.len()).min(fresh.len())..];
            }
            if !fresh.is_empty() {
                self.append_upload(fresh);
            }
            if let (Some(tx), Some(queue)) = (&self.proxy_tx, &self.proxy)
                && !queue.submit(tx, std::mem::take(&mut self.pending_data).into())
            {
                self.proxy_dead = true;
                return Ok(TcpAction::SendRst);
            }
        }
        self.update_recv_window();
        Ok(TcpAction::SendAck)
    }

    fn append_upload(&mut self, data: &[u8]) {
        let needed = self.pending_data.len() + data.len();
        if needed > self.pending_data.capacity() {
            let capacity = needed
                .max(self.pending_data.capacity().saturating_mul(2))
                .min(self.config.max_recv_buffer);
            self.pending_data
                .reserve_exact(capacity - self.pending_data.len());
        }
        self.pending_data.extend(data);
        self.rcv_nxt = self.rcv_nxt.wrapping_add(data.len() as u32);
        let previous = self.bytes_rx;
        self.bytes_rx += data.len() as u64;
        if !self.is_websocket && previous < 512 {
            // The relay may already have drained the start of a split header.
            let prefix = &data[..data.len().min(512 - previous as usize)];
            for (i, header) in [b"upgrade: websocket".as_slice(), b"connection: upgrade"]
                .into_iter()
                .enumerate()
            {
                let mut matched = self.upgrade_prefix[i] as usize;
                for byte in prefix {
                    let byte = byte.to_ascii_lowercase();
                    matched = if byte == header[matched] {
                        matched + 1
                    } else {
                        usize::from(byte == header[0])
                    };
                    if matched == header.len() {
                        self.set_websocket(true);
                        return;
                    }
                }
                self.upgrade_prefix[i] = matched as u8;
            }
        }
    }

    pub(super) fn reader_finished(&self) -> bool {
        self.state == TcpState::Closed
            || (self.state == TcpState::TimeWait && !self.writer_alive() && !self.upload_ready())
    }

    pub(super) fn register_reader(&mut self) {
        self.reader = Some(Reader::Thread(std::thread::current()));
    }

    fn wake_reader(&self) {
        match &self.reader {
            Some(Reader::Relay(waker)) => waker.wake_by_ref(),
            Some(Reader::Thread(thread)) => thread.unpark(),
            None => (),
        }
    }

    pub(super) fn send_capacity(&self) -> usize {
        self.sender.remaining()
    }
    pub(super) fn can_read_proxy(&self) -> bool {
        matches!(self.state, TcpState::Established | TcpState::CloseWait) && self.sender.can_read()
    }
    pub(super) fn read_response(&mut self, socket: &mut std::net::TcpStream) -> io::Result<()> {
        if self.sender.read_from(socket)? == 0 {
            self.finish_response();
        } else {
            self.last_active = Instant::now();
        }
        Ok(())
    }
    pub(super) fn response_deadline(&self) -> Option<Instant> {
        self.sender.deadline()
    }
    pub(super) fn enqueue_response(&mut self, data: &[u8]) -> bool {
        if !self.sender.enqueue(data) {
            return false;
        }
        if !data.is_empty() {
            self.last_active = Instant::now();
        }
        true
    }
    pub(super) fn finish_response(&mut self) {
        self.sender.finish();
    }

    pub(super) fn next_response_packet(
        &mut self,
        now: Instant,
        stats: &StackStats,
    ) -> Option<Result<Vec<u8>>> {
        use super::packet::{TcpFlags, build_tcp_parts};
        let next = self.snd_nxt;
        let segment = self.next_response_segment(now)?;
        if segment.seq != next && (segment.fin || segment.len != 0) {
            stats
                .tcp_retransmitted_packets
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let flags = if segment.fin {
            TcpFlags::fin_ack()
        } else if segment.len == 0 {
            TcpFlags::ack_only()
        } else {
            TcpFlags::psh_ack()
        };
        Some(build_tcp_parts(
            self.key.dst.ip(),
            self.key.src.ip(),
            self.key.dst.port(),
            self.key.src.port(),
            segment.seq,
            self.rcv_nxt(),
            flags,
            self.recv_window() as u16,
            self.sender.payload(&segment),
            None,
        ))
    }

    fn next_response_segment(&mut self, now: Instant) -> Option<Segment> {
        let packet = self.sender.next_segment(now, self.mss.max(1) as usize)?;
        let previous = self.snd_nxt;
        self.snd_nxt = self.sender.next_sequence();
        if !packet.fin {
            self.bytes_tx += self.snd_nxt.wrapping_sub(previous) as u64;
        } else if previous != self.snd_nxt {
            self.state = if self.fin_recv {
                TcpState::LastAck
            } else {
                TcpState::FinWait1
            };
        }
        Some(packet)
    }

    pub fn close(&mut self) -> TcpAction {
        match self.state {
            TcpState::Established => {
                self.state = TcpState::FinWait1;
                TcpAction::SendFin
            }
            TcpState::CloseWait => {
                self.state = TcpState::LastAck;
                TcpAction::SendFin
            }
            _ => TcpAction::None,
        }
    }

    pub fn is_timed_out(&self) -> bool {
        let timeout = match self.state {
            TcpState::Established | TcpState::CloseWait => {
                if self.is_websocket {
                    self.config.websocket_timeout
                } else {
                    self.config.idle_timeout
                }
            }
            TcpState::TimeWait if self.upload_ready() || self.writer_alive() => {
                self.config.idle_timeout
            }
            TcpState::TimeWait => self.config.time_wait,
            _ => self.config.connect_timeout,
        };
        self.last_active.elapsed() > timeout
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.bytes_tx, self.bytes_rx)
    }
}

/// TCP connection manager
pub struct TcpManager {
    stats: Arc<StackStats>,
    // A late policy decision may come after SYN-ACK. Keep only the tuple so
    // retransmissions do not trigger the unknown-connection RST path.
    silent: parking_lot::Mutex<crate::common::lru::LruCache<NatKey, Instant>>,
    connections: DashMap<NatKey, Arc<RwLock<TcpConnection>>>,
    /// Applied to every connection the manager opens.
    config: Arc<TcpConfig>,
}

impl TcpManager {
    pub fn new() -> Self {
        Self::with_config(TcpConfig::default())
    }

    pub fn with_config(config: TcpConfig) -> Self {
        Self::with_stats(config, Arc::default())
    }

    pub(super) fn with_stats(config: TcpConfig, stats: Arc<StackStats>) -> Self {
        Self {
            stats,
            connections: DashMap::new(),
            silent: parking_lot::Mutex::new(crate::common::lru::LruCache::new(
                std::num::NonZeroUsize::new(1024).unwrap(),
            )),
            config: Arc::new(config),
        }
    }

    pub fn handle_syn(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        tcp_info: &TcpInfo,
        domain: Option<String>,
    ) -> Result<Arc<RwLock<TcpConnection>>> {
        Ok(self.open_on_syn(src, dst, tcp_info, domain).0)
    }

    /// Separate retransmitted SYNs from the SYN that owns the proxy worker.
    pub(super) fn open_on_syn(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        tcp_info: &TcpInfo,
        domain: Option<String>,
    ) -> (Arc<RwLock<TcpConnection>>, bool) {
        let key = NatKey::new(src, dst);
        match self.connections.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(entry) => (Arc::clone(entry.get()), false),
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                // A fresh SYN owns the tuple from this point on. Serialize
                // with late rejection using the same map-shard lock order.
                self.silent.lock().pop(&key);
                let conn = Arc::new(RwLock::new(TcpConnection::with_config(
                    key,
                    tcp_info.seq,
                    tcp_info.mss,
                    domain,
                    Arc::clone(&self.config),
                )));
                self.stats.record_tcp_connection();
                entry.insert(Arc::clone(&conn));
                trace!("TCP connection created: {} -> {}", src, dst);
                (conn, true)
            }
        }
    }

    pub fn get_connection(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<Arc<RwLock<TcpConnection>>> {
        let key = NatKey::new(src, dst);
        self.connections.get(&key).map(|c| c.clone())
    }

    pub fn remove_connection(&self, src: SocketAddr, dst: SocketAddr) {
        let key = NatKey::new(src, dst);
        if let Some((_, connection)) = self.connections.remove(&key) {
            self.stats.record_tcp_closed();
            connection.write().abort();
        }
        trace!("TCP connection removed: {} -> {}", src, dst);
    }

    pub fn remove_if_current(&self, key: NatKey, expected: &Arc<RwLock<TcpConnection>>) {
        self.discard_if_current(key, expected);
    }

    pub(super) fn silent_discard(
        &self,
        key: NatKey,
        expected: &Arc<RwLock<TcpConnection>>,
    ) -> bool {
        self.finish_if_current(key, expected, true)
    }

    pub(super) fn suppress_reset(&self, key: NatKey) -> bool {
        self.silent
            .lock()
            .peek(&key)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
    }

    pub(super) fn discard_if_current(
        &self,
        key: NatKey,
        expected: &Arc<RwLock<TcpConnection>>,
    ) -> bool {
        self.finish_if_current(key, expected, false)
    }

    fn finish_if_current(
        &self,
        key: NatKey,
        expected: &Arc<RwLock<TcpConnection>>,
        silent: bool,
    ) -> bool {
        let Some((_, connection)) = self.connections.remove_if(&key, |_, current| {
            if !Arc::ptr_eq(current, expected) {
                return false;
            }
            if silent {
                self.silent.lock().put(key, Instant::now());
            }
            true
        }) else {
            return false;
        };
        self.stats.record_tcp_closed();
        connection.write().abort();
        true
    }

    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    pub(super) fn abort_all(&self) {
        let connections: Vec<_> = self.iter().collect();
        for connection in connections {
            let key = connection.read().key;
            self.remove_if_current(key, &connection);
        }
        self.silent.lock().clear();
    }

    pub fn cleanup(&self) {
        let to_remove: Vec<_> = self
            .connections
            .iter()
            .filter(|entry| {
                let conn = entry.read();
                if conn.reader_finished() || conn.is_timed_out() {
                    return true;
                }
                if conn.has_idle_storage() && conn.last_active.elapsed() >= Duration::from_secs(5) {
                    let last_active = conn.last_active;
                    drop(conn);
                    if let Some(mut idle) = entry.try_write()
                        && idle.last_active == last_active
                    {
                        idle.release_idle_storage();
                    }
                }
                false
            })
            .map(|entry| *entry.key())
            .collect();

        for key in to_remove {
            if let Some((_, connection)) = self.connections.remove_if(&key, |_, connection| {
                let connection = connection.read();
                connection.reader_finished() || connection.is_timed_out()
            }) {
                self.stats.record_tcp_closed();
                connection.write().abort();
            }
            trace!("TCP connection cleaned up: {:?}", key);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = Arc<RwLock<TcpConnection>>> + '_ {
        self.connections.iter().map(|e| e.clone())
    }
}

impl Default for TcpManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn removing_a_flow_interrupts_reader_and_writer_even_with_external_owners() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let manager = TcpManager::new();
        let connection = Arc::new(RwLock::new(TcpConnection::new_passive(
            key(),
            1,
            None,
            None,
            TcpConfig::default(),
        )));
        assert!(
            !connection.read().is_websocket(),
            "HTTPS alone is not WebSocket"
        );
        assert!(
            connection
                .write()
                .set_proxy_socket(socket.try_clone().unwrap())
        );
        let (tx, rx) = mpsc::channel();
        let _writer = connection.write().set_proxy_tx(tx);
        manager.connections.insert(key(), Arc::clone(&connection));
        let (done_tx, done_rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let result = socket.read(&mut [0u8; 1]);
            done_tx.send(result).unwrap();
        });
        manager.remove_connection(key().src, key().dst);
        let result = done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("reader still retained after removal");
        assert!(matches!(result, Ok(0)) || result.is_err());
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        assert!(connection.read().is_closed());
        reader.join().unwrap();
    }

    #[test]
    fn an_old_reader_cannot_remove_a_reused_tuple() {
        let manager = TcpManager::new();
        let old = Arc::new(RwLock::new(TcpConnection::new_passive(
            key(),
            1,
            None,
            None,
            TcpConfig::default(),
        )));
        let new = Arc::new(RwLock::new(TcpConnection::new_passive(
            key(),
            2,
            None,
            None,
            TcpConfig::default(),
        )));
        manager.connections.insert(key(), Arc::clone(&new));
        manager.remove_if_current(key(), &old);
        assert_eq!(manager.connection_count(), 1);
        assert!(!new.read().is_closed());
        manager.remove_if_current(key(), &new);
        assert_eq!(manager.connection_count(), 0);
    }

    const SEGMENT: usize = 1024;
    const BUDGET: usize = 4096;
    const THEIR_ISN: u32 = 1000;

    fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])), port)
    }

    fn key() -> NatKey {
        NatKey::new(addr([10, 0, 0, 2], 40100), addr([1, 1, 1, 1], 443))
    }

    fn config(budget: usize) -> TcpConfig {
        TcpConfig {
            max_recv_buffer: budget,
            ..TcpConfig::default()
        }
    }

    /// A connection whose proxy writer never runs: the channel exists but
    /// nothing drains it, so every accepted byte stays queued.
    fn stalled_proxy(budget: usize) -> (TcpConnection, mpsc::Receiver<Vec<u8>>, ProxyWriter) {
        let mut conn = TcpConnection::new_passive(
            key(),
            THEIR_ISN,
            Some(SEGMENT as u16),
            None,
            config(budget),
        );
        let (tx, rx) = mpsc::channel();
        let writer = conn.set_proxy_tx(tx);
        (conn, rx, writer)
    }

    #[test]
    fn handshake_payload_and_upload_after_remote_fin_are_preserved() {
        use crate::netstack::solidtcp::packet::TcpFlags;
        let (mut conn, rx, mut writer) = stalled_proxy(4096);
        let mut segment = TcpInfo {
            src_port: 1234,
            dst_port: 443,
            seq: conn.rcv_nxt(),
            ack: conn.snd_nxt(),
            flags: TcpFlags::psh_ack(),
            window: 4096,
            mss: None,
            payload_len: 5,
        };
        conn.process(&segment, b"first").unwrap();
        assert_eq!(rx.recv().unwrap(), b"first");
        writer.take(5);
        writer.written();
        conn.finish_response();
        let fin = conn.next_response_segment(Instant::now()).unwrap();
        assert!(fin.fin);
        segment.seq = conn.rcv_nxt();
        segment.ack = fin.seq.wrapping_add(1);
        conn.process(&segment, b"later").unwrap();
        assert_eq!(conn.state, TcpState::FinWait2);
        assert_eq!(rx.recv().unwrap(), b"later");
        writer.take(5);
        writer.written();
        segment.seq = conn.rcv_nxt();
        segment.flags = TcpFlags::fin_ack();
        conn.process(&segment, b"final").unwrap();
        assert_eq!(rx.recv().unwrap(), b"final");
        assert_eq!(conn.state, TcpState::TimeWait);
        assert!(
            !conn.reader_finished(),
            "the writer still owns acknowledged upload bytes"
        );
        writer.take(5);
        writer.written();
        drop(writer);
        assert!(conn.reader_finished());
    }

    /// Stand in for the writer thread draining the channel and writing it out.
    fn drain_to_proxy(rx: &mpsc::Receiver<Vec<u8>>, writer: &mut ProxyWriter) -> usize {
        let mut drained = 0;
        while let Ok(chunk) = rx.try_recv() {
            writer.take(chunk.len());
            drained += chunk.len();
        }
        writer.written();
        drained
    }

    /// Feed segments until the connection refuses one, returning how many it
    /// accepted. `process_data` is driven directly: the window and the queue
    /// live there, and the state machine above it only decides when to call it.
    fn fill_until_refused(conn: &mut TcpConnection) -> usize {
        let mut seq = conn.rcv_nxt();
        let mut accepted = 0;
        for _ in 0..64 {
            conn.process_data(seq, &vec![0u8; SEGMENT]).unwrap();
            let now = conn.rcv_nxt();
            if now == seq {
                break;
            }
            accepted += 1;
            seq = now;
        }
        accepted
    }

    #[test]
    fn overlapping_retransmissions_release_fully_covered_segments_across_wrap() {
        let (mut conn, rx, mut writer) = stalled_proxy(BUDGET);
        let seq = u32::MAX - 2;
        conn.rcv_nxt = seq;
        conn.process_data(seq.wrapping_add(2), b"cd").unwrap();
        conn.process_data(seq.wrapping_add(4), b"efgh").unwrap();
        conn.process_data(seq, b"abcdef").unwrap();
        assert_eq!(conn.rcv_nxt(), seq.wrapping_add(8));
        assert_eq!(rx.try_recv().unwrap(), b"abcdefgh");
        writer.take(8);
        writer.written();
        assert_eq!(conn.queued_bytes(), 0);
    }

    #[test]
    fn reordered_upload_charges_only_unique_in_window_bytes() {
        let mut conn = TcpConnection::new_passive(key(), u32::MAX - 4, Some(2), None, config(12));
        let base = conn.rcv_nxt();
        for (offset, data, queued) in [
            (2, &b"cd"[..], 2),
            (2, b"cdef", 4),
            (4, b"efgh", 6),
            (3, b"defg", 6),
            (12, b"outside", 6),
            (10, b"kl", 8),
            (6, b"ghijkl", 10),
        ] {
            conn.process_data(base.wrapping_add(offset), data).unwrap();
            assert_eq!(conn.queued_bytes(), queued);
        }
        conn.process_data(base, b"a").unwrap();
        assert_eq!(conn.recv_window(), 1, "the last gap must stay open");
        conn.process_data(base.wrapping_add(1), b"bcde").unwrap();
        assert_eq!(conn.pending_client_data().0, b"abcdefghijkl");
        assert_eq!(conn.queued_bytes(), 12);
        assert_eq!(conn.rcv_nxt(), base.wrapping_add(12));
    }

    #[test]
    fn reordered_fin_closes_only_after_the_gap_and_never_delivers_past_eof() {
        use super::super::packet::TcpFlags;
        for (state, closed) in [
            (TcpState::Established, TcpState::CloseWait),
            (TcpState::FinWait1, TcpState::Closing),
            (TcpState::FinWait2, TcpState::TimeWait),
        ] {
            let mut conn =
                TcpConnection::new_passive(key(), u32::MAX - 3, Some(2), None, config(16));
            conn.state = state;
            let base = conn.rcv_nxt();
            let mut seg = TcpInfo {
                src_port: 40100,
                dst_port: 443,
                seq: base.wrapping_add(4),
                ack: 0,
                flags: TcpFlags::fin_ack(),
                window: 4096,
                mss: None,
                payload_len: 2,
            };
            seg.flags.ack = false;
            assert_eq!(conn.process(&seg, b"ef").unwrap(), TcpAction::SendAck);
            assert_eq!(conn.rcv_nxt(), base);
            assert_eq!(conn.state(), state);
            seg.seq = base;
            seg.flags.fin = false;
            seg.payload_len = 8;
            assert_eq!(conn.process(&seg, b"abcdefgh").unwrap(), TcpAction::SendAck);
            assert_eq!(conn.pending_client_data(), (&b"abcdef"[..], true));
            assert_eq!(conn.state(), closed);
            assert_eq!(conn.rcv_nxt(), base.wrapping_add(7));
            assert_eq!(conn.queued_bytes(), 6);
        }
    }

    #[test]
    fn only_pure_duplicate_acks_trigger_one_early_retransmission_per_gap() {
        use super::super::packet::TcpFlags;
        let mut conn = TcpConnection::new_passive(key(), 1, Some(2), None, config(64));
        let mut ack = TcpInfo {
            src_port: 40100,
            dst_port: 443,
            seq: conn.rcv_nxt(),
            ack: conn.snd_nxt(),
            flags: TcpFlags::ack_only(),
            window: 16,
            mss: None,
            payload_len: 0,
        };
        conn.process(&ack, &[]).unwrap();
        assert!(conn.enqueue_response(b"abcdefgh"));
        let now = Instant::now();
        for _ in 0..4 {
            conn.next_response_segment(now).unwrap();
        }
        let next = conn.snd_nxt();
        for _ in 0..3 {
            conn.process(&ack, b"x").unwrap();
            ack.seq += 1;
        }
        for window in [12, 13, 16, 16, 16] {
            ack.window = window;
            conn.process(&ack, &[]).unwrap();
        }
        assert!(conn.next_response_segment(now).is_none());
        conn.process(&ack, &[]).unwrap();
        let retry = conn.next_response_segment(Instant::now()).unwrap();
        assert_eq!(retry.seq, ack.ack);
        assert_eq!(conn.sender.payload(&retry)[0], b"ab");
        assert_eq!(conn.snd_nxt(), next);
        assert_eq!(conn.stats().0, 8);
        for _ in 0..8 {
            conn.process(&ack, &[]).unwrap();
        }
        assert!(conn.next_response_segment(Instant::now()).is_none());
        ack.ack = next;
        conn.process(&ack, &[]).unwrap();
        assert!(conn.response_deadline().is_none());
    }

    #[test]
    fn upload_ring_preserves_wrapped_data_across_short_and_blocked_writes() {
        let mut conn = TcpConnection::new_passive(key(), 1, Some(2), None, config(8));
        conn.state = TcpState::Established;
        conn.process_data(2, b"abcdefgh").unwrap();
        assert_eq!(conn.recv_window(), 0);
        let mut first = [0; 5];
        conn.write_upload(&mut &mut first[..]).unwrap();
        assert_eq!(&first, b"abcde");
        assert!(conn.reopen_window().unwrap().is_ok());
        conn.process_data(10, b"ijklm").unwrap();
        assert_eq!(conn.pending_data.as_slices(), (&b"fgh"[..], &b"ijklm"[..]));
        struct Blocked;
        impl Write for Blocked {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            conn.write_upload(&mut Blocked).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(conn.queued_bytes(), 8);
        let mut out = Vec::new();
        while conn.upload_ready() {
            conn.write_upload(&mut out).unwrap();
        }
        assert_eq!(out, b"fghijklm");
        assert_eq!(conn.queued_bytes(), 0);
    }

    #[test]
    fn invalid_writer_credits_cannot_wrap_counters() {
        let (mut conn, rx, mut writer) = stalled_proxy(BUDGET);
        conn.process_data(conn.rcv_nxt(), b"abc").unwrap();
        writer.take_batch(3, 2);
        writer.take(usize::MAX);
        writer.written();
        assert_eq!(conn.queued_bytes(), 3);
        assert_eq!(drain_to_proxy(&rx, &mut writer), 3);
        assert_eq!(conn.receive_span(), BUDGET);
    }

    #[test]
    fn tiny_segments_close_the_window_before_exhausting_the_byte_budget() {
        let (mut conn, rx, mut writer) = stalled_proxy(BUDGET);
        conn.state = TcpState::Established;
        for _ in 0..MAX_PROXY_CHUNKS {
            conn.process_data(conn.rcv_nxt(), b"x").unwrap();
        }
        let next = conn.rcv_nxt();
        conn.process_data(next, b"y").unwrap();
        assert_eq!(conn.rcv_nxt(), next);
        assert_eq!(conn.recv_window(), 0);
        assert!(conn.queued_bytes() < BUDGET);
        assert_eq!(drain_to_proxy(&rx, &mut writer), MAX_PROXY_CHUNKS);
        let packet = conn.reopen_window().unwrap().unwrap();
        use crate::netstack::solidtcp::packet::{TransportInfo, parse_packet};
        let TransportInfo::Tcp(update) = parse_packet(&packet).unwrap().transport else {
            panic!()
        };
        assert!(update.flags.ack && update.window > 0);
        assert_eq!(update.ack, next);
        assert!(conn.reopen_window().is_none());
        conn.process_data(next, b"y").unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"y");
    }

    #[test]
    fn the_window_shrinks_by_what_the_proxy_has_not_written() {
        let (mut conn, _rx, mut writer) = stalled_proxy(BUDGET);
        conn.update_recv_window();
        assert_eq!(
            conn.recv_window() as usize,
            BUDGET,
            "empty queue: budget is free"
        );

        let mut seq = conn.rcv_nxt();
        for _ in 0..2 {
            assert_eq!(
                conn.process_data(seq, &vec![0u8; SEGMENT]).unwrap(),
                TcpAction::SendAck
            );
            seq = conn.rcv_nxt();
        }

        assert!(conn.pending_data.is_empty());
        assert_eq!(conn.queued_bytes(), 2 * SEGMENT);
        assert_eq!(conn.recv_window() as usize, BUDGET - 2 * SEGMENT);

        writer.take_batch(2 * SEGMENT, 2);
        writer.written();
        conn.update_recv_window();
        assert_eq!(conn.recv_window() as usize, BUDGET);
    }

    #[test]
    fn a_full_queue_is_refused_rather_than_dropped() {
        let (mut conn, _rx, _counter) = stalled_proxy(BUDGET);

        let accepted = fill_until_refused(&mut conn);
        assert_eq!(accepted, BUDGET / SEGMENT);
        assert_eq!(conn.queued_bytes(), BUDGET);
        assert_eq!(conn.rcv_nxt().wrapping_sub(THEIR_ISN + 1) as usize, BUDGET);
        assert_eq!(conn.recv_window(), 0, "a full queue must close the window");
    }

    #[test]
    fn draining_the_proxy_reopens_the_window_and_asks_for_an_update() {
        let (mut conn, rx, mut writer) = stalled_proxy(BUDGET);
        fill_until_refused(&mut conn);
        assert_eq!(conn.recv_window(), 0);
        assert!(!conn.window_update_due());

        assert_eq!(drain_to_proxy(&rx, &mut writer), BUDGET);
        assert!(conn.window_update_due());
        assert_eq!(conn.recv_window() as usize, BUDGET);
        // ...and once only: the value is on the record now.
        assert!(!conn.window_update_due());
    }

    #[test]
    fn data_buffered_before_the_proxy_is_kept_up_to_the_budget() {
        let mut conn = TcpConnection::new_passive(
            key(),
            THEIR_ISN,
            Some(SEGMENT as u16),
            None,
            config(BUDGET),
        );

        let accepted = fill_until_refused(&mut conn);
        assert_eq!(accepted, BUDGET / SEGMENT);
        assert_eq!(conn.pending_data.len(), BUDGET);
        assert_eq!(conn.queued_bytes(), BUDGET);

        let (tx, rx) = mpsc::channel();
        let mut writer = conn.set_proxy_tx(tx);
        assert!(conn.pending_data.is_empty());
        assert_eq!(conn.queued_bytes(), BUDGET);
        assert_eq!(
            writer.held(),
            0,
            "nothing taken yet: the window still holds it"
        );
        assert_eq!(rx.try_recv().unwrap().len(), BUDGET);
        conn.update_recv_window();
        assert_eq!(conn.recv_window(), 0);

        writer.take(BUDGET);
        writer.written();
        conn.update_recv_window();
        assert_eq!(conn.recv_window() as usize, BUDGET);
    }

    #[test]
    fn websocket_probe_is_bounded_by_stream_offset_across_uploads() {
        let mut conn = TcpConnection::new_passive(key(), THEIR_ISN, None, None, config(BUDGET));
        let mut request = b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n".to_vec();
        request.resize(1200, b'x');
        conn.process_data(conn.rcv_nxt(), &request).unwrap();
        assert!(conn.is_websocket());
        for header in [b"Upgrade: WebSocket".as_slice(), b"Connection: Upgrade"] {
            let mut conn = TcpConnection::new_passive(key(), THEIR_ISN, None, None, config(BUDGET));
            for byte in header {
                conn.process_data(conn.rcv_nxt(), &[*byte]).unwrap();
                conn.write_upload(&mut io::sink()).unwrap();
            }
            assert!(conn.is_websocket());
        }
        let mut conn = TcpConnection::new_passive(key(), THEIR_ISN, None, None, config(BUDGET));
        conn.process_data(conn.rcv_nxt(), &[b'x'; 510]).unwrap();
        conn.write_upload(&mut io::sink()).unwrap();
        conn.process_data(conn.rcv_nxt(), &request).unwrap();
        assert!(!conn.is_websocket());
    }

    #[test]
    fn a_small_receive_budget_reopens_after_draining() {
        let mut conn = TcpConnection::new_passive(key(), THEIR_ISN, None, None, config(8));
        conn.state = TcpState::Established;
        assert_eq!(conn.recv_window(), 8);
        conn.process_data(conn.rcv_nxt(), b"abcdefgh").unwrap();
        assert_eq!(conn.recv_window(), 0);
        conn.write_upload(&mut io::sink()).unwrap();
        assert!(conn.reopen_window().is_some());
        assert_eq!(conn.recv_window(), 8);
    }

    #[test]
    fn an_overlapping_retransmission_fits_the_remaining_budget_across_wrap() {
        let mut conn = TcpConnection::new_passive(key(), u32::MAX - 3, Some(2), None, config(8));
        let start = conn.rcv_nxt();
        conn.process_data(start.wrapping_add(2), b"cdefgh").unwrap();
        assert_eq!(conn.recv_window(), 2);
        conn.process_data(start, b"abcdef").unwrap();
        assert_eq!(conn.rcv_nxt(), start.wrapping_add(8));
        assert_eq!(conn.queued_bytes(), 8);
        assert_eq!(conn.pending_client_data().0, b"abcdefgh");
        assert_eq!(conn.recv_window(), 0);
    }

    #[test]
    fn fin_cannot_mask_a_failed_upload() {
        for state in [
            TcpState::Established,
            TcpState::FinWait1,
            TcpState::FinWait2,
        ] {
            let (mut conn, _rx, writer) = stalled_proxy(BUDGET);
            conn.state = state;
            drop(writer);
            let segment = TcpInfo {
                src_port: 40100,
                dst_port: 443,
                seq: conn.rcv_nxt(),
                ack: conn.snd_nxt(),
                flags: super::super::packet::TcpFlags::fin_ack(),
                window: 4096,
                mss: None,
                payload_len: 1,
            };
            assert_eq!(conn.process(&segment, b"x").unwrap(), TcpAction::SendRst);
            assert_eq!(conn.rcv_nxt(), segment.seq);
            assert!(conn.is_closed());
        }
    }

    #[test]
    fn a_stopped_writer_resets_the_flow_instead_of_acknowledging_into_a_hole() {
        let (mut conn, _rx, writer) = stalled_proxy(BUDGET);
        drop(writer);

        let before = conn.rcv_nxt();
        assert_eq!(
            conn.process_data(before, &vec![0u8; SEGMENT]).unwrap(),
            TcpAction::SendRst
        );
        assert_eq!(conn.rcv_nxt(), before, "nothing was acknowledged");
        assert_eq!(conn.receive_span(), 0);
    }

    #[test]
    fn a_channel_that_rejects_a_send_resets_without_acknowledging_it() {
        let (mut conn, rx, _writer) = stalled_proxy(BUDGET);
        drop(rx);

        assert_eq!(
            conn.process_data(conn.rcv_nxt(), &vec![0u8; SEGMENT])
                .unwrap(),
            TcpAction::SendRst
        );
        assert!(conn.proxy_dead);
        assert_eq!(
            conn.process_data(conn.rcv_nxt(), &vec![0u8; SEGMENT])
                .unwrap(),
            TcpAction::SendRst
        );
    }
}
