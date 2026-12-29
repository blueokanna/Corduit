//! DNS over the stack's ordered TCP stream, with one outstanding lookup per flow.

use super::{
    DnsHandler, DnsVerdict, ProxySlot, Result, SolidStack, SolidTcpError, StackProxy,
    TcpConnection, Transport,
};
use crate::netstack::solidtcp::dns::MAX_QUERY;
use bytes::{Buf, BytesMut};
use parking_lot::{Mutex, RwLock};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_FLOWS: usize = 16;
const IDLE: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct Workers(Mutex<Vec<JoinHandle<()>>>);

impl Workers {
    pub(super) fn start(
        &self,
        stack: &SolidStack,
        conn: Arc<RwLock<TcpConnection>>,
        slot: ProxySlot,
    ) -> io::Result<()> {
        let mut workers = self.0.lock();
        workers.retain(|worker| !worker.is_finished());
        if workers.len() >= MAX_FLOWS {
            stack
                .stats
                .tcp_dns_flow_limit
                .fetch_add(1, Ordering::Relaxed);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let proxy = stack.clone_for_proxy();
        let handler = Arc::clone(&stack.dns_handler);
        // abort_all wakes parked readers. A system lookup can outlive stop, so
        // keep its slot occupied and check the original connection before replying.
        workers.push(
            thread::Builder::new()
                .name("tun-tcp-dns".into())
                .spawn(move || {
                    let _slot = slot;
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        serve(&proxy, &handler, &conn)
                    }));
                    match outcome {
                        Ok(Ok(())) => {
                            let key = conn.read().key;
                            proxy.tcp_manager.remove_if_current(key, &conn);
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "Closing TUN TCP DNS flow");
                            proxy.reset_tcp_flow(&conn);
                        }
                        Err(_) => {
                            tracing::error!("TUN TCP DNS resolver panicked");
                            proxy.reset_tcp_flow(&conn);
                        }
                    }
                })?,
        );
        Ok(())
    }
}

fn take_query(conn: &mut TcpConnection) -> Result<Option<Vec<u8>>> {
    let (pending, fin) = conn.pending_client_data();
    if let [hi, lo, body @ ..] = pending {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        if !(12..=MAX_QUERY).contains(&len) {
            return Err(SolidTcpError::DnsError(
                "invalid TCP DNS message length".into(),
            ));
        }
        if let Some(query) = body.get(..len) {
            let query = query.to_vec();
            conn.consume_upload(2 + len);
            return Ok(Some(query));
        }
    }
    if fin && !pending.is_empty() {
        return Err(SolidTcpError::DnsError("incomplete TCP DNS message".into()));
    }
    Ok(None)
}

fn serve(proxy: &StackProxy, handler: &DnsHandler, flow: &RwLock<TcpConnection>) -> Result<()> {
    let tx = proxy.tun_tx.as_ref().ok_or(SolidTcpError::DeviceNotReady)?;
    let send = |packet: Vec<u8>| -> Result<()> {
        let len = packet.len();
        tx.send_owned(packet)
            .map_err(|_| SolidTcpError::ChannelClosed)?;
        proxy.stats.record_sent(len);
        Ok(())
    };
    let mut response = BytesMut::new();
    let mut idle = Instant::now() + IDLE;
    flow.write().register_reader();
    while proxy.running.load(Ordering::Acquire) {
        let mut conn = flow.write();
        if conn.reader_finished() {
            break;
        }
        let now = Instant::now();
        if now >= idle {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        if !response.is_empty() {
            let n = response.len().min(conn.send_capacity());
            if !conn.enqueue_response(&response[..n]) {
                return Err(SolidTcpError::ChannelClosed);
            }
            response.advance(n);
        }
        if response.is_empty() && conn.upload_finished() {
            conn.finish_response();
        }
        let mut wake = now;
        for _ in 0..16 {
            let Some(packet) = conn.next_response_packet(now, &proxy.stats) else {
                wake = conn.response_deadline().unwrap_or(idle).min(idle);
                break;
            };
            send(packet?)?;
        }
        if response.is_empty()
            && conn.can_read_proxy()
            && let Some(query) = take_query(&mut conn)?
        {
            if let Some(packet) = conn.reopen_window() {
                send(packet?)?;
            }
            drop(conn);
            proxy.stats.record_dns_query();
            let (bytes, faked_domain) = match handler.handle_query_for(&query, Transport::Tcp)? {
                DnsVerdict::Answer {
                    bytes,
                    faked_domain,
                } => (bytes, faked_domain),
                DnsVerdict::Drop => {
                    proxy.stats.record_dropped();
                    continue;
                }
                DnsVerdict::Forward => {
                    return Err(SolidTcpError::DnsError("unsupported TCP DNS query".into()));
                }
            };
            let len = u16::try_from(bytes.len())
                .map_err(|_| SolidTcpError::DnsError("TCP DNS answer too large".into()))?;
            response.extend_from_slice(&len.to_be_bytes());
            response.extend_from_slice(&bytes);
            if faked_domain.is_some() {
                proxy.stats.record_fake_ip();
            }
            proxy.stats.record_dns_response();
            idle = Instant::now() + IDLE;
            continue;
        }
        drop(conn);
        if let Some(wait) = wake.checked_duration_since(Instant::now()) {
            thread::park_timeout(wait);
        }
    }
    Ok(())
}
