//! TCP dial and negotiation jobs. The admission slot follows the socket into the relay.
use super::{
    PROXY_HANDSHAKE_TIMEOUT, ProxySlot, SolidStack, StackProxy, TcpConnection, sniff, tcp_relay,
};
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_WAITING: usize = 128;
const MAX_DIALERS: usize = 16;
const IDLE: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub(super) enum RecoveryError {
    Closed,
    Timeout,
    NoHostname,
    Excluded,
    Drop,
    Rejected,
}

pub(super) struct Job {
    pub conn: Arc<RwLock<TcpConnection>>,
    pub domain: Option<String>,
    pub observed: Option<String>,
    pub dscp: u8,
    pub recover: bool,
    pub started: Instant,
    pub slot: ProxySlot,
}

#[derive(Default)]
pub(super) struct Dialers {
    jobs: Arc<Jobs>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Default)]
struct Jobs {
    queue: Mutex<Queue>,
    ready: Condvar,
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Job>,
    workers: usize,
    idle: usize,
}

impl Dialers {
    // SYN admission and shutdown are serialized by the stack lifecycle lock.
    pub(super) fn submit(&self, stack: &SolidStack, job: Job) -> io::Result<()> {
        let mut queue = self.jobs.queue.lock();
        if queue.waiting.len() >= MAX_WAITING {
            // A reset may release capacity while all dialers are still negotiating.
            let Some(index) = queue
                .waiting
                .iter()
                .position(|job| job.conn.try_read().is_some_and(|conn| conn.is_closed()))
            else {
                return Err(io::ErrorKind::WouldBlock.into());
            };
            queue.waiting.remove(index);
        }
        if queue.idle <= queue.waiting.len() && queue.workers < MAX_DIALERS {
            let jobs = Arc::clone(&self.jobs);
            let proxy = stack.clone_for_proxy();
            let pool = Arc::clone(&stack.tcp_relays);
            let miss_log = Arc::clone(&stack.fake_ip_miss_log);
            let task = std::thread::Builder::new()
                .name("tun-tcp-open".into())
                .stack_size(256 * 1024)
                .spawn(move || jobs.run(proxy, pool, &miss_log))?;
            queue.workers += 1;
            queue.idle += 1;
            let mut tasks = self.tasks.lock();
            tasks.retain(|task| !task.is_finished());
            tasks.push(task);
        }
        queue.waiting.push_back(job);
        self.jobs.ready.notify_one();
        Ok(())
    }

    pub(super) fn stop(&self) {
        {
            let mut queue = self.jobs.queue.lock();
            queue.waiting.clear();
            self.jobs.ready.notify_all();
        }
        for task in self.tasks.lock().drain(..) {
            if task.join().is_err() {
                tracing::error!("TUN TCP dialer panicked");
            }
        }
    }
}

impl Jobs {
    fn run(&self, proxy: StackProxy, pool: Arc<tcp_relay::Pool>, miss_log: &super::LogThrottle) {
        let mut queue = self.queue.lock();
        loop {
            self.ready.wait_while_for(
                &mut queue,
                |q| q.waiting.is_empty() && proxy.running.load(Ordering::Acquire),
                IDLE,
            );
            queue.idle -= 1;
            if !proxy.running.load(Ordering::Acquire) || queue.waiting.is_empty() {
                queue.workers -= 1;
                return;
            }
            let Job {
                conn,
                domain,
                observed,
                dscp,
                recover,
                started,
                slot,
            } = queue.waiting.pop_front().unwrap();
            drop(queue);
            let waited = started.elapsed();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> super::Result<()> {
                    let key = {
                        let connection = conn.read();
                        if connection.is_closed() {
                            return Ok(());
                        }
                        connection.key
                    };
                    let deadline = started + PROXY_HANDSHAKE_TIMEOUT;
                    let domain = if recover {
                        // Queue delay must not consume the whole client-prefix budget.
                        let probe_deadline = deadline.min(Instant::now() + sniff::TIMEOUT);
                        match proxy.recover_fake_ip_name(&conn, probe_deadline) {
                            Ok(name) => Some(name),
                            Err(RecoveryError::Drop) => {
                                if proxy.tcp_manager.silent_discard(key, &conn) {
                                    proxy.stats.record_dropped();
                                }
                                return Ok(());
                            }
                            Err(reason) => {
                                if proxy.reset_tcp_flow(&conn)
                                    && matches!(
                                        reason,
                                        RecoveryError::Timeout | RecoveryError::NoHostname
                                    )
                                    && let Some(suppressed) = miss_log.admit()
                                {
                                    tracing::warn!(address = %key.dst, ?reason, suppressed, "No active Fake-IP lease and no usable TCP hostname");
                                }
                                return Ok(());
                            }
                        }
                    } else {
                        domain
                    };
                    let (stream, connect, socks) = proxy
                        .establish_proxy_connection(key, domain, observed, dscp, &conn, deadline)?;
                    pool.insert(&proxy, Arc::clone(&conn), stream, slot)?;
                    proxy
                        .stats
                        .tcp_proxy_queue_ns
                        .fetch_add(waited.as_nanos() as u64, Ordering::Relaxed);
                    proxy
                        .stats
                        .tcp_proxy_connect_ns
                        .fetch_add(connect.as_nanos() as u64, Ordering::Relaxed);
                    proxy
                        .stats
                        .tcp_proxy_socks_ns
                        .fetch_add(socks.as_nanos() as u64, Ordering::Relaxed);
                    proxy.stats.tcp_proxy_opened.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                },
            ));
            match outcome {
                Ok(Ok(())) => (),
                Ok(Err(error)) => {
                    if proxy.reset_tcp_flow(&conn) {
                        proxy.stats.record_proxy_error();
                    }
                    tracing::debug!(%error, "TUN TCP negotiation failed");
                }
                Err(_) => {
                    proxy.reset_tcp_flow(&conn);
                    tracing::error!("TUN TCP negotiation panicked");
                }
            }
            queue = self.queue.lock();
            queue.idle += 1;
        }
    }
}
