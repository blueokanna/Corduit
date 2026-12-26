//! Connected datagram paths for the QUIC driver. A tunneled connection has
//! one reply queue and one wakeup for both packet arrivals and stream writes.
use crate::common::driver_wake::DriverWake;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::io;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

type SendPacket = dyn Fn(&[u8]) -> io::Result<()> + Send + Sync;

pub(crate) struct Tunnel {
    pub(super) send: Box<SendPacket>,
    queue: Arc<Queue>,
}

#[derive(Default)]
struct Queue {
    state: Mutex<Pending>,
    ready: Condvar,
}

#[derive(Default)]
struct Pending {
    packets: VecDeque<Box<[u8]>>,
    wake: bool,
}

impl Tunnel {
    /// The sink may outlive its association. Retain no connection or packet
    /// storage through a retired outbound's callback.
    pub(crate) fn new<F>(open: impl FnOnce(Box<dyn Fn(&[u8]) + Send + Sync>) -> F) -> Self
    where
        F: Fn(&[u8]) -> io::Result<()> + Send + Sync + 'static,
    {
        let queue = Arc::new(Queue::default());
        let weak = Arc::downgrade(&queue);
        let send = open(Box::new(move |packet| {
            if packet.is_empty() || packet.len() > 4096 {
                return;
            }
            let Some(queue) = weak.upgrade() else {
                return;
            };
            let mut state = queue.state.lock();
            if state.packets.len() < 64 {
                state.packets.push_back(packet.into());
                queue.ready.notify_one();
            }
        }));
        Self {
            send: Box::new(send),
            queue,
        }
    }
}

pub(super) enum Path {
    Socket(UdpSocket, DriverWake),
    Tunnel(Tunnel),
}

impl Path {
    pub(super) fn notify(&self) {
        match self {
            Self::Socket(_, wake) => wake.notify(),
            Self::Tunnel(tunnel) => {
                tunnel.queue.state.lock().wake = true;
                tunnel.queue.ready.notify_one();
            }
        }
    }

    pub(super) fn arm(&self, delay: Duration, fallback: Duration) -> Duration {
        match self {
            Self::Socket(_, wake) => wake.arm(delay, fallback),
            Self::Tunnel(tunnel) => {
                // Called under the connection lock after collecting writes.
                tunnel.queue.state.lock().wake = false;
                delay
            }
        }
    }

    pub(super) fn recv(&self, buf: &mut [u8], delay: Duration) -> io::Result<Option<usize>> {
        match self {
            Self::Socket(socket, wake) => wake
                .readable(socket, delay)?
                .then(|| socket.recv(buf))
                .transpose(),
            Self::Tunnel(tunnel) => {
                let mut state = tunnel.queue.state.lock();
                if !state.wake && state.packets.is_empty() && !delay.is_zero() {
                    tunnel.queue.ready.wait_for(&mut state, delay);
                }
                let Some(packet) = state.packets.pop_front() else {
                    return Ok(None);
                };
                let dst = buf
                    .get_mut(..packet.len())
                    .ok_or(io::ErrorKind::InvalidData)?;
                dst.copy_from_slice(&packet);
                Ok(Some(packet.len()))
            }
        }
    }
}
