//! Raw IP handoff for NEPacketTunnelFlow. The host owns the interface and routes.
use super::{PacketSlab, SendReceiver, TUN_RX_QUEUE_CAPACITY, TunDevice};
use crate::netstack::packet_queue::{self, PacketReceiver, QueuedPacket};
use bytes::BytesMut;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::time::Duration;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct PacketFlow {
    pub(crate) id: u64,
    mtu: usize,
    running: Arc<AtomicBool>,
    input: Mutex<Option<(mpsc::SyncSender<BytesMut>, PacketSlab)>>,
    output: Mutex<Option<PacketReceiver>>,
}

impl TunDevice {
    pub(crate) fn start_packet_flow(&mut self) -> u64 {
        self.release_workers();
        let (input, rx) = mpsc::sync_channel(TUN_RX_QUEUE_CAPACITY);
        let (tx, output) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        self.running = Arc::new(AtomicBool::new(true));
        self.rx = Some(SendReceiver::new(rx));
        self.tx = Some(tx);
        self.flow = Some(Arc::new(PacketFlow {
            id,
            mtu: usize::from(self.config.mtu),
            running: Arc::clone(&self.running),
            input: Mutex::new(Some((input, PacketSlab::default()))),
            output: Mutex::new(Some(output)),
        }));
        id
    }

    pub(crate) fn packet_flow(&self, id: u64) -> Option<Arc<PacketFlow>> {
        self.flow.as_ref().filter(|flow| flow.id == id).cloned()
    }
}

impl PacketFlow {
    pub(super) fn close(&self) {
        self.running.store(false, Ordering::Release);
        self.input.lock().take();
        // A stale callback may keep the flow alive across a restart. Release
        // queued replies and disconnect the old producer independently of it.
        self.output.lock().take();
    }

    pub(crate) fn submit(&self, packet: &[u8]) -> Result<bool, ()> {
        if packet.len() > self.mtu {
            return Err(());
        }
        let len = match packet.first().map(|v| v >> 4) {
            Some(4) if packet.len() >= 20 => {
                let header = usize::from(packet[0] & 15) * 4;
                if !(20..=packet.len()).contains(&header) {
                    return Err(());
                }
                usize::from(u16::from_be_bytes([packet[2], packet[3]]))
            }
            Some(6) if packet.len() >= 40 => {
                40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))
            }
            _ => return Err(()),
        };
        if packet.len() != len {
            return Err(());
        }
        let mut input = self.input.lock();
        if !self.running.load(Ordering::Acquire) {
            return Err(());
        }
        let (sender, slab) = input.as_mut().ok_or(())?;
        slab.buffer(len).copy_from_slice(packet);
        slab.try_send(sender, len)
    }

    pub(crate) fn receive(&self, timeout: Duration) -> Result<Option<QueuedPacket>, ()> {
        let mut output = self.output.lock();
        if !self.running.load(Ordering::Acquire) {
            return Err(());
        }
        if timeout.is_zero() {
            return match output.as_ref().ok_or(())?.try_recv() {
                Ok(packet) => Ok(Some(packet)),
                Err(TryRecvError::Empty) => Ok(None),
                Err(TryRecvError::Disconnected) => Err(()),
            };
        }
        // Lend the receiver to exactly one reader. Never hold the output lock
        // while sleeping, so stop can drop the device's sender and wake us.
        let receiver = output.take().ok_or(())?;
        drop(output);
        let result = receiver.recv_timeout(timeout);
        let mut output = self.output.lock();
        if !self.running.load(Ordering::Acquire) {
            return Err(());
        }
        *output = Some(receiver);
        match result {
            Ok(packet) => Ok(Some(packet)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::TunConfig;
    use crate::netstack::solidtcp::packet::{build_ipv4_udp, build_ipv6_udp};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn a_blocked_reader_cannot_deliver_a_reply_after_restart() {
        let mut device = TunDevice::with_config(TunConfig::default()).unwrap();
        let id = device.start_packet_flow();
        let old = device.packet_flow(id).unwrap();
        let producer = device.get_sender().unwrap();
        let reader = Arc::clone(&old);
        let task = std::thread::spawn(move || reader.receive(Duration::from_secs(5)));
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while old.output.lock().is_some() {
            assert!(std::time::Instant::now() < deadline, "reader did not start");
            std::thread::yield_now();
        }
        assert!(old.receive(Duration::ZERO).is_err());
        let next = device.start_packet_flow();
        producer.send_owned(vec![0x45; 20]).unwrap();
        assert!(task.join().unwrap().is_err());
        assert_eq!(producer.retained_bytes(), Some(0));
        assert!(
            device
                .packet_flow(next)
                .unwrap()
                .receive(Duration::ZERO)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn polling_drains_queued_replies_before_reporting_disconnect() {
        let mut device = TunDevice::with_config(TunConfig::default()).unwrap();
        let id = device.start_packet_flow();
        let flow = device.packet_flow(id).unwrap();
        assert!(flow.receive(Duration::ZERO).unwrap().is_none());
        let tx = device.tx.take().unwrap();
        for value in [1, 2] {
            tx.send_owned(vec![value; 20]).unwrap();
        }
        drop(tx);
        for value in [1, 2] {
            assert_eq!(
                &*flow.receive(Duration::ZERO).unwrap().unwrap(),
                &[value; 20]
            );
        }
        assert!(flow.receive(Duration::ZERO).is_err());
    }

    #[test]
    fn close_discards_pending_replies_even_with_a_retained_callback() {
        let mut device = TunDevice::with_config(TunConfig::default()).unwrap();
        let id = device.start_packet_flow();
        let stale = device.packet_flow(id).unwrap();
        let tx = device.get_sender().unwrap();
        let ipv6 = build_ipv6_udp(
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
            10001,
            10002,
            b"v6",
        );
        assert_eq!(stale.submit(&ipv6), Ok(true));
        assert_eq!(&device.recv().unwrap()[..], ipv6.as_slice());
        assert!(stale.submit(&ipv6[..ipv6.len() - 1]).is_err());
        tx.send_owned(ipv6.clone()).unwrap();
        let next = device.start_packet_flow();
        assert_eq!(tx.retained_bytes(), Some(0));
        assert!(tx.send_owned(ipv6.clone()).is_err());
        assert!(stale.submit(&ipv6).is_err());
        assert!(stale.receive(Duration::ZERO).is_err());
        let current = device.packet_flow(next).unwrap();
        assert!(current.receive(Duration::ZERO).unwrap().is_none());
        assert_eq!(current.submit(&ipv6), Ok(true));
    }

    #[test]
    fn packet_flow_limits_backlog_and_rejects_stale_callbacks() {
        let mut device = TunDevice::with_config(TunConfig::default()).unwrap();
        let id = device.start_packet_flow();
        let flow = device.packet_flow(id).unwrap();
        let mut rx = device.take_receiver().unwrap();
        let packet = build_ipv4_udp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            10001,
            10002,
            b"test",
        );
        assert!(flow.submit(&[0x45; 1401]).is_err());
        assert!(flow.submit(&[0x60; 39]).is_err());
        assert!(flow.submit(&packet[..packet.len() - 1]).is_err());
        let mut invalid = packet.clone();
        invalid[0] = 0x4f;
        assert!(flow.submit(&invalid).is_err());
        assert!(flow.submit(&[0x60; 40]).is_err());
        for _ in 0..TUN_RX_QUEUE_CAPACITY {
            assert_eq!(flow.submit(&packet), Ok(true));
        }
        assert_eq!(flow.submit(&packet), Ok(false));
        assert_eq!(&rx.try_recv().unwrap()[..], packet.as_slice());
        device
            .get_sender()
            .unwrap()
            .send_owned(packet.clone())
            .unwrap();
        assert_eq!(
            &*flow.receive(Duration::ZERO).unwrap().unwrap(),
            packet.as_slice()
        );
        device.stop().unwrap();
        assert!(flow.submit(&packet).is_err());
        assert!(flow.receive(Duration::ZERO).is_err());
        let new_id = device.start_packet_flow();
        assert_ne!(id, new_id);
        assert!(device.packet_flow(id).is_none());
    }
}
