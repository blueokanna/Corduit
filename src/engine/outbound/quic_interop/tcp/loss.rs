//! Forward one real QUIC connection on loopback, perturbing only large
//! short-header packets. Handshake and small control packets pass unchanged.
use super::*;
use crate::engine::outbound::{Hysteria2Outbound, HysteriaOutbound, TuicOutbound};
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};

#[derive(Default, Debug)]
struct Direction {
    large: usize,
    dropped: usize,
    duplicated: usize,
    reordered: usize,
    held: Option<Vec<u8>>,
}

impl Direction {
    fn forward(&mut self, socket: &UdpSocket, to: SocketAddr, packet: &[u8]) {
        let send = |bytes: &[u8]| assert_eq!(socket.send_to(bytes, to).unwrap(), bytes.len());
        if packet.len() >= 1000 && packet[0] & 0xc0 == 0x40 {
            self.large += 1;
            match self.large {
                12 | 48..=50 => {
                    self.dropped += 1;
                    return;
                }
                24 => {
                    self.held = Some(packet.to_vec());
                    return;
                }
                36 => {
                    send(packet);
                    self.duplicated += 1;
                }
                _ => {}
            }
        }
        send(packet);
        if let Some(bytes) = self.held.take() {
            send(&bytes);
            self.reordered += 1;
        }
    }

    fn verify(&self) {
        assert_eq!(
            (self.dropped, self.duplicated, self.reordered),
            (4, 1, 1),
            "{self:?}"
        );
    }
}

fn relay(socket: UdpSocket, server: SocketAddr, stop: mpsc::Receiver<()>) {
    let mut client = None;
    let mut upload = Direction::default();
    let mut download = Direction::default();
    let mut buf = vec![0; 65535];
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    while matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(datagram) => datagram,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => panic!("QUIC test relay receive failed: {e}"),
        };
        if from == server {
            download.forward(
                &socket,
                client.expect("server sent before client"),
                &buf[..n],
            );
        } else {
            assert!(from.ip().is_loopback());
            assert_eq!(*client.get_or_insert(from), from);
            upload.forward(&socket, server, &buf[..n]);
        }
    }
    upload.verify();
    download.verify();
}

#[test]
#[ignore = "requires CORDUIT_SING_BOX with TUIC v5 and both Hysteria versions"]
fn sing_box_recovers_streams_through_loss_reordering_and_duplication() {
    for origin in [IPV4_ORIGIN, IPV6_ORIGIN] {
        for kind in [
            OutboundType::Tuic,
            OutboundType::Hysteria,
            OutboundType::Hysteria2,
        ] {
            let (_server, mut cfg) = launch(kind, false, false, Some(origin));
            let socket = UdpSocket::bind(origin).unwrap();
            let addr = socket.local_addr().unwrap();
            let server = SocketAddr::new(addr.ip(), cfg.port.replace(addr.port()).unwrap());
            let proxy: Arc<dyn OutboundProxy> = match cfg.outbound_type {
                OutboundType::Tuic => {
                    let mut proxy = TuicOutbound::new(cfg).unwrap();
                    proxy.fixture_root = Some(CERT);
                    Arc::new(proxy)
                }
                OutboundType::Hysteria => {
                    let mut proxy = HysteriaOutbound::new(cfg).unwrap();
                    proxy.fixture_root = Some(CERT);
                    Arc::new(proxy)
                }
                OutboundType::Hysteria2 => {
                    let mut proxy = Hysteria2Outbound::new(cfg).unwrap();
                    proxy.fixture_root = Some(CERT);
                    Arc::new(proxy)
                }
                _ => unreachable!(),
            };
            std::thread::scope(|scope| {
                let (stop, stopped) = mpsc::channel();
                scope.spawn(move || relay(socket, server, stopped));
                verify_chain_entry(proxy, origin);
                drop(stop);
            });
        }
    }
}
