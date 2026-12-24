//! Run in a fresh process. The socket factory can be installed only once.
#![cfg(all(feature = "std", any(unix, windows)))]

use corduit::engine::outbound::{DirectOutbound, OutboundProxy, TargetAddr, UdpReplySink};
use courierust::courierust_net::outbound::{generation, network_changed};
use std::net::UdpSocket;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

#[test]
fn first_dns_initialization_preserves_udp_but_a_route_change_retires_it() {
    let timeout = Duration::from_secs(4);
    let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
    origin.set_read_timeout(Some(timeout)).unwrap();
    let target = TargetAddr::Ip(origin.local_addr().unwrap());
    let direct =
        DirectOutbound::new(nextjson::from_str(r#"{"type":"direct","tag":"udp"}"#).unwrap());
    let (tx, rx) = mpsc::channel();
    // Keep the old reader inside its callback until the late packet is queued.
    // Sending to a closed port can reset the origin socket on Windows.
    let gate = Arc::new(Mutex::new(()));
    let held = gate.lock().unwrap();
    let reader = gate.clone();
    let sink = UdpReplySink::new(move |_, data| {
        tx.send(data.to_vec()).unwrap();
        if data == b"before" {
            drop(reader.lock().unwrap());
        }
    });
    let receive = |expected: &[u8]| {
        let mut packet = [0; 16];
        let (n, peer) = origin.recv_from(&mut packet).unwrap();
        assert_eq!(&packet[..n], expected);
        peer
    };

    direct.udp_submit(&target, b"first", &sink).unwrap();
    let peer = receive(b"first");
    let initial = generation();
    corduit::dns::transport::install();
    assert_eq!(generation(), initial);
    assert!(direct.try_udp_submit(&target, b"same", &sink).unwrap());
    assert_eq!(receive(b"same"), peer);
    origin.send_to(b"before", peer).unwrap();
    assert_eq!(rx.recv_timeout(timeout).unwrap(), b"before");

    network_changed();
    assert!(!direct.try_udp_submit(&target, b"stale", &sink).unwrap());
    origin.send_to(b"late", peer).unwrap();
    direct.udp_submit(&target, b"new", &sink).unwrap();
    let replacement = receive(b"new");
    assert_ne!(replacement, peer);
    drop(held);
    origin.send_to(b"after", replacement).unwrap();
    assert_eq!(rx.recv_timeout(timeout).unwrap(), b"after");
    direct.disconnect().unwrap();
}
