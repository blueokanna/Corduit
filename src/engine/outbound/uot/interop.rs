use super::{TargetAddr, UdpReplySink};
use crate::engine::outbound::OutboundProxy;
use std::net::UdpSocket;
use std::sync::mpsc;
use std::time::Duration;

pub(in crate::engine::outbound) fn check_remote_name(
    proxy: &dyn OutboundProxy,
    origin: &UdpSocket,
) {
    const WAIT: Duration = Duration::from_secs(5);
    origin.set_read_timeout(Some(WAIT)).unwrap();
    let address = origin.local_addr().unwrap();
    let name = if address.is_ipv4() {
        "v4.test"
    } else {
        "v6.test"
    };
    let target = TargetAddr::Domain(name.into(), address.port());
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::with_source_preference(
        Default::default(),
        crate::engine::outbound::ReplyAddress::RequireIp,
        move |addr, body| {
            let _ = tx.send((addr.clone(), body.to_vec()));
        },
    );
    let mut mapping = None;
    for sequence in [1, 2] {
        proxy.udp_submit(&target, &[sequence], &sink).unwrap();
        let mut buf = [0; 32];
        let (n, peer) = origin.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[sequence]);
        assert_eq!(*mapping.get_or_insert(peer), peer);
        for part in [1, 2] {
            origin.send_to(&[sequence, part], peer).unwrap();
            assert_eq!(
                rx.recv_timeout(WAIT).unwrap(),
                (TargetAddr::Ip(address), vec![sequence, part]),
                "{target}"
            );
        }
    }
}

/// Keep both clients live against the same origin. Reply in reverse order to
/// detect implementations that deliver everything to the most recent sender.
pub(in crate::engine::outbound) fn check_associations(
    proxy: &dyn OutboundProxy,
    origin: &UdpSocket,
) {
    const WAIT: Duration = Duration::from_secs(8);
    origin.set_read_timeout(Some(WAIT)).unwrap();
    let target = TargetAddr::Ip(origin.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let sinks = [0u8, 1].map(|client| {
        let tx = tx.clone();
        UdpReplySink::new(move |addr, payload| {
            let _ = tx.send((client, addr.clone(), payload.to_vec()));
        })
    });
    drop(tx);
    let mut sources = [None; 2];
    for sequence in [1, 2] {
        for (client, sink) in sinks.iter().enumerate() {
            let body = [client as u8, sequence];
            proxy.udp_submit(&target, &body, sink).unwrap();
            let mut buf = [0; 32];
            let (len, source) = origin.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len], body);
            assert_eq!(*sources[client].get_or_insert(source), source);
        }
        assert_ne!(sources[0], sources[1]);
        for part in [0, 1] {
            for client in [1u8, 0] {
                let payload = [client, sequence, part];
                origin
                    .send_to(&payload, sources[client as usize].unwrap())
                    .unwrap();
                let (recipient, from, data) = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(recipient, client);
                assert_eq!(from, target);
                assert_eq!(data, payload);
            }
        }
    }
}
