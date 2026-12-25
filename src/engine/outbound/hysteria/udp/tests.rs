use super::*;
use crate::engine::outbound::UdpReplySink;
use std::net::UdpSocket;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, Ordering},
    mpsc,
};
use std::time::Duration;

fn frames(id: u32, target: &TargetAddr, data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    encode(id, target, data, 0, |frame| {
        out.push(frame);
        Ok(())
    })
    .unwrap();
    out
}

#[test]
fn v1_datagram_layout_limits_and_fragment_headers() {
    let domain = TargetAddr::Domain("a.b".into(), 443);
    let msg = frames(0x01234567, &domain, b"hi").pop().unwrap();
    assert!(std::ptr::eq(decode(&msg).unwrap().payload, &msg[17..]));
    assert_eq!(
        msg,
        [
            1, 35, 69, 103, 0, 3, b'a', b'.', b'b', 1, 187, 0, 0, 0, 1, 0, 2, b'h', b'i'
        ]
    );
    for end in 0..msg.len() {
        assert!(decode(&msg[..end]).is_err());
    }
    for (offset, invalid) in [(4, 255), (6, 255), (13, 1), (14, 0), (14, 2), (16, 1)] {
        let mut bad = msg.clone();
        bad[offset] = invalid;
        assert!(decode(&bad).is_err());
    }
    let empty = frames(0, &domain, b"");
    assert_eq!(empty.len(), 1);
    assert!(decode(&empty[0]).unwrap().payload.is_empty());
    for (target, limit) in [
        (TargetAddr::Ip("192.0.2.1:53".parse().unwrap()), 65_507),
        (TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap()), 65_527),
    ] {
        let data = vec![42; limit];
        let parts = frames(0, &target, &data);
        assert!(parts.len() > 1);
        for (i, bytes) in parts.iter().enumerate() {
            assert!(bytes.len() <= DATAGRAM);
            let part = decode(bytes).unwrap();
            assert_eq!(part.assoc_id, 0);
            assert_eq!(part.target.as_ref(), Some(&target));
            assert_ne!(part.packet_id, 0);
            assert_eq!(part.frag_id as usize, i);
            assert_eq!(part.frag_total as usize, parts.len());
        }
        assert!(encode(1, &target, &vec![0; limit + 1], 1, |_| panic!()).is_err());
    }
    for bad in [
        TargetAddr::Domain("".into(), 53),
        TargetAddr::Domain("x".repeat(256), 53),
        TargetAddr::Domain("x".into(), 0),
    ] {
        assert!(encode(1, &bad, b"", 1, |_| panic!()).is_err());
    }
}

// Replace only the QUIC carrier. The real Hysteria codec, association registry,
// receive loop, one-shot channels and sink delivery run on local sockets.
struct Loopback {
    sessions: Associations,
    socket: UdpSocket,
    next: AtomicU32,
    closed: AtomicBool,
}

impl UdpRelay for Loopback {
    type Reader = ();
    fn associations(&self) -> &Associations {
        &self.sessions
    }
    fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
    fn wait_input(&self, _: Duration) {
        std::thread::sleep(Duration::from_millis(1));
    }
    fn open_udp(
        &self,
        _: &TargetAddr,
        _: Instant,
    ) -> Result<(u32, Option<(QuicSendStream, QuicRecvStream)>)> {
        Ok((self.next.fetch_add(1, Ordering::Relaxed), None))
    }
    fn send_udp_until(&self, id: u32, target: &TargetAddr, data: &[u8], _: Instant) -> Result<()> {
        encode(id, target, data, 1, |frame| {
            self.socket.send(&frame)?;
            Ok(())
        })
    }
    fn poll(&self, _: &mut ()) -> Result<Option<ReceivedDatagram>> {
        let mut buf = [0; 1200];
        match self.socket.recv(&mut buf) {
            Ok(n) => Ok(Some(buf[..n].to_vec().into())),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn parse<'a>(&self, frame: &'a [u8]) -> Result<Packet<'a>> {
        decode(frame)
    }
}

const BUDGET: Duration = Duration::from_secs(3);

fn loopback() -> (Arc<Loopback>, UdpSocket) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.connect(socket.local_addr().unwrap()).unwrap();
    socket.connect(peer.local_addr().unwrap()).unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_read_timeout(Some(BUDGET)).unwrap();
    (
        Arc::new(Loopback {
            sessions: Associations::default(),
            socket,
            next: AtomicU32::new(0),
            closed: AtomicBool::new(false),
        }),
        peer,
    )
}

fn read_id(peer: &UdpSocket) -> u32 {
    let mut buf = [0; 1200];
    let n = peer.recv(&mut buf).unwrap();
    decode(&buf[..n]).unwrap().assoc_id
}

#[test]
fn loopback_reuses_sessions_isolates_sources_and_delivers_multiple_replies() {
    let (relay, peer) = loopback();
    let (tx, rx) = mpsc::channel();
    let sink =
        UdpReplySink::new(move |addr, bytes| tx.send((addr.clone(), bytes.to_vec())).unwrap());
    let a = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
    let b = TargetAddr::Ip("[2001:db8::2]:53".parse().unwrap());
    for (target, id) in [(&a, 0), (&b, 1), (&a, 0)] {
        relay
            .submit(target, b"query", &sink, Instant::now() + BUDGET)
            .unwrap();
        assert_eq!(read_id(&peer), id);
    }
    peer.send(&[0; 3]).unwrap();
    peer.send(&frames(0, &b, b"wrong source")[0]).unwrap();
    peer.send(&frames(2, &a, b"unknown ID")[0]).unwrap();
    let payload = vec![7; 2400];
    for frame in frames(0, &a, &payload).into_iter().rev() {
        peer.send(&frame).unwrap();
    }
    assert_eq!(rx.recv_timeout(BUDGET).unwrap(), (a.clone(), payload));
    for (id, target, data) in [(0, &a, &b""[..]), (1, &b, b"second")] {
        peer.send(&frames(id, target, data)[0]).unwrap();
        assert_eq!(
            rx.recv_timeout(BUDGET).unwrap(),
            (target.clone(), data.to_vec())
        );
    }
    drop(sink);
    peer.send(&frames(0, &a, b"late")[0]).unwrap();
    assert!(rx.recv_timeout(BUDGET).is_err());
}

#[test]
fn loopback_separates_sinks_and_rejects_duplicate_or_retired_session_ids() {
    let (relay, peer) = loopback();
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    let (tx, rx) = mpsc::channel();
    let make_sink = |owner: u8| {
        let tx = tx.clone();
        UdpReplySink::new(move |_, data| tx.send((owner, data.to_vec())).unwrap())
    };
    let first = make_sink(1);
    let second = make_sink(2);
    let submit = |sink| relay.submit(&target, b"query", sink, Instant::now() + BUDGET);
    submit(&first).unwrap();
    let id = read_id(&peer);
    relay.next.store(id, Ordering::Relaxed);
    assert!(submit(&second).is_err());
    submit(&second).unwrap();
    let other = read_id(&peer);
    assert_ne!(id, other);
    for (owner, session) in [(2, other), (1, id)] {
        peer.send(&frames(session, &target, &[owner])[0]).unwrap();
        assert_eq!(rx.recv_timeout(BUDGET).unwrap(), (owner, vec![owner]));
    }
    relay.unregister(id, Instant::now() + BUDGET);
    relay.next.store(id, Ordering::Relaxed);
    assert!(submit(&first).is_err());
    peer.send(&frames(id, &target, b"retired")[0]).unwrap();
    peer.send(&frames(other, &target, b"still active")[0])
        .unwrap();
    assert_eq!(
        rx.recv_timeout(BUDGET).unwrap(),
        (2, b"still active".to_vec())
    );
}

#[test]
#[cfg(panic = "unwind")]
fn loopback_callback_panic_retires_only_the_failed_association() {
    let (relay, peer) = loopback();
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    let (tx, rx) = mpsc::channel();
    let failures = tx.clone();
    let failed = UdpReplySink::new(move |_, _| {
        failures.send(false).unwrap();
        panic!("test callback");
    });
    let healthy = UdpReplySink::new(move |_, bytes| tx.send(bytes == b"ok").unwrap());
    let submit = |sink| {
        relay
            .submit(&target, b"query", sink, Instant::now() + BUDGET)
            .unwrap();
        read_id(&peer)
    };
    let bad = submit(&failed);
    let good = submit(&healthy);
    peer.send(&frames(bad, &target, b"fail")[0]).unwrap();
    assert!(!rx.recv_timeout(BUDGET).unwrap());
    peer.send(&frames(bad, &target, b"stale")[0]).unwrap();
    peer.send(&frames(good, &target, b"ok")[0]).unwrap();
    assert!(rx.recv_timeout(BUDGET).unwrap());
    assert_eq!(submit(&healthy), good);
    assert_ne!(submit(&failed), bad);
}

#[test]
fn concurrent_exchanges_accept_out_of_order_replies_while_a_sink_is_live() {
    let (relay, peer) = loopback();
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::new(move |_, bytes| tx.send(bytes.to_vec()).unwrap());
    let end = Instant::now() + BUDGET;
    relay.submit(&target, b"stream", &sink, end).unwrap();
    let live = read_id(&peer);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| relay.exchange(&target, b"a", end));
        let a = read_id(&peer);
        let second = scope.spawn(|| relay.exchange(&target, b"b", end));
        let b = read_id(&peer);
        for (id, data) in [(b, b"B"), (live, b"1"), (a, b"A"), (live, b"2")] {
            peer.send(&frames(id, &target, data)[0]).unwrap();
        }
        assert_eq!(first.join().unwrap().unwrap(), b"A");
        assert_eq!(second.join().unwrap().unwrap(), b"B");
        assert_eq!(rx.recv_timeout(BUDGET).unwrap(), b"1");
        assert_eq!(rx.recv_timeout(BUDGET).unwrap(), b"2");
    });
}

#[test]
fn loopback_timeout_discards_late_replies_and_close_wakes_waiters() {
    let (relay, peer) = loopback();
    let target = TargetAddr::Ip("192.0.2.1:53".parse().unwrap());
    let start = Instant::now();
    let delay = Duration::from_millis(150);
    assert!(relay.exchange(&target, b"first", start + delay).is_err());
    assert!(start.elapsed() >= delay && start.elapsed() < BUDGET);
    let old = read_id(&peer);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| relay.exchange(&target, b"second", Instant::now() + BUDGET));
        let id = read_id(&peer);
        assert_ne!(id, old);
        peer.send(&frames(old, &target, b"late")[0]).unwrap();
        peer.send(&frames(id, &target, b"current")[0]).unwrap();
        assert_eq!(worker.join().unwrap().unwrap(), b"current");
        let worker = scope.spawn(|| relay.exchange(&target, b"third", Instant::now() + BUDGET));
        read_id(&peer);
        let start = Instant::now();
        relay.closed.store(true, Ordering::Release);
        assert!(worker.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    });
}
