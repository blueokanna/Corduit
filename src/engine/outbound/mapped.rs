//! Apply explicit IP pins only to the final destination sent through a proxy.
//! Call inside the dial scope so lookup and transport use the same profile.
use super::{ReplyAddress, TargetAddr, UdpReplySink};
use crate::common::lru::LruCache;
use crate::common::socket::DialContext;
use crate::engine::error::Result;
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;

fn choose(ips: &[IpAddr], port: u16) -> Result<SocketAddr> {
    let index = if ips.len() == 1 {
        0
    } else {
        getrandom::u64().map_err(std::io::Error::other)? % ips.len() as u64
    };
    Ok(SocketAddr::new(ips[index as usize], port))
}

pub(super) fn destination(target: &TargetAddr) -> Result<Option<TargetAddr>> {
    let TargetAddr::Domain(host, port) = target else {
        return Ok(None);
    };
    DialContext::current()
        .with_proxy_addresses(host, |ips| choose(ips, *port).map(TargetAddr::Ip))
        .transpose()
}

// A separate recipient per original name prevents two domains mapped to the
// same IP and port from stealing each other's replies. Sessions hold it weakly.
// The cache key also controls delivery. A reader that already upgraded the
// recipient cannot deliver through an evicted key.
type Entries = LruCache<Arc<TargetAddr>, (SocketAddr, Arc<UdpReplySink>)>;
pub(super) type Associations = Mutex<Entries>;

fn existing(
    entries: &mut Entries,
    target: &TargetAddr,
    ips: &[IpAddr],
) -> Option<(SocketAddr, Arc<UdpReplySink>)> {
    let entry = entries.get(target)?;
    if ips.contains(&entry.0.ip()) {
        return Some(entry.clone());
    }
    entries.pop(target);
    None
}

fn association(
    sink: &Arc<UdpReplySink>,
    target: &TargetAddr,
    ips: &[IpAddr],
) -> Result<(SocketAddr, Arc<UdpReplySink>)> {
    let mut entries = sink
        .mapped
        .get_or_init(|| Box::new(Mutex::new(LruCache::new(NonZeroUsize::new(256).unwrap()))))
        .lock();
    if let Some(entry) = existing(&mut entries, target, ips) {
        return Ok(entry);
    }
    let address = choose(ips, target.port())?;
    let owner = Arc::downgrade(sink);
    let name = Arc::new(target.clone());
    let original = Arc::downgrade(&name);
    let recipient = Arc::new(UdpReplySink {
        deliver: Arc::new(move |source, data| {
            if let Some(sink) = owner.upgrade()
                && let Some(original) = original.upgrade()
                && super::udp_sessions::matches_source(&TargetAddr::Ip(address), source)
            {
                // The recipient already accounted for the download.
                (sink.deliver)(sink.reply_source(&original, source), data);
            }
        }),
        tracker: sink.tracker.clone(),
        address: ReplyAddress::RequireIp,
        cancel: sink.cancel.clone(),
        mapped: Default::default(),
        #[cfg(any(unix, windows))]
        nonblocking: sink.nonblocking,
    });
    entries.put(name, (address, recipient.clone()));
    Ok((address, recipient))
}

pub(super) fn submit<T>(
    target: &TargetAddr,
    sink: &Arc<UdpReplySink>,
    send: impl FnOnce(&TargetAddr, &Arc<UdpReplySink>) -> Result<T>,
) -> Result<T> {
    if let TargetAddr::Domain(host, _) = target {
        if let Some(mapped) =
            DialContext::current().with_proxy_addresses(host, |ips| association(sink, target, ips))
        {
            let (address, recipient) = mapped?;
            return send(&TargetAddr::Ip(address), &recipient);
        }
        if let Some(entries) = sink.mapped.get() {
            entries.lock().pop(target);
        }
    }
    send(target, sink)
}

/// The packet loop may only reuse a ready association. Admission, random
/// address selection and lock contention belong on the blocking worker.
pub(super) fn try_submit(
    target: &TargetAddr,
    sink: &Arc<UdpReplySink>,
    send: impl FnOnce(&TargetAddr, &Arc<UdpReplySink>) -> Result<bool>,
) -> Result<bool> {
    if let TargetAddr::Domain(host, _) = target {
        let mapped = DialContext::current().with_proxy_addresses(host, |ips| {
            let mut entries = sink.mapped.get()?.try_lock()?;
            existing(&mut entries, target, ips)
        });
        match mapped {
            Some(Some((address, recipient))) => return send(&TargetAddr::Ip(address), &recipient),
            Some(None) => return Ok(false),
            None => {
                if let Some(entries) = sink.mapped.get() {
                    let Some(mut entries) = entries.try_lock() else {
                        return Ok(false);
                    };
                    entries.pop(target);
                }
            }
        }
    }
    send(target, sink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::socket::HostResolver;
    use crate::common::stream::BoxStream;
    use crate::engine::connection_tracker::ConnectionTracker;
    use crate::engine::outbound::{OutboundProxy, metered::MeteredOutbound};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::Duration;

    struct Pins(Vec<IpAddr>);
    impl HostResolver for Pins {
        fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
            panic!("unexpected DNS lookup")
        }
        fn proxy_addresses(&self, _: &str) -> Option<&[IpAddr]> {
            Some(&self.0)
        }
    }

    fn dial(ips: &[u8]) -> DialContext {
        let pins = Pins(ips.iter().map(|&n| IpAddr::from([192, 0, 2, n])).collect());
        DialContext::new(Some(Arc::new(pins)), false)
    }

    #[test]
    fn mapped_udp_reuses_only_live_choices_and_never_blocks_the_packet_loop() {
        let target = TargetAddr::Domain("api.test".into(), 443);
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::with_source_preference(
            Arc::new(ConnectionTracker::new()),
            ReplyAddress::RequireIp,
            move |source, _| tx.send(source.clone()).unwrap(),
        );
        let miss =
            || assert!(!try_submit(&target, &sink, |_, _| panic!("unexpected send")).unwrap());
        let open = || {
            submit(&target, &sink, |wire, recipient| {
                Ok((wire.clone(), recipient.clone()))
            })
            .unwrap()
        };
        let (first, old) = dial(&[1, 2]).scope(|| {
            miss();
            assert!(sink.mapped.get().is_none());
            let (wire, recipient) = open();
            let guard = sink.mapped.get().unwrap().lock();
            miss();
            drop(guard);
            assert!(
                try_submit(&target, &sink, |addr, cached| {
                    assert_eq!(addr, &wire);
                    assert!(Arc::ptr_eq(cached, &recipient));
                    assert!(sink.mapped.get().unwrap().try_lock().is_some());
                    Ok(true)
                })
                .unwrap()
            );
            (wire, recipient)
        });
        old.deliver(&first, b"ok");
        assert_eq!(rx.try_recv().unwrap(), first);
        let (second, current) = dial(&[3]).scope(|| {
            miss();
            open()
        });
        assert_ne!(second, first);
        old.deliver(&first, b"late");
        current.deliver(&first, b"wrong address");
        current.deliver(&second, b"new");
        assert_eq!(rx.try_recv().unwrap(), second);
        let (wire, raw) = dial(&[]).scope(open);
        assert_eq!(wire, target);
        assert!(Arc::ptr_eq(&raw, &sink));
        current.deliver(&second, b"revoked");
        assert!(rx.try_recv().is_err());
        assert!(sink.mapped.get().unwrap().lock().is_empty());
    }

    #[test]
    fn concurrent_first_packets_share_an_entry_and_eviction_retires_its_callback() {
        let target = TargetAddr::Domain("shared.test".into(), 53);
        let sink = UdpReplySink::new(|_, _| panic!("retired callback"));
        let context = dial(&[1, 2, 3]);
        let open = |target: &TargetAddr| {
            context.scope(|| {
                submit(target, &sink, |wire, recipient| {
                    Ok((wire.clone(), recipient.clone()))
                })
                .unwrap()
            })
        };
        let barrier = std::sync::Barrier::new(8);
        let (wire, recipient) = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        open(&target)
                    })
                })
                .collect();
            let mut results = workers.into_iter().map(|w| w.join().unwrap());
            let first = results.next().unwrap();
            for (addr, sink) in results {
                assert_eq!(first.0, addr);
                assert!(Arc::ptr_eq(&first.1, &sink));
            }
            first
        });
        for port in 100..356 {
            open(&TargetAddr::Domain("shared.test".into(), port));
        }
        assert_eq!(sink.mapped.get().unwrap().lock().len(), 256);
        recipient.deliver(&wire, b"evicted");
        let (_, new) = open(&target);
        assert!(!Arc::ptr_eq(&recipient, &new));
        let weak = Arc::downgrade(&sink);
        drop(sink);
        assert!(weak.upgrade().is_none());
        new.deliver(&wire, b"closed");
    }

    struct Relay(mpsc::Sender<TargetAddr>);
    impl OutboundProxy for Relay {
        fn tag(&self) -> &str {
            "owned-relay"
        }
        fn connect(&self) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            Ok(())
        }
        fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
            unreachable!()
        }
        fn relay_tcp(&self, _: BoxStream, target: TargetAddr) -> Result<()> {
            self.0.send(target).unwrap();
            Ok(())
        }
        fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
            self.0.send(target.clone()).unwrap();
            Ok(data.to_vec())
        }
    }

    #[test]
    fn protocol_owned_tcp_relays_and_single_datagrams_respect_direct_scope() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = TargetAddr::Domain("remote.test".into(), 80);
        let mapped = TargetAddr::Ip("192.0.2.1:80".parse().unwrap());
        for (direct, expected) in [(false, &mapped), (true, &target)] {
            let (tx, rx) = mpsc::channel();
            let proxy = MeteredOutbound::new(
                Arc::new(Relay(tx)),
                direct,
                Arc::new(ConnectionTracker::new()),
                dial(&[1]),
            );
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (_server, _) = listener.accept().unwrap();
            proxy.relay_tcp(Box::new(client), target.clone()).unwrap();
            assert_eq!(&rx.try_recv().unwrap(), expected);
            assert_eq!(proxy.relay_udp_packet(&target, b"udp").unwrap(), b"udp");
            assert_eq!(&rx.try_recv().unwrap(), expected);
        }
    }
}
