use super::*;
use crate::common::stream::SyncStream;
use crate::dns::engine_resolver::EngineDnsSettings;
use recurse_x::{Name, RData, Rcode, Record, RrClass, RrType};
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const HOST: &str = "cache.example";
const WAIT: Duration = Duration::from_secs(5);

fn resolver(ms: u64) -> Arc<EngineResolver> {
    Arc::new(
        EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["tcp://192.0.2.53#proxy=exit".into()],
            proxy_servers: vec!["127.0.0.1:9".into()],
            query_budget_ms: ms,
            max_ttl_cap: 25,
            ..Default::default()
        })
        .unwrap(),
    )
}

fn bind(engine: &EngineResolver, dial: Connector) {
    engine.bind_dns_dial(Arc::new(move |tag| {
        assert_eq!(tag.group, Some("exit"));
        Ok(DnsRoute::Pinned(dial.clone()))
    }));
}

// An in-memory DNS-over-TCP endpoint. Use a distinct reply for every tunnel
// so a stale answer or an unexpected new lookup is visible to the test.
struct Peer {
    request: Vec<u8>,
    response: Cursor<Vec<u8>>,
    last: u8,
    ttl: u32,
    rcode: Rcode,
}

fn peer(last: u8, ttl: u32) -> io::Result<Channel> {
    peer_status(last, ttl, Rcode::NOERROR)
}

fn peer_status(last: u8, ttl: u32, rcode: Rcode) -> io::Result<Channel> {
    Ok(Channel::Stream(Box::new(Peer {
        request: Vec::new(),
        response: Cursor::default(),
        last,
        ttl,
        rcode,
    })))
}

impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.request.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let length = u16::from_be_bytes(self.request[..2].try_into().unwrap());
        assert_eq!(usize::from(length), self.request.len() - 2);
        let mut msg = Message::parse(&self.request[2..]).unwrap();
        assert_eq!(msg.id, 0);
        assert!(!msg.flags.qr);
        let q = msg.question().unwrap();
        let address = Ipv4Addr::new(192, 0, 2, self.last);
        let record = Record {
            name: q.qname.clone(),
            rr_type: q.qtype,
            class: RrClass::IN,
            ttl: self.ttl,
            rdata: match q.qtype {
                RrType::A => RData::A(address),
                RrType::AAAA => RData::Aaaa(address.to_ipv6_mapped()),
                _ => panic!("unexpected question"),
            },
        };
        msg.flags.qr = true;
        msg.flags.ra = true;
        msg.flags.rcode = self.rcode;
        if self.rcode == Rcode::NOERROR {
            msg.answers.push(record);
        }
        let wire = msg.to_bytes().unwrap();
        let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
        frame.extend(wire);
        self.response = Cursor::new(frame);
        Ok(())
    }
}

impl Read for Peer {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.response.read(bytes)
    }
}

impl SyncStream for Peer {
    fn shutdown(&self, _: Shutdown) -> io::Result<()> {
        Ok(())
    }
}

fn v4(last: u8) -> [IpAddr; 1] {
    [IpAddr::from([192, 0, 2, last])]
}

#[test]
fn proxy_dns_clear_rebuilds_bootstrap_without_disturbing_the_listener() {
    let mut last = 0;
    let (port, _worker) = super::super::testing::spawn_udp_server(move |name| {
        assert_eq!(name, &Name::from_ascii("resolver.example").unwrap());
        last += 1;
        Some(Ipv4Addr::new(192, 0, 2, last))
    });
    let dns = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec!["tcp://resolver.example".into()],
        default_nameserver: vec![format!("127.0.0.1:{port}")],
        follow_outbound: true,
        query_budget_ms: 3000,
        ..Default::default()
    })
    .unwrap();
    let dial: Connector = Arc::new(|address, _| {
        let IpAddr::V4(ip) = address.ip() else {
            unreachable!()
        };
        peer(ip.octets()[3], 0)
    });
    dns.bind_dns_dial(Arc::new(move |_| Ok(DnsRoute::Pinned(dial.clone()))));
    let listener = dns.client_policy().unwrap();
    let query = Message::query(17, Name::from_ascii(HOST).unwrap(), RrType::A, true);
    let ask = || {
        listener.answer(&query, Ipv4Addr::LOCALHOST.into()).answers[0]
            .rdata
            .clone()
    };
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(1));
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(1));
    assert_eq!(ask(), RData::A(Ipv4Addr::new(192, 0, 2, 2)));
    dns.clear_memory_cache().unwrap();
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(3));
    assert_eq!(ask(), RData::A(Ipv4Addr::new(192, 0, 2, 2)));
}

#[test]
fn proxy_dns_per_dial_routes_do_not_share_results_even_with_a_retained_connector() {
    let dns = resolver(3000);
    let count = AtomicUsize::new(0);
    let dial: Connector =
        Arc::new(move |_, _| peer(count.fetch_add(1, Ordering::Relaxed) as u8 + 1, 60));
    dns.bind_dns_dial(Arc::new(move |_| Ok(DnsRoute::PerDial(dial.clone()))));
    for n in 1..=3 {
        assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(n));
    }
    assert!(
        dns.live.read().proxied.get().unwrap().endpoints[0]
            .get()
            .is_none()
    );
}

fn racing_resolver() -> EngineResolver {
    EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec!["tcp://192.0.2.1".into(), "tcp://192.0.2.2".into()],
        follow_outbound: true,
        query_budget_ms: 5000,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn proxy_dns_race_reserves_time_for_the_next_address_of_a_blocked_endpoint() {
    let dns = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec!["tcp://resolver.example".into(), "tcp://192.0.2.3".into()],
        host_lists: HashMap::from([("resolver.example".into(), vec![v4(1)[0], v4(2)[0]])]),
        follow_outbound: true,
        query_budget_ms: 1200,
        ..Default::default()
    })
    .unwrap();
    let (entered, started) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let blocked = Mutex::new(blocked);
    let (exited, done) = mpsc::channel();
    let first: Connector = Arc::new(move |_, cancel| {
        assert!(check_dns_recursion().is_err());
        entered.send(cancel.clone()).unwrap();
        blocked.lock().recv_timeout(WAIT).unwrap();
        exited.send(cancel.is_cancelled()).unwrap();
        peer(1, 60)
    });
    let next: Connector = Arc::new(|_, _| {
        assert!(check_dns_recursion().is_err());
        peer(2, 60)
    });
    dns.bind_dns_dial(Arc::new(move |dest| {
        if dest.index == 1 {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        assert_eq!(dest.domain, Some("resolver.example"));
        Ok(DnsRoute::Pinned(if dest.address.ip() == v4(1)[0] {
            first.clone()
        } else {
            assert_eq!(dest.address.ip(), v4(2)[0]);
            next.clone()
        }))
    }));
    thread::scope(|scope| {
        let lookup = scope.spawn(|| dns.resolve_ips(HOST, false));
        let first = started.recv_timeout(WAIT).unwrap();
        assert_eq!(lookup.join().unwrap().unwrap(), v4(2));
        assert!(first.is_cancelled());
        let tunnel = dns.dispatch.proxied.as_ref().unwrap();
        let end = Instant::now() + WAIT;
        let active = || {
            tunnel
                .slots
                .lock()
                .iter()
                .filter(|s| s.strong_count() > 0)
                .count()
        };
        while active() > 1 {
            assert!(Instant::now() < end);
            thread::yield_now();
        }
        assert_eq!(active(), 1);
        release.send(()).unwrap();
        assert!(done.recv_timeout(WAIT).unwrap());
        while active() > 0 {
            assert!(Instant::now() < end);
            thread::yield_now();
        }
    });
}

#[test]
fn proxy_dns_race_zero_capacity_does_not_allocate_a_cache_or_reuse_an_answer() {
    let dns = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec!["tcp://192.0.2.1".into(), "tcp://192.0.2.2".into()],
        follow_outbound: true,
        cache_size: 1,
        ..Default::default()
    })
    .unwrap();
    let calls = AtomicUsize::new(0);
    let dial: Connector =
        Arc::new(move |_, _| peer(calls.fetch_add(1, Ordering::Relaxed) as u8 + 1, 60));
    dns.bind_dns_dial(Arc::new(move |dest| {
        if dest.index == 0 {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok(DnsRoute::Pinned(dial.clone()))
    }));
    for n in 1..=3 {
        assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(n));
    }
    assert!(
        dns.live.read().proxied.get().unwrap().endpoints[1]
            .get()
            .is_none()
    );
}

#[test]
fn proxy_dns_race_skips_server_errors_preserves_negatives_and_recovers() {
    for code in [Rcode::SERVFAIL, Rcode::REFUSED, Rcode::NXDOMAIN] {
        let dns = racing_resolver();
        let (entered, started) = mpsc::channel();
        let started = Mutex::new(started);
        let first: Connector = Arc::new(move |_, _| {
            entered.send(()).unwrap();
            peer_status(0, 0, code)
        });
        let calls = AtomicUsize::new(0);
        let second: Connector = Arc::new(move |_, cancel| {
            started.lock().recv_timeout(WAIT).unwrap();
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            if cancel.wait(Duration::from_millis(100)) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            peer(2, 60)
        });
        dns.bind_dns_dial(Arc::new(move |destination| {
            Ok(DnsRoute::Pinned(if destination.index == 0 {
                first.clone()
            } else {
                second.clone()
            }))
        }));
        let request = Message::query(17, Name::from_ascii(HOST).unwrap(), RrType::A, true);
        let failed = dns.answer_record(&request);
        assert_eq!(failed.id, 17);
        assert_eq!(failed.flags.rcode, code);
        if code == Rcode::NXDOMAIN {
            assert_eq!(dns.answer_record(&request).flags.rcode, code);
        } else {
            assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(2));
        }
    }
}

#[test]
fn proxy_dns_race_coalesces_and_retirement_releases_callers_before_blocked_dials() {
    let dns = racing_resolver();
    let (entered, started) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let blocked = Mutex::new(blocked);
    let dial: Connector = Arc::new(move |_, cancel| {
        entered.send(()).unwrap();
        blocked.lock().recv_timeout(WAIT).unwrap();
        assert!(cancel.is_cancelled());
        peer(1, 60)
    });
    dns.bind_dns_dial(Arc::new(move |_| Ok(DnsRoute::Pinned(dial.clone()))));
    let key = QueryKey::from_message(&Message::query(
        0,
        Name::from_ascii(HOST).unwrap(),
        RrType::A,
        true,
    ))
    .unwrap();
    thread::scope(|scope| {
        let owner = scope.spawn(|| dns.resolve_ips(HOST, false));
        for _ in 0..2 {
            started.recv_timeout(WAIT).unwrap();
        }
        let joiner = scope.spawn(|| dns.resolve_ips(HOST, false));
        let caches = dns.live.read().proxied.get().unwrap().clone();
        for entry in &caches.endpoints {
            entry
                .get()
                .unwrap()
                .wait_for_joiners(&key, 1, Instant::now() + WAIT);
        }
        let start = Instant::now();
        dns.retire_writers();
        assert!(owner.join().unwrap().is_err());
        assert!(joiner.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(started.try_recv().is_err());
        let tunnel = dns.dispatch.proxied.as_ref().unwrap();
        let active = || {
            tunnel
                .slots
                .lock()
                .iter()
                .filter(|slot| slot.strong_count() != 0)
                .count()
        };
        while active() > 2 {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "waiter retained a permit"
            );
            thread::yield_now();
        }
        assert_eq!(active(), 2);
        for _ in 0..2 {
            release.send(()).unwrap();
        }
        while active() != 0 {
            assert!(start.elapsed() < WAIT);
            thread::yield_now();
        }
        for entry in &caches.endpoints {
            assert!(
                entry
                    .get()
                    .unwrap()
                    .cached(&key, transport::begin_dial())
                    .is_none()
            );
        }
    });
}

#[test]
fn proxy_dns_race_cancels_slow_endpoint_and_rechecks_winning_route() {
    use std::sync::atomic::AtomicBool;
    let dns = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec![
            "tcp://192.0.2.1".into(),
            "tcp://192.0.2.2".into(),
            "tcp://192.0.2.3".into(),
        ],
        follow_outbound: true,
        query_budget_ms: 5000,
        ..Default::default()
    })
    .unwrap();
    let (started, wait) = mpsc::channel();
    let (stopped, stopped_rx) = mpsc::channel();
    let wait = Mutex::new(wait);
    let changed = Arc::new(AtomicBool::new(false));
    let switched = changed.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let slow: Connector = Arc::new(move |_, cancel| {
        count.fetch_add(1, Ordering::Relaxed);
        started.send(()).unwrap();
        stopped.send(cancel.wait(WAIT)).unwrap();
        peer(1, 60)
    });
    let fast: Connector = Arc::new(move |_, _| {
        wait.lock().recv_timeout(WAIT).unwrap();
        peer(2, 60)
    });
    let replacement: Connector = Arc::new(|_, _| peer(3, 60));
    dns.bind_dns_dial(Arc::new(move |destination| {
        assert!(destination.group.is_none());
        match (destination.index, switched.load(Ordering::Relaxed)) {
            (0, false) => Ok(DnsRoute::Pinned(slow.clone())),
            (1, false) => Ok(DnsRoute::Pinned(fast.clone())),
            (1, true) => Ok(DnsRoute::Pinned(replacement.clone())),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }));
    let start = Instant::now();
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(2));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(stopped_rx.recv_timeout(WAIT).unwrap());
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(2));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    changed.store(true, Ordering::Relaxed);
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(3));
}

#[test]
fn proxy_dns_lru_and_failed_worker_do_not_poison_later_dials() {
    let dns = EngineResolver::from_settings(EngineDnsSettings {
        nameservers: vec!["tcp://192.0.2.53#proxy=exit".into()],
        proxy_servers: vec!["127.0.0.1:9".into()],
        cache_size: 2,
        query_budget_ms: 5000,
        ..Default::default()
    })
    .unwrap();
    let calls = AtomicUsize::new(0);
    bind(
        &dns,
        Arc::new(move |_, _| {
            let n = calls.fetch_add(1, Ordering::Relaxed);
            assert_ne!(n, 0, "injected dial failure");
            peer(n as u8, 60)
        }),
    );
    let start = Instant::now();
    assert_eq!(
        dns.resolve_ips(HOST, false).unwrap_err().kind(),
        io::ErrorKind::Other
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    for (name, n) in [
        (HOST, 1),
        ("b.example", 2),
        (HOST, 1),
        ("c.example", 3),
        (HOST, 1),
        ("b.example", 4),
    ] {
        assert_eq!(dns.resolve_ips(name, false).unwrap(), v4(n));
    }
}

#[test]
#[ignore = "changes the process network generation, run serially"]
fn proxy_dns_network_change_releases_joiners_before_the_old_dial_finishes() {
    let dns = resolver(5000);
    let calls = AtomicUsize::new(0);
    let (entered, started) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let (exited, done) = mpsc::channel();
    let blocked = Mutex::new(blocked);
    bind(
        &dns,
        Arc::new(move |_, token| {
            let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 2 {
                entered.send(()).unwrap();
                blocked.lock().recv_timeout(WAIT).unwrap();
                exited.send(token.is_cancelled()).unwrap();
            }
            peer(n as u8, 60)
        }),
    );
    assert_eq!(dns.resolve_ips("cached.example", false).unwrap(), v4(1));
    thread::scope(|scope| {
        let first = scope.spawn(|| dns.resolve_ips(HOST, false));
        started.recv_timeout(WAIT).unwrap();
        let other = scope.spawn(|| dns.resolve_ips(HOST, false));
        let query = Message::query(0, Name::from_ascii(HOST).unwrap(), RrType::A, true);
        let cache = dns.live.read().proxied.get().unwrap().clone();
        cache.endpoints[0].get().unwrap().wait_for_joiners(
            &QueryKey::from_message(&query).unwrap(),
            1,
            Instant::now() + WAIT,
        );
        let start = Instant::now();
        transport::network_changed();
        assert!(first.join().unwrap().is_err());
        assert!(other.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(3));
        assert_eq!(dns.resolve_ips("cached.example", false).unwrap(), v4(4));
        release.send(()).unwrap();
        assert!(done.recv_timeout(WAIT).unwrap());
        assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(3));
    });
}

#[test]
fn proxy_dns_cache_separates_keys_listener_and_flush_and_skips_zero_ttl() {
    let dns = resolver(3000);
    assert!(dns.resolve_ips(HOST, false).is_err());
    let calls = AtomicUsize::new(0);
    bind(
        &dns,
        Arc::new(move |_, _| {
            let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
            peer(n as u8, if n == 6 { 0 } else { 60 })
        }),
    );
    let first = dns.address_answer(HOST, false).unwrap();
    assert_eq!(first.addresses, v4(1));
    assert_eq!(first.ttl, 25);
    assert_eq!(dns.resolve_ips("CACHE.example.", false).unwrap(), v4(1));
    let v6 = dns.resolve_ips(HOST, true).unwrap();
    assert_eq!(v6[0].to_canonical(), v4(2)[0]);
    let mut query = Message::query(17, Name::from_ascii(HOST).unwrap(), RrType::A, true);
    let listener = dns.client_policy().unwrap();
    let client = Ipv4Addr::LOCALHOST.into();
    for (id, cd, dnssec, n) in [
        (17, false, false, 3),
        (18, false, false, 3),
        (19, true, false, 4),
        (20, false, true, 5),
    ] {
        query.id = id;
        query.flags.cd = cd;
        query.edns = dnssec.then(|| recurse_x::edns::Edns {
            dnssec_ok: true,
            ..recurse_x::edns::Edns::new(1232)
        });
        let answer = listener.answer(&query, client);
        assert_eq!(answer.id, id);
        assert_eq!(
            answer.answers[0].rdata,
            RData::A(Ipv4Addr::new(192, 0, 2, n))
        );
        assert_eq!(answer.answers[0].ttl, 25);
    }
    dns.clear_memory_cache().unwrap();
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(6));
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(7));
    assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(7));
}

#[test]
fn proxy_dns_late_answers_never_fill_a_new_cache_generation() {
    let dns = resolver(5000);
    let calls = AtomicUsize::new(0);
    let (entered, started) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let blocked = Mutex::new(blocked);
    bind(
        &dns,
        Arc::new(move |_, _| {
            let n = calls.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 {
                entered.send(()).unwrap();
                blocked.lock().recv_timeout(WAIT).unwrap();
            }
            peer(n as u8, 60)
        }),
    );
    thread::scope(|scope| {
        let first = scope.spawn(|| dns.resolve_ips(HOST, false));
        started.recv_timeout(WAIT).unwrap();
        dns.clear_memory_cache().unwrap();
        assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(2));
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap().unwrap(), v4(1));
        assert_eq!(dns.resolve_ips(HOST, false).unwrap(), v4(2));
    });
}

#[test]
fn proxy_dns_expired_and_retired_dials_keep_slots_until_nested_workers_exit() {
    for retire in [false, true] {
        let dns = resolver(if retire { 5000 } else { 300 });
        let tunnel = dns.dispatch.proxied.as_ref().unwrap();
        let held: Vec<_> = (1..MAX_EXCHANGES)
            .map(|_| tunnel.acquire().unwrap())
            .collect();
        let (entered, started) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let blocked = Arc::new(Mutex::new(blocked));
        let (exited, done) = mpsc::channel();
        let weak = Arc::downgrade(&dns);
        bind(
            &dns,
            Arc::new(move |_, cancel| {
                let weak = weak.clone();
                let blocked = blocked.clone();
                let exited = exited.clone();
                let entered = entered.clone();
                let token = cancel.clone();
                dispatch_lookup(move || {
                    let error = weak
                        .upgrade()
                        .unwrap()
                        .resolve_ips(HOST, false)
                        .unwrap_err();
                    assert!(error.to_string().contains("recursive"));
                    entered.send(()).unwrap();
                    blocked.lock().recv_timeout(WAIT).unwrap();
                    exited.send(token.is_cancelled()).unwrap();
                })?;
                assert!(cancel.wait(WAIT));
                peer(1, 60)
            }),
        );
        thread::scope(|scope| {
            let start = Instant::now();
            let lookup = scope.spawn(|| dns.resolve_ips(HOST, false));
            started.recv_timeout(WAIT).unwrap();
            if retire {
                dns.retire_writers();
            }
            let error = lookup.join().unwrap().unwrap_err();
            if !retire {
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            assert_eq!(
                tunnel.acquire().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            release.send(()).unwrap();
            assert!(done.recv_timeout(WAIT).unwrap());
        });
        let end = Instant::now() + WAIT;
        while tunnel.acquire().is_err() {
            assert!(Instant::now() < end);
            thread::yield_now();
        }
        drop(held);
    }
}
