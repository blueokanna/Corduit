use super::*;
use crate::common::stream::{BoxStream, SyncStream};
use crate::engine::outbound::UdpReplySink;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::AtomicBool;

const V4: &str = "http://192.0.2.1/check";
const V6: &str = "http://[2001:db8::1]/check";
const WEB: &str = "https://web.test/check";
const CDN: &str = "https://cdn.test/check";

#[derive(Default)]
struct Proxy {
    name: &'static str,
    probes: RwLock<HashMap<&'static str, u64>>,
    checks: AtomicUsize,
    calls: AtomicUsize,
    udp: AtomicBool,
    fail: AtomicBool,
    reject_tls: AtomicBool,
}

impl Proxy {
    fn send(&self) -> Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err(Error::network("failed after consuming payload"));
        }
        Ok(())
    }
}

impl OutboundProxy for Proxy {
    fn tag(&self) -> &str {
        self.name
    }
    fn connect(&self) -> Result<()> {
        Ok(())
    }
    fn disconnect(&self) -> Result<()> {
        Ok(())
    }
    fn supports_udp(&self) -> bool {
        self.udp.load(Ordering::Relaxed)
    }
    fn relay_tcp(&self, mut inbound: BoxStream, _: TargetAddr) -> Result<()> {
        let mut payload = [0; 3];
        inbound.read_exact(&mut payload)?;
        assert_eq!(&payload, b"abc");
        self.send()
    }
    fn relay_udp_packet(&self, _: &TargetAddr, _: &[u8]) -> Result<Vec<u8>> {
        self.send()?;
        Ok(vec![])
    }
    fn test_http_latency(&self, url: &str, _: Duration) -> Result<Duration> {
        self.checks.fetch_add(1, Ordering::Relaxed);
        if self.reject_tls.load(Ordering::Relaxed) && url == WEB {
            return Err(Error::Tls {
                message: "certificate refused".into(),
                source: None,
            });
        }
        self.probes
            .read()
            .get(url)
            .copied()
            .map(Duration::from_millis)
            .ok_or_else(|| Error::network("unreachable"))
    }
}

struct Payload(io::Cursor<Vec<u8>>);
impl Read for Payload {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl Write for Payload {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl SyncStream for Payload {
    fn shutdown(&self, _: std::net::Shutdown) -> io::Result<()> {
        Ok(())
    }
}

fn payload() -> BoxStream {
    Box::new(Payload(io::Cursor::new(b"abc".to_vec())))
}

fn build(urls: &[&str]) -> Result<GroupOutbound> {
    let mut config: OutboundConfig = nextjson::from_str(
        r#"{"type":"load-balance","tag":"G","outbounds":["A","B"],"strategy":" Smart "}"#,
    )
    .unwrap();
    config.options.insert(
        "urls".into(),
        nextjson::Value::from(
            urls.iter()
                .map(|s| nextjson::Value::from(s.to_string()))
                .collect::<Vec<_>>(),
        ),
    );
    GroupOutbound::new(config, Default::default())
}

fn fixture() -> (GroupOutbound, Arc<Proxy>, Arc<Proxy>) {
    let group = build(&[V4, V6, WEB, CDN]).unwrap();
    let proxy = |name, samples: [(&'static str, u64); 4]| {
        let proxy = Arc::new(Proxy {
            name,
            probes: RwLock::new(samples.into()),
            udp: AtomicBool::new(true),
            ..Default::default()
        });
        group.registry.write().insert(name.into(), proxy.clone());
        proxy
    };
    let a = proxy("A", [(V4, 10), (V6, 90), (WEB, 10), (CDN, 80)]);
    let b = proxy("B", [(V4, 50), (V6, 5), (WEB, 70), (CDN, 50)]);
    group.probe_all();
    (group, a, b)
}

fn host(name: &str) -> TargetAddr {
    TargetAddr::new_domain(name.to_owned(), 443)
}
fn pick(group: &GroupOutbound, target: &TargetAddr) -> String {
    group.primary_for(Some(target)).unwrap()
}

#[test]
fn a_tls_denial_discards_the_whole_probe_round_for_that_member() {
    let (group, a, b) = fixture();
    let smart = group.smart.as_ref().unwrap();
    let before = smart.state.read().members[0].measured_at;
    let checks = a.checks.load(Ordering::Relaxed);
    a.probes.write().clear();
    a.reject_tls.store(true, Ordering::Relaxed);
    for _ in 0..3 {
        group.probe_all();
    }
    assert_eq!(smart.state.read().members[0].measured_at, before);
    assert_eq!(group.health.read()["A"].consecutive_failures, 0);
    assert_eq!(a.checks.load(Ordering::Relaxed) - checks, 9);
    assert_eq!(b.checks.load(Ordering::Relaxed), 16);
    assert_eq!(pick(&group, &host("web.test")), "A");
    let mut ordinary = group.config.clone();
    ordinary.outbound_type = crate::engine::config::OutboundType::Fallback;
    ordinary.options.remove("urls");
    ordinary.options.remove("strategy");
    ordinary.options.insert("url".into(), WEB.into());
    let ordinary = GroupOutbound::new(ordinary, group.registry.clone()).unwrap();
    ordinary.probe_all();
    assert!(!ordinary.health.read().contains_key("A"));
    assert!(ordinary.health.read().contains_key("B"));
}

#[test]
fn chooses_by_service_then_family_and_does_not_let_partial_failure_retire_a_member() {
    let (group, a, b) = fixture();
    assert_eq!(pick(&group, &host("WEB.test.")), "A");
    assert_eq!(pick(&group, &host("cdn.test")), "B");
    assert_eq!(pick(&group, &host("unknown.test")), "A");
    assert_eq!(pick(&group, &host("::ffff:192.0.2.10")), "A");
    assert_eq!(
        pick(
            &group,
            &TargetAddr::new_ip("[2001:db8::2]:123".parse().unwrap())
        ),
        "B"
    );
    a.probes.write().remove(CDN);
    b.probes.write().remove(V4);
    for _ in 0..2 {
        group.probe_all();
    }
    assert_eq!(pick(&group, &host("unknown.test")), "B");
    assert_eq!(pick(&group, &host("web.test")), "A");
    assert_eq!(pick(&group, &host("192.0.2.10")), "A");
    assert_eq!(pick(&group, &host("2001:db8::2")), "B");
    assert!(group.health.read().values().all(|h| h.is_available()));
    a.probes.write().clear();
    group.probe_all();
    assert_eq!(group.health.read()["A"].consecutive_failures, 1);
    group.probe_all();
    assert!(!group.health.read()["A"].is_available());
    a.probes.write().insert(WEB, 5);
    group.probe_all();
    assert_eq!(pick(&group, &host("web.test")), "A");
}

#[test]
fn failed_tcp_is_consumed_once_and_only_future_matching_connections_move() {
    let (group, a, b) = fixture();
    let target = host("web.test");
    a.fail.store(true, Ordering::Relaxed);
    assert!(group.relay_tcp(payload(), target.clone()).is_err());
    assert_eq!(a.calls.load(Ordering::Relaxed), 1);
    assert_eq!(b.calls.load(Ordering::Relaxed), 0);
    group.probe_all();
    assert_eq!(pick(&group, &target), "B");
    assert_eq!(
        pick(&group, &TargetAddr::new_domain("web.test".into(), 8443)),
        "A"
    );
    group.relay_tcp(payload(), target).unwrap();
    assert_eq!(b.calls.load(Ordering::Relaxed), 1);
    assert!(
        group
            .smart
            .as_ref()
            .unwrap()
            .active
            .iter()
            .all(|v| v.load(Ordering::Relaxed) == 0)
    );
}

#[test]
fn udp_pins_separate_numeric_replies_from_one_shot_adapters() {
    use crate::engine::outbound::group::udp::Delivery;
    use crate::engine::outbound::{DirectOutbound, ReplyAddress};
    let (group, one_shot, _) = fixture();
    let name = host("web.test");
    let tracker = Arc::new(crate::engine::connection_tracker::ConnectionTracker::new());
    let strict =
        UdpReplySink::with_source_preference(tracker.clone(), ReplyAddress::RequireIp, |_, _| {
            panic!("name cannot be sent to an IP-only client")
        });
    assert!(!group.accepts_udp_domain(true));
    assert!(group.udp_submit(&name, b"skipped", &strict).is_err());
    assert!(one_shot.udp_submit(&name, b"skipped", &strict).is_err());
    assert_eq!(one_shot.calls.load(Ordering::Relaxed), 0);
    strict.deliver(&name, b"ignored");
    strict.deliver_direct(&name, b"ignored");
    assert_eq!(tracker.total_download(), 0);
    assert_eq!(tracker.route_totals(), (0, 0, 0, 0));
    let direct = DirectOutbound::new(nextjson::from_str(r#"{"type":"direct","tag":"B"}"#).unwrap());
    group.registry.write().insert("B".into(), Arc::new(direct));
    let select = |delivery| {
        group
            .with_udp(&name, delivery, |node| Ok(node.tag().to_owned()))
            .unwrap()
    };
    assert_eq!(select(Delivery::Submit), "A");
    assert_eq!(select(Delivery::IpReply), "B");
    assert_eq!(select(Delivery::Submit), "A");
    assert_eq!(select(Delivery::IpReply), "B");
    let failed: Result<()> = group.with_udp(&name, Delivery::IpReply, |node| {
        assert_eq!(node.tag(), "B");
        Err(Error::network("reply address unavailable"))
    });
    assert!(failed.is_err());
    assert!(
        group
            .with_udp(&name, Delivery::IpReply, |_| Ok(()))
            .is_err()
    );
    one_shot.udp.store(false, Ordering::Relaxed);
    assert_eq!(select(Delivery::Submit), "B");
    assert!(
        group
            .with_udp(&name, Delivery::IpReply, |_| Ok(()))
            .is_err()
    );
    one_shot.udp.store(true, Ordering::Relaxed);
    group.registry.write().insert("B".into(), one_shot.clone());
    assert!(group.udp_submit(&name, b"retired", &strict).is_err());
    assert_eq!(one_shot.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn udp_uses_capable_members_keeps_affinity_and_never_replays_or_invents_direct() {
    let (group, a, b) = fixture();
    let target = host("web.test");
    let sink = UdpReplySink::new(|_, _| panic!("no reply expected"));
    a.udp.store(false, Ordering::Relaxed);
    assert!(group.supports_udp());
    group.udp_submit(&target, b"first", &sink).unwrap();
    a.udp.store(true, Ordering::Relaxed);
    b.fail.store(true, Ordering::Relaxed);
    assert!(group.relay_udp_packet(&target, b"second").is_err());
    assert_eq!(a.calls.load(Ordering::Relaxed), 0);
    assert_eq!(b.calls.load(Ordering::Relaxed), 2);
    a.fail.store(true, Ordering::Relaxed);
    assert!(group.udp_submit(&target, b"third", &sink).is_err());
    assert_eq!(pick(&group, &target), "A");
    let direct = Arc::new(Proxy {
        name: "DIRECT",
        udp: AtomicBool::new(true),
        ..Default::default()
    });
    group
        .registry
        .write()
        .insert("DIRECT".into(), direct.clone());
    assert!(group.relay_udp_packet(&target, b"fourth").is_err());
    assert_eq!(a.calls.load(Ordering::Relaxed), 1);
    assert_eq!(b.calls.load(Ordering::Relaxed), 2);
    group.registry.write().retain(|k, _| k == "DIRECT");
    assert!(!group.supports_udp());
    assert!(group.relay_tcp(payload(), target).is_err());
    assert_eq!(direct.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn cooldown_backs_off_recovers_and_isolates_families_and_transports() {
    let (group, _, _) = fixture();
    let smart = group.smart.as_ref().unwrap();
    let now = Instant::now();
    let route = |name| Route::new(&host(name), false);
    let choose = |r, seconds| {
        smart
            .choose(&group, Some(r), now + Duration::from_secs(seconds))
            .unwrap()
            .0
    };
    let first = route("2001:db8::10");
    let other = route("2001:db8::11");
    smart.report(1, first, false, now);
    assert_eq!(choose(first, 4), 0);
    assert_eq!(choose(first, 5), 1);
    smart.report(1, first, false, now + Duration::from_secs(5));
    assert_eq!(choose(first, 14), 0);
    assert_eq!(choose(other, 14), 1);
    smart.report(1, other, false, now + Duration::from_secs(14));
    assert_eq!(choose(route("2001:db8::12"), 15), 0);
    assert_eq!(choose(Route { udp: true, ..first }, 15), 1);
    assert_eq!(choose(route("cdn.test"), 15), 1);
    assert_eq!(choose(first, 44), 1);
    smart.report(1, first, true, now + Duration::from_secs(44));
    assert!(!smart.state.read().failures.contains(&(1, first)));
}

#[test]
fn a_queued_datagram_cannot_heal_an_outage_or_keep_a_degraded_family_pinned() {
    let (group, _, _) = fixture();
    let smart = group.smart.as_ref().unwrap();
    let now = Instant::now();
    let route = |ip| Route::new(&host(ip), true);
    let pinned = route("2001:db8::20");
    let failed = route("2001:db8::21");
    smart.submitted(1, pinned, now);
    smart.report(1, failed, false, now);
    smart.report(1, route("2001:db8::22"), false, now);
    smart.submitted(1, failed, now);
    smart.submitted(1, pinned, now);
    assert!(smart.state.read().failures.contains(&(1, failed)));
    assert_eq!(smart.choose(&group, Some(pinned), now).unwrap().0, 0);
    assert_eq!(
        smart
            .choose(&group, Some(pinned), now + FAMILY_WINDOW)
            .unwrap()
            .0,
        1
    );
}

#[test]
fn large_idle_groups_allocate_no_per_member_failure_history() {
    let group = build(&[WEB]).unwrap();
    let smart = Smart::new(&group.config, WEB, Duration::from_secs(3), 10_000).unwrap();
    let state = smart.state.read();
    assert_eq!(state.members.len(), 10_000);
    assert!(size_of::<Member>() <= 40);
    assert!(state.members.iter().all(|member| member.samples.is_empty()));
    assert!(state.recent.is_empty());
    drop(state);
    let route = Route::new(&host("192.0.2.10"), true);
    let now = Instant::now();
    for i in 0..=MAX_FAILURES {
        smart.report(i, route, false, now);
    }
    let state = smart.state.read();
    assert_eq!(state.recent.len(), MAX_FAILURES);
    assert!(!state.recent.contains(&(0, Family::V4, true)));
    drop(state);
    smart.report(1, route, true, now);
    assert_eq!(smart.state.read().recent.len(), MAX_FAILURES - 1);
}

#[test]
fn bounded_history_evicts_old_entries_and_probes_do_not_overlap() {
    let (group, a, _) = fixture();
    let smart = group.smart.as_ref().unwrap();
    let now = Instant::now();
    let first = Route::new(&host("example.test"), true);
    for port in 0..=MAX_FAILURES {
        let r = Route {
            port: port as u16,
            ..first
        };
        smart.report(0, r, false, now);
        smart.report(1, r, true, now);
    }
    let state = smart.state.read();
    assert_eq!(state.failures.len(), MAX_FAILURES);
    assert_eq!(state.udp_pins.len(), MAX_UDP_PINS);
    assert!(!state.failures.contains(&(0, Route { port: 0, ..first })));
    drop(state);
    let _busy = smart.probing.lock();
    group.probe_all();
    assert_eq!(a.checks.load(Ordering::Relaxed), 4);
}

#[test]
fn an_expired_low_latency_sample_yields_to_a_recent_probe() {
    let (group, _, _) = fixture();
    let smart = group.smart.as_ref().unwrap();
    let route = Route::new(&host("web.test"), false);
    let now = Instant::now();
    assert_eq!(smart.choose(&group, Some(route), now).unwrap().0, 0);
    let later = now + group.probe_interval * 4 + FAMILY_WINDOW;
    smart.state.write().members[1].measured_at = Some(later);
    assert_eq!(smart.choose(&group, Some(route), later).unwrap().0, 1);
}

#[test]
fn active_relays_and_latency_spikes_affect_ties_without_recording_relay_duration() {
    let (group, a, _) = fixture();
    let smart = group.smart.as_ref().unwrap();
    let target = host("unknown.test");
    let active: Vec<_> = (0..2).map(|_| smart.start_relay(0)).collect();
    assert_eq!(pick(&group, &target), "B");
    drop(active);
    assert_eq!(pick(&group, &target), "A");
    a.probes.write().insert(WEB, 110);
    group.probe_all();
    assert_eq!(pick(&group, &host("web.test")), "A");
    assert_eq!(pick(&group, &target), "B");
}

#[test]
fn single_url_and_duplicate_member_cannot_bypass_cooldown() {
    let config: OutboundConfig = nextjson::from_str(
        r#"{"type":"load-balance","tag":"G","outbounds":["A","A"],"strategy":"smart","url":"https://web.test/check"}"#,
    ).unwrap();
    let group = GroupOutbound::new(config, Default::default()).unwrap();
    let proxy = Arc::new(Proxy {
        name: "A",
        probes: RwLock::new([(WEB, 10)].into()),
        fail: AtomicBool::new(true),
        ..Default::default()
    });
    group.registry.write().insert("A".into(), proxy.clone());
    group.probe_all();
    assert_eq!(
        group.member_latencies()["A"],
        Some(Duration::from_millis(10))
    );
    assert_eq!(proxy.checks.load(Ordering::Relaxed), 1);
    assert!(group.relay_tcp(payload(), host("web.test")).is_err());
    assert!(group.relay_tcp(payload(), host("WEB.test.")).is_err());
    assert_eq!(proxy.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn rejects_invalid_or_excessive_probe_sets_and_deduplicates_urls() {
    assert!(build(&[]).is_err());
    assert!(build(&[WEB; MAX_URLS + 1]).is_err());
    assert!(build(&["http://invalid.test/\r\n"]).is_err());
    assert!(build(&["http://me:password@invalid.test/"]).is_err());
    assert_eq!(
        build(&[WEB, WEB])
            .unwrap()
            .smart
            .as_ref()
            .unwrap()
            .probes
            .len(),
        1
    );
}
