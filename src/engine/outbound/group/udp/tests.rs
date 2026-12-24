use super::*;
use crate::common::socket::DialContext;
use crate::engine::connection_tracker::ConnectionTracker;
use crate::engine::outbound::{UdpReplySink, build_outbound_proxy};
use std::net::UdpSocket;
use std::time::Duration;

const STRATEGIES: [&str; 6] = [
    r#""type":"fallback""#,
    r#""type":"url-test","tolerance":0"#,
    r#""type":"load-balance","strategy":"round-robin""#,
    r#""type":"load-balance","strategy":"consistent-hashing""#,
    r#""type":"load-balance","strategy":"sticky-sessions""#,
    r#""type":"load-balance","strategy":"smart""#,
];

fn group(options: &str, members: &str) -> GroupOutbound {
    let config = nextjson::from_str(&format!(
        r#"{{"tag":"pool",{options},"outbounds":[{members}]}}"#
    ))
    .unwrap();
    GroupOutbound::with_context(
        config,
        Default::default(),
        Default::default(),
        Arc::new(ConnectionTracker::new()),
        DialContext::new(None, false),
    )
    .unwrap()
}

fn add(pool: &GroupOutbound, node: &str) {
    let proxy = build_outbound_proxy(&nextjson::from_str(node).unwrap())
        .unwrap()
        .unwrap();
    pool.registry.write().insert(proxy.tag().into(), proxy);
}

fn automatic(strategy: &str) -> GroupOutbound {
    let pool = group(strategy, r#""tcp","A","B""#);
    add(
        &pool,
        r#"{"type":"http","tag":"tcp","server":"127.0.0.1","port":1080}"#,
    );
    add(&pool, r#"{"type":"direct","tag":"A"}"#);
    add(&pool, r#"{"type":"direct","tag":"B"}"#);
    for (tag, delay) in [("tcp", 1), ("A", 10), ("B", 30)] {
        pool.record_success(tag, Some(Duration::from_millis(delay)));
    }
    pool
}

#[test]
fn remote_names_and_ip_only_replies_filter_nested_groups_before_dispatch() {
    let target = TargetAddr::Domain("remote.invalid".into(), 53);
    let vless = |tag: &str, encoding: &str| {
        format!(
            r#"{{"tag":"{tag}","type":"vless","server":"127.0.0.1","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","packet-encoding":"{encoding}"}}"#
        )
    };
    for strategy in STRATEGIES {
        let plain = group(r#""type":"selector""#, r#""plain","unused""#);
        add(&plain, &vless("plain", "plain"));
        add(&plain, &vless("unused", "xudp"));
        assert!(plain.accepts_udp_domain(false));
        assert!(!plain.accepts_udp_domain(true));
        assert!(plain.udp_member(&target, Delivery::IpReply).is_err());
        let pool = group(strategy, r#""packet","manual","addressed""#);
        pool.registry
            .write()
            .insert("manual".into(), Arc::new(plain));
        add(&pool, &vless("packet", "packetaddr"));
        add(&pool, &vless("addressed", "xudp"));
        assert!(pool.accepts_udp_domain(true));
        for _ in 0..3 {
            pool.with_udp(&target, Delivery::Submit, |member| {
                assert_ne!(member.tag(), "packet", "{strategy}");
                Ok(())
            })
            .unwrap();
            pool.with_udp(&target, Delivery::IpReply, |member| {
                assert_eq!(member.tag(), "addressed", "{strategy}");
                Ok(())
            })
            .unwrap();
        }
        add(&pool, r#"{"type":"reject","tag":"addressed"}"#);
        let sink = UdpReplySink::with_source_preference(
            pool.tracker.clone(),
            crate::engine::outbound::ReplyAddress::RequireIp,
            |_, _| panic!("denied"),
        );
        assert!(pool.udp_submit(&target, b"no", &sink).unwrap_err().denied());
    }
}

#[test]
fn automatic_policies_send_once_and_forward_multiple_replies() {
    for strategy in STRATEGIES {
        let pool = automatic(strategy);
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = TargetAddr::new_ip(peer.local_addr().unwrap());
        let timeout = Duration::from_secs(3);
        peer.set_read_timeout(Some(timeout)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = UdpReplySink::with_tracker(pool.tracker.clone(), move |_, data| {
            let _ = tx.send(data.to_vec());
        });
        assert!(pool.supports_udp());
        pool.udp_submit(&target, b"once", &sink).unwrap();
        let mut buf = [0; 32];
        let (n, source) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"once", "{strategy}");
        for reply in [b"first".as_slice(), b"second"] {
            peer.send_to(reply, source).unwrap();
            assert_eq!(rx.recv_timeout(timeout).unwrap(), reply, "{strategy}");
        }
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let mut calls = 0;
        let result: Result<()> = pool.with_udp(&target, Delivery::Exchange, |proxy| {
            calls += 1;
            assert_ne!(proxy.tag(), "tcp");
            Err(Error::network("failed after submission"))
        });
        assert!(result.is_err());
        assert_eq!(calls, 1, "{strategy}");
    }
}

#[test]
fn eligibility_precedes_health_and_recovers_after_probe_or_replacement() {
    let target = TargetAddr::Domain("udp.example".into(), 443);
    for strategy in STRATEGIES {
        let pool = automatic(strategy);
        let pick = || {
            pool.with_udp(&target, Delivery::Exchange, |p| Ok(p.tag().to_owned()))
                .unwrap()
        };
        for tag in ["A", "B"] {
            pool.record_failure(tag);
            pool.record_failure(tag);
        }
        assert_ne!(pick(), "tcp", "{strategy}");
        pool.record_success("B", None);
        assert_eq!(pick(), "B", "{strategy}");
        pool.record_failure("B");
        pool.record_failure("B");
        pool.record_success("A", None);
        assert_eq!(pick(), "A", "{strategy}");
        for tag in ["A", "B"] {
            add(
                &pool,
                &format!(r#"{{"type":"http","tag":"{tag}","server":"127.0.0.1","port":1080}}"#),
            );
        }
        assert!(!pool.accepts_udp_route());
        assert!(
            pool.with_udp(&target, Delivery::Submit, |_| -> Result<()> {
                panic!("sent on TCP-only group")
            })
            .is_err()
        );
        add(&pool, r#"{"type":"reject","tag":"A"}"#);
        assert!(!pool.supports_udp());
        assert!(pool.accepts_udp_route());
        for _ in 0..3 {
            let err = pool.relay_udp_packet(&target, b"denied").unwrap_err();
            assert_eq!(
                err.io_cause().unwrap().kind(),
                std::io::ErrorKind::PermissionDenied,
                "{strategy}"
            );
        }
    }
}

#[test]
fn automatic_groups_require_a_live_member_and_manual_selections_stay_explicit() {
    let target = TargetAddr::Domain("udp.example".into(), 443);
    for strategy in STRATEGIES {
        let pool = group(strategy, r#""missing","alive""#);
        add(&pool, r#"{"type":"direct","tag":"alive"}"#);
        pool.record_success("missing", Some(Duration::from_millis(1)));
        for _ in 0..2 {
            pool.record_failure("alive");
        }
        assert_eq!(pool.resolved_for(Some(&target)).unwrap().tag(), "alive");
        assert_eq!(pool.effective_member().unwrap(), "alive");
        pool.with_udp(&target, Delivery::Submit, |p| {
            assert_eq!(p.tag(), "alive");
            Ok(())
        })
        .unwrap();
        pool.registry.write().clear();
        assert!(!pool.supports_udp());
        assert!(pool.accepts_udp_route());
        assert!(pool.resolved().is_err());
        assert!(
            pool.with_udp(&target, Delivery::Submit, |_| -> Result<()> {
                panic!("no implicit DIRECT")
            })
            .is_err()
        );
    }
    let manual = group(r#""type":"selector""#, r#""alive","missing""#);
    add(&manual, r#"{"type":"direct","tag":"alive"}"#);
    manual
        .selections
        .write()
        .insert("pool".into(), "missing".into());
    assert!(manual.resolved().is_err());
    assert!(manual.udp_member(&target, Delivery::Submit).is_err());
}

#[test]
fn large_group_keeps_sparse_candidate_indices_and_rotates_separately() {
    let members = (0..4096)
        .map(|n| format!("\"N{n}\""))
        .collect::<Vec<_>>()
        .join(",");
    let target = TargetAddr::Domain("udp.example".into(), 443);
    let pool = group(STRATEGIES[2], &members);
    for index in [17, 250, 4095] {
        add(&pool, &format!(r#"{{"type":"direct","tag":"N{index}"}}"#));
    }
    for tag in ["N17", "N250", "N4095", "N17"] {
        assert_eq!(
            pool.udp_member(&target, Delivery::Submit).unwrap().tag(),
            tag
        );
        assert_eq!(pool.resolved().unwrap().tag(), "N17");
    }
    pool.record_failure("N250");
    pool.record_failure("N250");
    assert_eq!(
        pool.udp_member(&target, Delivery::Submit).unwrap().tag(),
        "N17"
    );
    assert_eq!(
        pool.udp_member(&target, Delivery::Submit).unwrap().tag(),
        "N4095"
    );
}

#[test]
fn fallback_checks_boundaries_and_keeps_the_first_retired_eligible_node() {
    let members = (0..4096)
        .map(|i| format!("\"N{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    let target = TargetAddr::Domain("udp.example".into(), 443);
    let pool = group(STRATEGIES[0], &members);
    for index in [16, 17, 4095] {
        add(&pool, &format!(r#"{{"type":"direct","tag":"N{index}"}}"#));
    }
    assert!(pool.supports_udp());
    for tag in ["N16", "N17", "N4095", "N16"] {
        assert_eq!(
            pool.udp_member(&target, Delivery::Submit).unwrap().tag(),
            tag
        );
        pool.record_failure(tag);
        pool.record_failure(tag);
    }
}

#[test]
fn capability_callbacks_can_replace_a_member_without_dispatching_to_the_old_owner() {
    struct Replace(std::sync::Weak<GroupOutbound>);
    impl OutboundProxy for Replace {
        fn tag(&self) -> &str {
            "A"
        }
        fn connect(&self) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            Ok(())
        }
        fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
            panic!("UDP capability checks must not start HTTP probes")
        }
        fn supports_udp(&self) -> bool {
            let pool = self.0.upgrade().unwrap();
            assert!(pool.registry.try_write().is_some());
            assert!(pool.health.try_write().is_some());
            add(&pool, r#"{"type":"direct","tag":"A"}"#);
            true
        }
    }
    let target = TargetAddr::Domain("udp.example".into(), 443);
    for policy in STRATEGIES.into_iter().chain([r#""type":"selector""#]) {
        let pool = Arc::new(group(policy, r#""A","missing""#));
        pool.registry
            .write()
            .insert("A".into(), Arc::new(Replace(Arc::downgrade(&pool))));
        let result: Result<()> =
            pool.with_udp(&target, Delivery::Submit, |_| panic!("retired UDP owner"));
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("changed during selection")
        );
        pool.with_udp(&target, Delivery::Submit, |proxy| {
            assert!(proxy.as_direct().is_some());
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn late_probe_and_udp_feedback_cannot_penalize_a_same_tag_replacement() {
    struct Changing(std::sync::Weak<GroupOutbound>);
    impl OutboundProxy for Changing {
        fn tag(&self) -> &str {
            "A"
        }
        fn connect(&self) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            Ok(())
        }
        fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
            add(&self.0.upgrade().unwrap(), r#"{"type":"direct","tag":"A"}"#);
            Err(Error::network("old node failed"))
        }
    }
    let target = TargetAddr::Domain("udp.example".into(), 443);
    for strategy in STRATEGIES {
        let pool = Arc::new(group(strategy, r#""A""#));
        pool.registry
            .write()
            .insert("A".into(), Arc::new(Changing(Arc::downgrade(&pool))));
        pool.probe_all();
        assert!(pool.health.read().is_empty());
        let failure: Result<()> = pool.with_udp(&target, Delivery::Exchange, |_| {
            add(&pool, r#"{"type":"direct","tag":"A"}"#);
            Err(Error::network("retired association"))
        });
        assert!(failure.is_err());
        pool.with_udp(&target, Delivery::Exchange, |_| Ok(()))
            .unwrap();
    }
}

#[test]
fn udp_rotation_and_affinity_do_not_consume_tcp_choices() {
    let target = TargetAddr::Domain("site.test".into(), 443);
    let pool = automatic(STRATEGIES[2]);
    for expected in ["A", "B", "A", "B"] {
        assert!(pool.supports_udp());
        assert_eq!(
            pool.udp_member(&target, Delivery::Submit).unwrap().tag(),
            expected
        );
    }
    assert_eq!(pool.primary_for(Some(&target)).unwrap(), "tcp");
    for strategy in [STRATEGIES[3], STRATEGIES[4]] {
        let pool = automatic(strategy);
        let first = pool.udp_member(&target, Delivery::Submit).unwrap();
        for _ in 0..8 {
            assert_eq!(
                pool.udp_member(&target, Delivery::Submit).unwrap().tag(),
                first.tag()
            );
        }
        let other = TargetAddr::Domain("site.test".into(), 442);
        assert_eq!(
            pool.udp_member(&other, Delivery::Submit).unwrap().tag() == first.tag(),
            strategy == STRATEGIES[3]
        );
    }
}

#[test]
fn shared_subgroups_are_inspected_once_per_decision() {
    let leaf = group(STRATEGIES[0], r#""tcp""#);
    add(
        &leaf,
        r#"{"type":"http","tag":"tcp","server":"127.0.0.1","port":1080}"#,
    );
    let mut child: Arc<dyn OutboundProxy> = Arc::new(leaf);
    for _ in 1..32 {
        let parent = group(STRATEGIES[0], r#""left","right""#);
        parent.registry.write().insert("left".into(), child.clone());
        parent.registry.write().insert("right".into(), child);
        child = Arc::new(parent);
    }
    let mut walk = UdpEligibility::new(true);
    assert!(!walk.accepts(&child));
    assert_eq!(walk.groups.len(), 32);
}

#[test]
fn externally_replaced_cycles_fail_closed_and_dispatch_recovers() {
    let target = TargetAddr::Domain("udp.example".into(), 443);
    for strategy in [STRATEGIES[0], r#""type":"selector""#] {
        let pool = Arc::new(group(strategy, r#""next","exit""#));
        add(&pool, r#"{"type":"reject","tag":"exit"}"#);
        pool.registry.write().insert("next".into(), pool.clone());
        assert!(!pool.supports_udp());
        assert!(pool.accepts_udp_route());
        let sink = UdpReplySink::new(|_, _| panic!("cyclic path delivered a reply"));
        for error in [
            pool.relay_udp_packet(&target, b"one").unwrap_err(),
            pool.udp_submit(&target, b"two", &sink).unwrap_err(),
        ] {
            assert!(error.to_string().contains("Cyclic"), "{error}");
        }
        add(&pool, r#"{"type":"direct","tag":"next"}"#);
        assert!(pool.supports_udp());
        pool.with_udp(&target, Delivery::Exchange, |proxy| {
            assert_eq!(proxy.tag(), "next");
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn udp_dispatch_rechecks_the_live_owner_and_bounds_external_depth() {
    let target = TargetAddr::Domain("udp.example".into(), 443);
    let mut stopped = automatic(STRATEGIES[0]);
    stopped.dial = DialContext::live(|| None);
    let err = stopped
        .with_udp(&target, Delivery::Submit, |_| -> Result<()> {
            panic!("stopped owner")
        })
        .unwrap_err();
    assert_eq!(
        err.io_cause().unwrap().kind(),
        std::io::ErrorKind::NotConnected
    );
    let mut child = Arc::new(group(STRATEGIES[0], r#""leaf""#));
    add(&child, r#"{"type":"direct","tag":"leaf"}"#);
    for depth in 2..=MAX_GROUP_DEPTH + 1 {
        let parent = Arc::new(group(STRATEGIES[0], r#""child""#));
        parent.registry.write().insert("child".into(), child);
        child = parent;
        assert_eq!(child.supports_udp(), depth <= MAX_GROUP_DEPTH);
    }
    assert!(child.accepts_udp_route());
    assert!(
        child
            .relay_udp_packet(&target, b"denied")
            .unwrap_err()
            .to_string()
            .contains("nested")
    );
}
