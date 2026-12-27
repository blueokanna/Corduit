use super::*;

fn linux_default(output: &str) -> Result<Option<DefaultRoute>> {
    super::linux_default(output, None)
}

fn plan(
    tun: &str,
    defaults: &[Option<DefaultRoute>; 2],
    excluded: &[IpAddr],
) -> Result<Vec<Route>> {
    super::plan(tun, defaults, excluded, &DesktopRouteOptions::default())
}

#[test]
fn network_exclusions_preserve_physical_gateways_and_skip_excluded_probes() {
    let defaults = [
        linux_default("default via 192.0.2.1 dev eth0").unwrap(),
        Some(darwin_default("interface: en1\ngateway: fe80::1").unwrap()),
    ];
    let options = DesktopRouteOptions {
        strict_route: true,
        route_exclude_address: [
            "192.168.0.0/16",
            "fd00::/8",
            "192.0.2.0/24",
            "::ffff:192.0.2.3/120",
            "2001:db8:34::/48",
        ]
        .map(|s| s.parse().unwrap())
        .into(),
        ..Default::default()
    };
    let routes = super::plan(
        "utun3",
        &defaults,
        &["192.0.2.5".parse().unwrap()],
        &options,
    )
    .unwrap();
    assert_eq!(
        darwin_route_args(&routes[0], "add"),
        [
            "-n",
            "add",
            "-inet",
            "-net",
            "192.0.2.0/24",
            "192.0.2.1",
            "-ifp",
            "eth0"
        ]
    );
    assert_eq!(
        darwin_route_args(&routes[1], "delete"),
        [
            "-n",
            "delete",
            "-inet6",
            "-net",
            "2001:db8:34::/48",
            "fe80::1%en1",
            "-ifp",
            "en1"
        ]
    );
    let mut bypasses = Vec::new();
    verify_routes(&routes, &defaults, |target, scope| {
        let name = if target.is_ipv4() { "eth0" } else { "en1" };
        if let Some(scope) = scope {
            assert_eq!(scope, name);
            return Ok(name.into());
        }
        if let Some(net) = options
            .route_exclude_address
            .iter()
            .find(|net| net.contains(&target))
        {
            bypasses.push(net.to_string());
            Ok(name.into())
        } else {
            Ok("utun3".into())
        }
    })
    .unwrap();
    assert_eq!(bypasses, ["192.0.2.0/24", "2001:db8:34::/48"]);
    for host in [
        "192.168.23.4",
        "224.0.0.167",
        "255.255.255.255",
        "100.100.100.100",
        "fd7a:115c:a1e0::4",
    ] {
        let ip: IpAddr = host.parse().unwrap();
        assert!(
            routes.iter().all(|route| !route.network.contains(&ip)),
            "{host}"
        );
    }
    assert!(verify_routes(&routes, &defaults, |_, _| Ok("utun3".into())).is_err());
}

#[test]
fn manual_routes_and_explicit_interface_fail_closed_on_invalid_egress() {
    let mut options = DesktopRouteOptions {
        auto_route: false,
        auto_detect_interface: false,
        ..Default::default()
    };
    let output = "default dev eth0 metric 5\ndefault via 192.0.2.1 dev wan1 metric 500";
    let defaults = [super::linux_default(output, Some("wan1")).unwrap(), None];
    for interface in [None, Some("-dev"), Some("lo"), Some("tun0"), Some("eth0")] {
        options.interface = interface.map(str::to_owned);
        assert!(super::plan("tun0", &defaults, &[], &options).is_err());
    }
    options.interface = Some("wan1".into());
    assert!(
        super::plan("tun0", &defaults, &["1.2.3.4".parse().unwrap()], &options)
            .unwrap()
            .is_empty()
    );
    verify_routes(&[], &defaults, |_, scope| {
        assert_eq!(scope, Some("wan1"));
        Ok("wan1".into())
    })
    .unwrap();
    assert!(verify_routes(&[], &defaults, |_, _| Ok("tun0".into())).is_err());
    options
        .route_exclude_address
        .push("fd00::/8".parse().unwrap());
    assert!(super::plan("tun0", &defaults, &[], &options).is_err());
    options.route_exclude_address.clear();
    options.strict_route = true;
    assert!(super::plan("tun0", &defaults, &[], &options).is_err());
    options.auto_route = true;
    assert!(super::plan("tun0", &defaults, &[], &options).is_err());
    options.strict_route = false;
    assert!(
        super::plan("tun0", &defaults, &[], &options)
            .unwrap()
            .iter()
            .all(|route| { route.capture && route.network.addr().is_ipv4() })
    );
}

#[test]
fn broad_prefixes_replace_capture_halves_and_probe_search_is_bounded() {
    let defaults = [
        linux_default("default dev wan").unwrap(),
        linux_default("default dev wan6").unwrap(),
    ];
    let options = DesktopRouteOptions {
        route_exclude_address: ["0.0.0.0/0", "::/1", "fc00::/7", "8000::/2"]
            .map(|s| s.parse().unwrap())
            .into(),
        ..Default::default()
    };
    let routes = super::plan("tun0", &defaults, &[], &options).unwrap();
    let captures: Vec<_> = routes.iter().filter(|r| r.capture).collect();
    assert!(!captures.is_empty());
    assert!(captures.iter().all(|route| route.network.addr().is_ipv6()));
    assert!(routes.iter().all(|route| route.network.prefix_len() > 0));
    for capture in captures {
        let ip = probe(capture, &routes).unwrap();
        assert!(capture.network.contains(&ip));
        assert!(
            options
                .route_exclude_address
                .iter()
                .all(|net| !net.contains(&ip))
        );
    }
}

#[test]
fn borrowed_exclusions_are_verified_but_never_rolled_back() {
    let defaults = [linux_default("default dev en0").unwrap(), None];
    let routes = plan("utun0", &defaults, &["198.51.100.7".parse().unwrap()]).unwrap();
    assert_eq!(
        darwin_route_args(&routes[0], "add"),
        [
            "-n",
            "add",
            "-inet",
            "-host",
            "198.51.100.7",
            "-interface",
            "en0"
        ]
    );
    let mut journal = Journal::default();
    let mut removed = Vec::new();
    let rollback_order: Vec<_> = routes
        .iter()
        .rev()
        .filter(|route| route.capture)
        .map(|route| route.network.to_string())
        .collect();
    let error = journal
        .install(
            routes,
            |route, add| {
                if !add {
                    removed.push(route.network.to_string());
                }
                Ok(route.capture)
            },
            |added| verify_routes(added, &defaults, |_, _| Ok("utun0".into())),
        )
        .unwrap_err();
    assert!(error.to_string().contains("198.51.100.7"));
    assert_eq!(removed, rollback_order);
    assert!(journal.0.is_empty());
}

#[test]
fn default_routes_follow_live_metrics_and_scoped_ipv6_gateways() {
    let v4 = linux_default("default via 192.0.2.1 dev eth0 metric 100\ndefault dev eth1 metric 1 linkdown\ndefault dev ppp0 metric 10").unwrap().unwrap();
    assert_eq!(v4.interface, "ppp0");
    assert!(v4.gateway.is_none());
    assert!(linux_default("default via bad dev eth0").is_err());
    assert!(linux_default("").unwrap().is_none());
    let v6 = darwin_default("  gateway: fe80::1%en0\ninterface: en0\n").unwrap();
    assert_eq!(v6.gateway.as_deref(), Some("fe80::1%en0"));
    let routes = plan(
        "utun5",
        &[Some(v4), Some(v6)],
        &["2001:db8::1".parse().unwrap()],
    )
    .unwrap();
    assert_eq!(routes[0].interface, "en0");
    assert!(!routes[0].capture);
    for target in ["8.8.8.8", "198.18.0.2", "2001:db8:1::6", "9000::2"] {
        let ip: IpAddr = target.parse().unwrap();
        assert!(
            routes[1..]
                .iter()
                .any(|route| route.capture && route.network.contains(&ip))
        );
    }
    assert!(plan("utun5", &[None, None], &[]).is_err());
}

#[test]
fn invalid_gateways_and_unusable_defaults_are_rejected_before_install() {
    for line in [
        "unreachable default metric 10",
        "default from 2001:db8::/64 dev eth0",
        "default nexthop via 192.0.2.1 dev eth0",
    ] {
        assert!(linux_default(line).is_err());
    }
    assert!(darwin_default("interface: en0\nflags: <UP,REJECT>").is_err());
    for line in [
        "interface: en0\ngateway: fe80::1%en1",
        "interface: en0\ngateway: 192.0.2.1",
        "interface: en0\ngateway: ::ffff:192.0.2.1",
        "interface: en0\ngateway: ::",
        "interface: utun9\ngateway: link#5",
        "interface: lo0",
    ] {
        let default = darwin_default(line).unwrap();
        assert!(
            plan("utun9", &[None, Some(default)], &[]).is_err(),
            "{line}"
        );
    }
}

#[test]
fn mapped_exclusions_and_failed_scoped_ipv6_lookup_rollback_both_families() {
    let defaults = [
        linux_default("default dev eth0").unwrap(),
        linux_default("default via fe80::1 dev eth1").unwrap(),
    ];
    let excluded =
        ["::ffff:203.0.113.137", "203.0.113.137", "::ffff:127.0.0.1"].map(|ip| ip.parse().unwrap());
    let routes = plan("tun0", &defaults, &excluded).unwrap();
    assert_eq!(routes.iter().filter(|route| !route.capture).count(), 1);
    assert_eq!(routes[0].interface, "eth0");
    assert_eq!(routes[0].network.to_string(), "203.0.113.137/32");
    let expected_removed: Vec<_> = routes.iter().rev().map(|route| route.network).collect();
    let mut journal = Journal::default();
    let mut removed = Vec::new();
    let mut scoped = Vec::new();
    let error = journal
        .install(
            routes,
            |route, add| {
                if !add {
                    removed.push(route.network);
                }
                Ok(true)
            },
            |added| {
                verify_routes(added, &defaults, |target, scope| {
                    if target == excluded[1] {
                        return Ok("eth0".into());
                    }
                    if let Some(name) = scope {
                        scoped.push(name.to_owned());
                        if name == "eth0" {
                            return Ok(name.into());
                        }
                    }
                    Ok("tun0".into())
                })
            },
        )
        .unwrap_err();
    assert!(error.to_string().contains("uses tun0, expected eth1"));
    assert_eq!(scoped.pop().as_deref(), Some("eth1"));
    assert!(!scoped.is_empty() && scoped.iter().all(|name| name == "eth0"));
    assert_eq!(removed, expected_removed);
    assert!(journal.0.is_empty());
}

#[test]
fn failed_install_rolls_back_in_reverse_and_retries_only_owned_routes() {
    let defaults = [
        linux_default("default via 192.0.2.1 dev eth0").unwrap(),
        None,
    ];
    let routes = plan("tun0", &defaults, &["203.0.113.1".parse().unwrap()]).unwrap();
    let bypass = routes[0].network;
    let first_capture = routes[1].network;
    let failed_capture = routes[2].network;
    let mut journal = Journal::default();
    let mut removed = Vec::new();
    let result = journal.install(
        routes,
        |r, add| {
            if !add {
                removed.push(r.network);
            }
            if (add && r.network == failed_capture) || (!add && r.capture) {
                return Err(NetStackError::RoutingError("injected failure".into()));
            }
            Ok(true)
        },
        |_| panic!("partial installs must not be verified"),
    );
    assert!(result.is_err());
    assert_eq!(removed, [first_capture]);
    journal
        .restore(|r, add| {
            assert!(!add);
            removed.push(r.network);
            Ok(true)
        })
        .unwrap();
    assert_eq!(removed, [first_capture, first_capture, bypass]);
    assert!(journal.0.is_empty());
}
