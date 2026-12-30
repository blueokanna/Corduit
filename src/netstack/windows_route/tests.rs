use super::*;

#[test]
fn discovery_uses_the_socket_path_when_windows_has_no_route_interface() {
    let tun = 17;
    let physical = 9;
    let local = DiscoveryPath::from_source(Ipv4Addr::LOCALHOST.into(), 0).unwrap();
    assert_eq!(local, DiscoveryPath::Loopback);
    for path in [local, DiscoveryPath::Tunnel] {
        assert!(path.needs_route(None, tun));
        assert!(!path.needs_route(Some(physical), tun));
    }
    assert!(!DiscoveryPath::Other.needs_route(None, tun));
    assert!(DiscoveryPath::Other.needs_route(Some(tun), tun));
}

#[test]
fn exclusions_only_suppress_fully_covered_capture_routes() {
    use crate::tun_config::capture_prefixes;
    let exclusions = ["128.0.0.0/1", "::/0"].map(|text| text.parse().unwrap());
    let capture: Vec<_> = capture_prefixes(&exclusions).collect();
    let covers = |text: &str| {
        let address: IpAddr = text.parse().unwrap();
        capture.iter().any(|prefix| prefix.contains(&address))
    };
    assert!(covers("8.8.4.4"));
    assert!(!covers("198.18.0.5"));
    assert!(!covers("2001:db8::1"));
    assert!(!covers("100.100.100.100"));
}

#[test]
fn unowned_routes_and_invalid_masks_never_reach_the_os() {
    let manager = WindowsRouteManager::new("Corduit", Ipv4Addr::new(198, 18, 0, 1));
    assert_eq!(manager.interface_name, "Corduit");
    assert!(!manager.is_active());
    assert!(
        manager
            .remove_route("192.0.2.0", "255.255.255.0")
            .unwrap_err()
            .contains("No owned")
    );
    for (destination, mask) in [
        ("0.0.0.0", "255.0.255.0"),
        ("192.0.2.1", "255.255.255.0"),
        ("bad", "0.0.0.0"),
        ("::", "0.0.0.0"),
    ] {
        assert!(ipv4_prefix(destination, mask).is_err());
    }
    for prefix in [0, 1, 8, 16, 24, 32] {
        let net = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, prefix).unwrap();
        assert_eq!(
            ipv4_prefix("0.0.0.0", &net.netmask().to_string()).unwrap(),
            IpNet::V4(net)
        );
    }
}

#[test]
fn deletion_uses_the_owning_interface_and_gateway_and_retains_failed_entries() {
    let prefix = ipv4_prefix("192.0.2.0", "255.255.255.0").unwrap();
    let physical = Route {
        prefix,
        interface: 9,
        via: "192.0.2.1".parse().unwrap(),
    };
    let tunnel = Route {
        prefix,
        interface: 17,
        via: Ipv4Addr::UNSPECIFIED.into(),
    };
    let v6 = Route {
        prefix: "::/1".parse().unwrap(),
        interface: 17,
        via: Ipv6Addr::UNSPECIFIED.into(),
    };
    let mut journal = vec![physical, tunnel, v6];
    assert!(remove_owned(&mut journal, prefix, Some(19), |_| panic!()).is_err());
    assert!(
        remove_owned(&mut journal, prefix, Some(17), |row| {
            assert_eq!(row, tunnel);
            Err("busy".into())
        })
        .is_err()
    );
    assert_eq!(journal, [physical, tunnel, v6]);
    remove_owned(&mut journal, prefix, Some(17), |row| {
        assert_eq!(row, tunnel);
        Ok(())
    })
    .unwrap();
    assert!(remove_owned(&mut journal, prefix, Some(17), |_| panic!()).is_err());
    let mut attempts = Vec::new();
    assert!(
        restore(&mut journal, |route| {
            attempts.push(route);
            if route == physical {
                return Err("busy".into());
            }
            Ok(())
        })
        .is_err()
    );
    assert_eq!(attempts, [v6, physical]);
    assert_eq!(journal, [physical]);
    restore(&mut journal, |row| {
        assert_eq!(row, physical);
        Ok(())
    })
    .unwrap();
    restore(&mut journal, |_| panic!()).unwrap();
}
