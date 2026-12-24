use super::*;

#[test]
fn exclusions_only_suppress_fully_covered_capture_routes() {
    let exclusions = ["128.0.0.0/1", "0.0.0.0/2", "fd00::/8"].map(|s| s.parse().unwrap());
    assert!(excluded_half(
        &exclusions,
        Ipv4Addr::new(128, 0, 0, 0).into()
    ));
    assert!(!excluded_half(&exclusions, Ipv4Addr::UNSPECIFIED.into()));
    let all_v6 = ["::/0".parse().unwrap()];
    for v6 in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(1u128 << 127)] {
        assert!(!excluded_half(&exclusions, v6.into()));
        assert!(excluded_half(&all_v6, v6.into()));
    }
    assert!(!excluded_half(&all_v6, Ipv4Addr::UNSPECIFIED.into()));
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
