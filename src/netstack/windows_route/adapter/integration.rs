//! Elevated, disposable Wintun fixture. The filtered child is a separate copy
//! of the test executable. All temporary routes are journaled by the fixture.
use super::{AF_INET, AF_INET6, Dns, read};
use crate::netstack::windows_route::{Network, OwnedAddress, WindowsRouteManager, luid, native};
use crate::netstack::{TunConfig, TunDevice, solidtcp, wfp::AppRouteGuard, wintun_embed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

const CHILD: &str = "CORDUIT_WFP_TEST_CHILD";
const TEST: &str = "netstack::windows_route::adapter::integration::wintun_egress_and_restoration";
const V4: Ipv4Addr = Ipv4Addr::new(198, 19, 254, 1);
// Installing this address creates an on-link /126, even in a short-lived test.
const V6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0x7fff, 0, 0, 0, 1);
const DESTINATIONS: [&str; 2] = ["192.0.2.117:4443", "[2001:db8:2::117]:4443"];

#[test]
fn adapter_addresses_leave_tailnet_prefixes_alone() {
    let tailnet_v4: ipnet::Ipv4Net = "100.64.0.0/10".parse().unwrap();
    let tailnet_v6: ipnet::Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
    let test_subnet = ipnet::Ipv6Net::new(V6, 126).unwrap();
    assert!(!tailnet_v4.contains(&V4));
    assert!(!tailnet_v6.contains(&V6));
    assert!(!tailnet_v6.contains(&native::TUN6));
    assert!(!test_subnet.contains(&native::TUN6));
}

fn client(mode: &str) {
    let timeout = Duration::from_secs(2);
    for (i, target) in DESTINATIONS
        .map(|s| s.parse::<SocketAddr>().unwrap())
        .into_iter()
        .enumerate()
    {
        let loopback = UdpSocket::bind(if i == 0 { "127.0.0.1:0" } else { "[::1]:0" }).unwrap();
        loopback.set_read_timeout(Some(timeout)).unwrap();
        loopback
            .send_to(b"ok", loopback.local_addr().unwrap())
            .unwrap();
        let mut data = [0; 2];
        assert_eq!(loopback.recv(&mut data).unwrap(), 2);
        assert_eq!(&data, b"ok");
        if mode == "deny" {
            let error = TcpStream::connect_timeout(&target, timeout).unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{target}: {error}"
            );
        } else {
            let source = [IpAddr::V4(V4), IpAddr::V6(V6)][i];
            let udp = UdpSocket::bind((source, 0)).unwrap();
            assert_eq!(udp.send_to(mode.as_bytes(), target).unwrap(), mode.len());
        }
    }
}

#[test]
#[ignore = "requires a disposable elevated Windows host with Wintun and BFE"]
fn wintun_egress_and_restoration() {
    if let Ok(mode) = std::env::var(CHILD) {
        return client(&mode);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Corduit WFP client.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let name = format!("CorduitTest{}", std::process::id());
    let network = Network::snapshot(&name).unwrap();
    let wintun = wintun_embed::load_wintun().unwrap();
    let adapter = wintun_bindings::Adapter::create(wintun, &name, "Corduit", None).unwrap();
    let id = luid(adapter.get_adapter_index().unwrap()).unwrap();
    let snapshot = || {
        [AF_INET, AF_INET6].map(|family| {
            let row = read(id, family).unwrap().unwrap();
            (
                row.NlMtu,
                row.UseAutomaticMetric,
                (row.UseAutomaticMetric == 0).then_some(row.Metric),
            )
        })
    };
    let original = snapshot();
    let dns = Dns::open(id).unwrap();
    let original_dns = dns.read().unwrap();
    let resolver = Ipv4Addr::new(198, 19, 254, 2);
    let mut tun = TunDevice::with_config(TunConfig {
        name: name.clone(),
        address: V4,
        netmask: Ipv4Addr::new(255, 255, 255, 252),
        mtu: 1380,
        dns: vec![resolver],
        gateway: None,
    })
    .unwrap();
    tun.start().unwrap();
    assert_eq!(tun.windows_luid(), Some(id));
    assert_eq!(snapshot(), [(1380, 0, Some(1)); 2]);
    assert_eq!(dns.read().unwrap(), [resolver]);
    let mut receiver = tun.take_receiver().unwrap();
    let mut routes = WindowsRouteManager::for_adapter(&name, V4, id);
    if let Some(route) = network.localsend {
        let IpAddr::V4(group) = route.prefix.addr() else {
            unreachable!()
        };
        // Exercise a cached Winsock path as well as the current routing table.
        let _ = native::multicast_uses_adapter(group, id);
        routes.preserve_localsend(id, Some(route)).unwrap();
        assert!(
            !native::multicast_uses_adapter(group, id).unwrap(),
            "LocalSend still selects Wintun after restoring the multicast egress"
        );
    }
    OwnedAddress::install(id, V6.into(), 126, &mut routes.ipv6_address).unwrap();
    routes.add_route("192.0.2.117", "255.255.255.255").unwrap();
    routes
        .add(
            "2001:db8:2::117/128".parse().unwrap(),
            id,
            Ipv6Addr::UNSPECIFIED.into(),
        )
        .unwrap();
    let mut other = WindowsRouteManager::new(&name, V4);
    assert!(other.add_route("192.0.2.117", "255.255.255.255").is_err());
    other.disable_global_mode().unwrap();

    let mut run = |mode: &str| {
        let output = Command::new(&path)
            .env(CHILD, mode)
            .args(["--ignored", "--exact", TEST, "--color=never"])
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        if mode == "deny" {
            return;
        }
        let end = Instant::now() + Duration::from_secs(5);
        let mut seen = [false; 2];
        while seen != [true; 2] {
            let packet = receiver
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .unwrap();
            if packet.ends_with(mode.as_bytes())
                && let Ok(parsed) = solidtcp::parse_packet(&packet)
            {
                for (i, target) in DESTINATIONS.iter().enumerate() {
                    if parsed.dst_socket() == Some(target.parse().unwrap()) {
                        seen[i] = true;
                    }
                }
            }
        }
    };
    run("baseline");
    let guard = AppRouteGuard::attach(id, std::slice::from_ref(&path)).unwrap();
    run("allowed");
    drop(guard);
    let guard = AppRouteGuard::attach(luid(1).unwrap(), std::slice::from_ref(&path)).unwrap();
    run("deny");
    drop(guard);
    run("restored");
    routes.disable_global_mode().unwrap();
    routes.disable_global_mode().unwrap();
    // Successful re-creation proves the original entries were removed.
    other.add_route("192.0.2.117", "255.255.255.255").unwrap();
    other
        .add(
            "2001:db8:2::117/128".parse().unwrap(),
            id,
            Ipv6Addr::UNSPECIFIED.into(),
        )
        .unwrap();
    other.disable_global_mode().unwrap();
    tun.stop().unwrap();
    tun.stop().unwrap();
    assert_eq!(snapshot(), original);
    assert_eq!(dns.read().unwrap(), original_dns);
    assert_eq!(native::gateway(id, V4).unwrap(), V4);
}
