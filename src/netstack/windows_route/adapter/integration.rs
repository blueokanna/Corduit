//! Elevated, disposable Wintun fixture. The filtered child is a separate copy
//! of the test executable. All temporary routes are journaled by the fixture.
use super::{AF_INET, AF_INET6, Dns, read};
use crate::common::socket::udp_bind_for;
use crate::netstack::windows_route::{
    DISCOVERY, DiscoveryPath, Network, OwnedAddress, Route, WindowsRouteManager, luid, native,
};
use crate::netstack::{TunConfig, TunDevice, solidtcp, wfp::AppRouteGuard};
use std::io::{Read, Write};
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
    // Bind the policy to this instance before its first outbound connect.
    let mut token = [0];
    std::io::stdin().read_exact(&mut token).unwrap();
    let mut pending = Vec::new();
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
            udp.connect(target).unwrap();
            assert_eq!(udp.send(mode.as_bytes()).unwrap(), mode.len());
            pending.push(udp);
        }
    }
    // A successful Winsock send can still have queued packets at close.
    // Keep the fixture sockets open until the parent observes both families.
    if !pending.is_empty() {
        std::io::stdin().read_exact(&mut token).unwrap();
    }
}

// Use one socket for both the route probe and the exchange. Report an
// off-interface source before joining, so the listener cannot mask it.
fn discovery_exchange(group: Ipv4Addr, physical: u64, sender: UdpSocket) -> Result<(), Ipv4Addr> {
    let listener = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let timeout = Duration::from_secs(3);
    listener.set_read_timeout(Some(timeout)).unwrap();
    sender.set_read_timeout(Some(timeout)).unwrap();
    let port = listener.local_addr().unwrap().port();
    sender.connect((group, port)).unwrap();
    let IpAddr::V4(source) = sender.local_addr().unwrap().ip() else {
        unreachable!()
    };
    if !native::source_on_adapter(source.into(), physical).unwrap() {
        return Err(source);
    }
    listener.join_multicast_v4(&group, &source).unwrap();
    sender.set_multicast_loop_v4(true).unwrap();
    sender.set_multicast_ttl_v4(1).unwrap();
    let probe = group.octets();
    sender.send(&probe).unwrap();
    let mut data = [0; 16];
    let (n, from) = listener.recv_from(&mut data).unwrap();
    assert_eq!(&data[..n], &probe);
    assert_eq!(from.ip(), source);
    listener.leave_multicast_v4(&group, &source).unwrap();
    let reply = UdpSocket::bind((source, 0)).unwrap();
    reply.set_read_timeout(Some(timeout)).unwrap();
    listener
        .send_to(&probe, reply.local_addr().unwrap())
        .unwrap();
    let (n, from) = reply.recv_from(&mut data).unwrap();
    assert_eq!(&data[..n], &probe);
    assert_eq!(from.port(), port);
    Ok(())
}

fn discovery_socket(group: Ipv4Addr) -> UdpSocket {
    udp_bind_for(
        (Ipv4Addr::UNSPECIFIED, 0).into(),
        Duration::from_secs(3),
        Some(group.into()),
    )
    .unwrap()
}

fn multicast_index(socket: &UdpSocket) -> u32 {
    socket2::SockRef::from(socket)
        .multicast_if_v4()
        .unwrap()
        .into()
}

#[test]
fn discovery_pins_are_scoped_to_the_group_and_owner() {
    use crate::common::socket::{
        EgressGuard, pin_outbound_udp_socket, set_outbound_interface_index,
    };

    // The outbound interfaces are process-wide. Keep parallel tests isolated.
    let args = [
        "--exact",
        "netstack::windows_route::adapter::integration::discovery_pins_are_scoped_to_the_group_and_owner",
    ];
    if !std::env::args_os().skip(1).eq(args) {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }
    let loopback = luid(1).unwrap();
    let guard = EgressGuard::claim(None, None, Some(1)).unwrap();
    assert!(EgressGuard::claim(None, None, None).is_err());
    for group in DISCOVERY {
        let sender = discovery_socket(group);
        assert_eq!(multicast_index(&sender), 1);
        discovery_exchange(group, loopback, sender).unwrap();
    }
    for other in [Ipv4Addr::LOCALHOST, Ipv4Addr::new(239, 1, 2, 3)] {
        assert_eq!(multicast_index(&discovery_socket(other)), 0);
    }
    drop(guard);
    assert_eq!(multicast_index(&discovery_socket(DISCOVERY[0])), 0);
    let guard = EgressGuard::claim(None, None, None).unwrap();
    set_outbound_interface_index(Some(1));
    drop(guard);
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    pin_outbound_udp_socket(&socket, DISCOVERY[1].into());
    assert_eq!(multicast_index(&socket), 1);
    set_outbound_interface_index(None);
}

#[test]
#[ignore = "requires a disposable elevated Windows host with BFE and permission to stage the driver"]
fn wintun_egress_and_restoration() {
    if let Ok(mode) = std::env::var(CHILD) {
        return client(&mode);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Corduit WFP client.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let name = format!("CorduitTest{}", std::process::id());
    let network = Network::snapshot(&name).unwrap();
    let adapter = crate::wintun::Adapter::create(&name).unwrap();
    let id = adapter.luid();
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

    // Exercise the real egress guard without replacing the runner's default routes.
    routes
        .enable_with_network(&[], &network, false, &[])
        .unwrap();
    let route = network
        .multicast
        .expect("fixture requires an IPv4 multicast route");
    let owned_discovery = {
        let physical = read(route.interface, AF_INET).unwrap().unwrap();
        println!(
            "physical index={} metric={} Wintun index={}",
            physical.InterfaceIndex,
            physical.Metric,
            native::index(id).unwrap()
        );
        for group in DISCOVERY {
            println!(
                "initial group={group} path={:?} route={:?}",
                DiscoveryPath::from_source(native::multicast_source(group).unwrap(), id).unwrap(),
                native::best_ipv4_interface(group).unwrap()
            );
        }
        routes.preserve_discovery(id, Some(route)).unwrap();
        let owned = routes.added_routes.get_mut().clone();
        println!("owned routes={owned:?}");
        assert_eq!(snapshot(), [(1380, 0, Some(1)); 2]);
        assert_eq!(dns.read().unwrap(), [resolver]);
        for group in DISCOVERY {
            let table = native::best_ipv4_interface(group).unwrap();
            let unpinned = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            let default = discovery_exchange(group, route.interface, unpinned);
            if let Err(source) = default {
                let path = DiscoveryPath::from_source(source.into(), id).unwrap();
                let host = Route {
                    prefix: IpAddr::V4(group).into(),
                    ..route
                };
                if path == DiscoveryPath::Other {
                    // Equal-metric VPNs can alternate between consecutive probes.
                    // Check route ownership and actual pinned delivery below.
                    assert_ne!(
                        table,
                        Some(native::index(id).unwrap()),
                        "default path entered TUN for {group}"
                    );
                    assert!(
                        !owned.contains(&host),
                        "replaced another application's route for {group}"
                    );
                } else {
                    // Winsock may treat joined groups as local even with a physical /32.
                    assert_eq!(table, None, "unexpected route for {group} via {path:?}");
                    assert!(host.exists().unwrap(), "missing physical route for {group}");
                    println!("local group={group} default={path:?} physical_host_route=verified");
                }
            }
            let sender = discovery_socket(group);
            let interface = multicast_index(&sender);
            assert_eq!(interface, physical.InterfaceIndex);
            discovery_exchange(group, route.interface, sender).unwrap_or_else(|source| {
                panic!("Corduit sent {group} via off-interface source {source}")
            });
            println!(
                "discovery={group} multicast=received unicast=received default_lan={} route={table:?} interface={interface}",
                default.is_ok()
            );
        }
        owned
    };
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

    let mut run = |mode: &str, pid_interface: Option<u64>| {
        use std::process::Stdio;
        let mut child = Command::new(&path)
            .env(CHILD, mode)
            .args(["--ignored", "--exact", TEST, "--color=never"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let _process_policy = pid_interface.map(|interface| {
            let guard =
                AppRouteGuard::attach_processes(interface, &[child.id(), child.id()]).unwrap();
            assert_eq!(guard.filter_ids().len(), 2);
            guard
        });
        child.stdin.as_mut().unwrap().write_all(b"1").unwrap();
        let end = Instant::now() + Duration::from_secs(12);
        let mut seen = [mode == "deny"; 2];
        let mut packets = 0;
        while seen != [true; 2] {
            let packet = receiver
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| panic!("{mode} Wintun receive: {error:?}, packets={packets}, IPv4/IPv6 seen={seen:?}, stats={:?}", tun.windows_io_sample()));
            packets += 1;
            if packet.ends_with(mode.as_bytes()) {
                let parsed = solidtcp::parse_packet(&packet).unwrap_or_else(|error| {
                    panic!(
                        "{mode} invalid Wintun packet ({error:?}), length={}",
                        packet.len()
                    )
                });
                for (i, target) in DESTINATIONS.iter().enumerate() {
                    if parsed.dst_socket() == Some(target.parse().unwrap()) {
                        let src = parsed.src_socket().unwrap();
                        let pid =
                            crate::engine::process::socket_pid(src, parsed.dst_socket(), true);
                        assert_eq!(pid, Some(child.id()), "{mode} wrong UDP owner for {target}");
                        println!("{mode} Wintun destination={target} pid={}", child.id());
                        seen[i] = true;
                    }
                }
            }
        }
        if mode != "deny" {
            child.stdin.take().unwrap().write_all(b"1").unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
    };
    run("baseline", None);
    let guard = AppRouteGuard::attach(id, std::slice::from_ref(&path)).unwrap();
    run("allowed", None);
    drop(guard);
    let guard = AppRouteGuard::attach(luid(1).unwrap(), std::slice::from_ref(&path)).unwrap();
    run("deny", None);
    drop(guard);
    if std::env::var_os("CORDUIT_TEST_PID_GUARD").is_some() {
        run("pid-allowed", Some(id));
        run("deny", Some(luid(1).unwrap()));
    }
    run("restored", None);
    routes.disable_global_mode().unwrap();
    routes.disable_global_mode().unwrap();
    for host in owned_discovery {
        assert!(!host.exists().unwrap(), "leaked {host:?}");
    }
    assert_eq!(multicast_index(&discovery_socket(DISCOVERY[0])), 0);
    assert_eq!(snapshot(), [(1380, 0, Some(1)); 2]);
    assert_eq!(dns.read().unwrap(), [resolver]);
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
