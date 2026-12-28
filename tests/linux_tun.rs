//! Runs only in a fresh Linux or Android namespace with no external interfaces.
#![cfg(all(
    feature = "std",
    any(
        target_os = "android",
        all(target_os = "linux", not(target_env = "ohos"))
    )
))]

#[cfg(target_os = "linux")]
use corduit::{
    api,
    common::socket::udp_bind_for,
    netstack::{RouteManager, TunConfig, TunDevice, route::DesktopRouteOptions},
};
#[cfg(target_os = "linux")]
use courierust::courierust_net::outbound;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
use std::net::{IpAddr, UdpSocket};
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
#[path = "linux_tun/dns.rs"]
mod dns;
#[path = "linux_tun/ebpf.rs"]
mod ebpf;
#[cfg(target_os = "linux")]
#[path = "linux_tun/localsend.rs"]
mod localsend;
#[path = "linux_tun/tproxy.rs"]
#[cfg(target_os = "linux")]
mod tproxy;
#[cfg(target_os = "linux")]
mod tun_peer;
#[cfg(target_os = "linux")]
use tun_peer::TIMEOUT;
#[cfg(target_os = "android")]
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn ip(args: &str) -> String {
    let output = Command::new("ip")
        .args(args.split_ascii_whitespace())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ip {args} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[cfg(target_os = "linux")]
fn check_route(target: IpAddr, device: &str, pinned: bool) {
    let family = if target.is_ipv4() { "-4" } else { "-6" };
    let path = ip(&format!("{family} route get {target}"));
    assert!(path.contains(&format!(" dev {device} ")), "{path}");
    let bind = "0.0.0.0:0".parse().unwrap();
    let peer = SocketAddr::new(target, 443);
    let physical = if target.is_ipv6() {
        "testwan6"
    } else {
        "testwan"
    };
    for socket in [
        udp_bind_for(bind, TIMEOUT, Some(target)).unwrap(),
        outbound::udp_bind(bind, peer).unwrap(),
    ] {
        let actual = socket2::SockRef::from(&socket).device().unwrap();
        assert_eq!(actual.as_deref(), pinned.then_some(physical.as_bytes()));
        socket.connect(peer).unwrap();
        let expected: IpAddr = if target.is_ipv6() {
            "2001:db8:1::2"
        } else {
            "192.0.2.2"
        }
        .parse()
        .unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), expected);
    }
}

#[cfg(target_os = "linux")]
fn tcp_round_trip(listener: &TcpListener, target: IpAddr, port: u16) {
    let destination = SocketAddr::new(target, port);
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut stream = tun_peer::accept(listener, destination);
            let mut payload = [0; 8192];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(payload, [0x37; 8192]);
            stream.write_all(&[0x59; 8192]).unwrap();
        });
        let mut client = TcpStream::connect_timeout(&destination, TIMEOUT).unwrap();
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        client.set_write_timeout(Some(TIMEOUT)).unwrap();
        client.write_all(&[0x37; 8192]).unwrap();
        let mut reply = [0; 8192];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0x59; 8192]);
        peer.join().unwrap();
    });
}

// The dummy WAN never answers a SYN. Observe the engine's second, physical
// connection in the namespace TCP table while the original client uses TUN.
#[cfg(target_os = "linux")]
fn direct_syn(target: IpAddr, port: u16) {
    fn kernel_address(ip: IpAddr) -> String {
        let octets = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        octets
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| format!("{:08X}", u32::from_ne_bytes(*word)))
            .collect()
    }
    let (table, source) = if target.is_ipv6() {
        ("/proc/net/tcp6", "2001:db8:1::2")
    } else {
        ("/proc/net/tcp", "192.0.2.2")
    };
    let source = format!("{}:", kernel_address(source.parse().unwrap()));
    let remote = format!("{}:{port:04X}", kernel_address(target));
    let peer = SocketAddr::new(target, port);
    let client = socket2::Socket::new(
        socket2::Domain::for_address(peer),
        socket2::Type::STREAM,
        None,
    )
    .unwrap();
    client.set_nonblocking(true).unwrap();
    if let Err(error) = client.connect(&peer.into()) {
        assert_eq!(error.raw_os_error(), Some(libc::EINPROGRESS));
    }
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let sockets = std::fs::read_to_string(table).unwrap();
        let found = sockets.lines().skip(1).any(|line| {
            let mut fields = line.split_ascii_whitespace().skip(1);
            fields
                .next()
                .is_some_and(|local| local.starts_with(&source))
                && fields.next() == Some(remote.as_str())
                && fields.next() == Some("02")
        });
        if found {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "missing physical SYN for {peer}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn dns_round_trip(target: IpAddr) {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let client = UdpSocket::bind(bind).unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    client.connect((target, 53)).unwrap();
    let query =
        b"\x37\x91\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03tun\x04test\x00\x00\x01\x00\x01";
    client.send(query).unwrap();
    let mut buffer = [0; 512];
    let len = client.recv(&mut buffer).unwrap();
    assert!(len >= query.len() + 16);
    assert_eq!(buffer[..2], query[..2]);
    assert_eq!(buffer[2] & 0x80, 0x80);
    assert_eq!(buffer[6..8], [0, 1]);
    assert_eq!(buffer[len - 4..len], [192, 0, 2, 99]);
}

#[cfg(target_os = "linux")]
fn desktop_route_options() {
    let mut device = TunDevice::with_config(TunConfig {
        name: "testtun".into(),
        mtu: 1500,
        ..Default::default()
    })
    .unwrap();
    device.start().unwrap();
    assert_eq!(device.config().mtu, 1500);
    ip("-6 addr add fdfe:dcba:9876::1/128 dev testtun nodad");
    ip("route add 198.51.100.0/24 dev testwan metric 73");
    let existing = ip("route show exact 198.51.100.0/24");
    let defaults = [ip("route show default"), ip("-6 route show default")];
    let device_routes = [
        ip("route show dev testtun"),
        ip("-6 route show dev testtun"),
    ];
    let check_clean = || {
        assert_eq!(ip("route show exact 198.51.100.0/24"), existing);
        assert_eq!(
            [ip("route show default"), ip("-6 route show default")],
            defaults
        );
        assert!(ip("route show exact 192.168.0.0/16").is_empty());
        assert!(ip("-6 route show exact fd00::/8").is_empty());
        assert_eq!(
            [
                ip("route show dev testtun"),
                ip("-6 route show dev testtun")
            ],
            device_routes
        );
    };
    let mut manager = RouteManager::new();
    manager.set_tun_interface_name(device.config().name.clone());
    let mut options = DesktopRouteOptions {
        auto_route: false,
        auto_detect_interface: false,
        interface: Some("testtun".into()),
        ..Default::default()
    };
    assert!(manager.setup_desktop_routes(&options).is_err());
    check_clean();
    options.interface = Some("testwan".into());
    manager.setup_desktop_routes(&options).unwrap();
    check_clean();
    check_route("203.0.113.100".parse().unwrap(), "testwan", true);
    manager.restore_routes().unwrap();
    check_route("203.0.113.100".parse().unwrap(), "testwan", false);

    options.interface = None;
    options.auto_detect_interface = true;
    options.auto_route = true;
    options.strict_route = true;
    options.route_exclude_address = [
        "192.168.0.0/16",
        "fd00::/8",
        "198.51.100.0/24",
        "192.168.12.0/24",
    ]
    .map(|net| net.parse().unwrap())
    .into();
    ip("-6 route add 8000::/2 dev testwan6 metric 1");
    assert!(manager.setup_desktop_routes(&options).is_err());
    assert!(ip("-6 route show exact 8000::/2").contains("dev testwan6"));
    check_clean();
    check_route("203.0.113.100".parse().unwrap(), "testwan", false);
    ip("-6 route del 8000::/2 dev testwan6 metric 1");

    manager.setup_desktop_routes(&options).unwrap();
    assert!(ip("route show exact 192.168.0.0/16").is_empty());
    assert!(ip("-6 route show exact fd00::/8").is_empty());
    assert_eq!(ip("route show exact 198.51.100.0/24"), existing);
    for (address, expected) in [
        ("192.168.1.17", "testwan"),
        ("192.168.254.99", "testwan"),
        ("192.169.1.17", "testtun"),
        ("fd00::17", "testwan6"),
        ("fdff:abcd::99", "testwan6"),
        ("fcff:abcd::99", "testwan6"),
    ] {
        check_route(address.parse().unwrap(), expected, true);
    }
    manager.restore_routes().unwrap();
    manager.restore_routes().unwrap();
    check_clean();
    ip("route del 198.51.100.0/24 dev testwan metric 73");
    device.stop().unwrap();
}

fn require_empty_namespace() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap()
    );
    let links = ip("-o link show");
    #[cfg(target_os = "linux")]
    assert!(
        links.lines().count() == 1 && links.contains(": lo:"),
        "expected an empty namespace"
    );
    // Android may instantiate inactive kernel tunnel interfaces in every new
    // namespace. No running links or default routes should precede the fixture.
    #[cfg(target_os = "android")]
    {
        assert!(links.contains(": lo:") && !links.contains("LOWER_UP"));
        assert!(ip("-4 route show default").trim().is_empty());
        assert!(ip("-6 route show default").trim().is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a fresh network namespace, CAP_NET_ADMIN and /dev/net/tun"]
fn global_capture_and_teardown() {
    require_empty_namespace();
    ip("link set lo up");
    ip("link add testwan type veth peer name testpeer");
    ip("link set testwan up");
    ip("link set testpeer up");
    ip("addr add 192.0.2.2/24 dev testwan");
    ip("link add testwan6 type dummy");
    ip("link set testwan6 up");
    ip("-6 addr add 2001:db8:1::2/64 dev testwan6 nodad");
    ip("route add default via 192.0.2.1 dev testwan");
    ip("-6 route add default via 2001:db8:1::1 dev testwan6");
    corduit::dns::transport::install();
    desktop_route_options();
    ip("route del default via 192.0.2.1 dev testwan");
    ip("-6 route del default via 2001:db8:1::1 dev testwan6");
    ip("route add default dev testwan");
    ip("-6 route add default dev testwan6");
    ip("addr add 192.168.23.1/24 dev testwan");
    ip("link add testmesh type dummy");
    ip("link set testmesh up");
    ip("addr add 100.64.0.1/32 dev testmesh");
    ip("-6 addr add fd7a:115c:a1e0::1/128 dev testmesh nodad");
    ip("route add 100.64.0.0/10 dev testmesh table 52");
    ip("-6 route add fd7a:115c:a1e0::/48 dev testmesh table 52");
    ip("rule add priority 5270 lookup 52");
    ip("-6 rule add priority 5270 lookup 52");
    let tailnet_routes = [ip("-4 route show table 52"), ip("-6 route show table 52")];
    let targets = [
        "203.0.113.9".parse().unwrap(),
        "2001:db8:2::9".parse().unwrap(),
    ];
    let check_restored = || {
        check_route(targets[0], "testwan", false);
        check_route(targets[1], "testwan6", false);
        assert!(!ip("-o link show").contains("corduit0"));
        assert!(ip("route show exact 192.168.0.0/16").is_empty());
        assert!(ip("-6 route show exact fd00::/8").is_empty());
        assert_eq!(
            [ip("-4 route show table 52"), ip("-6 route show table 52")],
            tailnet_routes
        );
    };
    check_restored();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = upstream.local_addr().unwrap().port();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    api::start_proxy_from_yaml(format!(r#"{{
        "general":{{"mode":"rule","ipv6":true,"socks_port":{port},
            "tun":{{"strict-route":true,"route-exclude-address":["192.168.0.0/16","fd00::/8"]}}}},
        "dns":{{"enable":false,"hosts":{{"tun.test":"192.0.2.99"}}}},
        "inbounds":[{{"type":"socks5","tag":"local","listen":"127.0.0.1","port":{port}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}},{{"type":"socks5","tag":"GLOBAL","server":"127.0.0.1","port":{peer}}}],
        "rules":[{{"type":"dst-port","payload":"4443","outbound":"GLOBAL"}},
                 {{"type":"match","outbound":"DIRECT"}}]
    }}"#)).unwrap();
    api::set_proxy_mode(3).unwrap();
    // An existing route can win a capture prefix even after its addition succeeds.
    ip("-6 route add 8000::/2 dev testwan6 metric 1");
    let failed = api::enable_tun_mode_with_mode("global".into()).unwrap();
    assert!(!failed.enabled && failed.error.is_some(), "{failed:?}");
    assert_eq!(api::get_proxy_mode().unwrap(), 3);
    assert!(ip("-6 route show exact 8000::/2").contains("dev testwan6"));
    check_restored();
    ip("-6 route del 8000::/2 dev testwan6 metric 1");
    let status = api::enable_tun_mode_with_mode("global".into()).unwrap();
    assert!(status.enabled && status.error.is_none(), "{status:?}");
    assert_eq!(status.mtu, Some(1400));
    assert_eq!(api::get_proxy_mode().unwrap(), 1);
    check_route("192.0.2.3".parse().unwrap(), "testwan", true);
    check_route("192.168.3.2".parse().unwrap(), "testwan", true);
    check_route("fdff:abcd::99".parse().unwrap(), "testwan6", true);
    for (address, device) in [
        ("192.168.23.2", "testwan"),
        ("224.0.0.167", "testwan"),
        ("100.100.100.100", "testmesh"),
        ("fd7a:115c:a1e0::2", "testmesh"),
    ] {
        let route = ip(&format!("route get {address}"));
        assert!(route.contains(&format!(" dev {device} ")), "{route}");
    }
    let _lan_namespace = localsend::round_trip();
    check_route("198.18.0.9".parse().unwrap(), "corduit0", true);
    for (peer, expected) in [
        ("[::ffff:203.0.113.9]:443", Some(b"testwan".as_slice())),
        ("[::ffff:127.0.0.1]:443", None),
        ("[::1]:443", None),
    ] {
        let peer: SocketAddr = peer.parse().unwrap();
        let udp = outbound::udp_bind("0.0.0.0:0".parse().unwrap(), peer).unwrap();
        assert_eq!(
            socket2::SockRef::from(&udp).device().unwrap().as_deref(),
            expected
        );
        udp.connect(peer).unwrap();
        if expected.is_some() {
            assert_eq!(
                udp.local_addr().unwrap().ip().to_canonical(),
                "192.0.2.2".parse::<IpAddr>().unwrap()
            );
        }
    }
    for target in targets {
        check_route(target, "corduit0", true);
        tcp_round_trip(&upstream, target, 443);
        dns_round_trip(target);
    }
    let status = api::disable_tun_mode().unwrap();
    assert!(!status.enabled && status.error.is_none(), "{status:?}");
    assert_eq!(api::get_proxy_mode().unwrap(), 3);
    check_restored();
    for (mode, code, port) in [("rule", 3, 8443), ("direct", 2, 9443)] {
        let status = api::enable_tun_mode_with_mode(mode.into()).unwrap();
        assert!(status.enabled && status.error.is_none(), "{status:?}");
        assert_eq!(api::get_proxy_mode().unwrap(), code);
        assert!(corduit::dns::trusted::is_active());
        for target in targets {
            check_route(target, "corduit0", true);
            if mode == "rule" {
                tcp_round_trip(&upstream, target, 4443);
            } else {
                direct_syn(target, 4443);
            }
            direct_syn(target, port);
            dns_round_trip(target);
        }
        let status = api::disable_tun_mode().unwrap();
        assert!(!status.enabled && status.error.is_none(), "{status:?}");
        assert!(!corduit::dns::trusted::is_active());
        assert_eq!(api::get_proxy_mode().unwrap(), 3);
        check_restored();
    }
    api::stop_proxy().unwrap();
}
