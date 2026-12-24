//! Real Netfilter delivery over loopback and between three network namespaces.
use super::{TIMEOUT, api, ip, require_empty_namespace};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::process::Command;

fn nft(rule: &str) {
    let output = Command::new("nft").arg(rule).output().unwrap();
    assert!(
        output.status.success(),
        "nft {rule}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn bind(ip: IpAddr, port: u16, origin: bool) -> UdpSocket {
    let addr = SocketAddr::new(ip, port);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)).unwrap();
    // The local test origin and Corduit's transient reply socket must be able
    // to use the same source. The origin stays unconnected throughout.
    if origin {
        socket.set_reuse_address(true).unwrap();
    }
    socket.bind(&addr.into()).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket.into()
}

fn exercise(clients: [UdpSocket; 2], origins: [UdpSocket; 2], egress: IpAddr) {
    let mut paths = [[None; 2]; 2];
    let mut buf = [0; 16];
    for round in 0..2 {
        for (c, client) in clients.iter().enumerate() {
            for (t, origin) in origins.iter().enumerate() {
                client
                    .send_to(&[round, c as u8, t as u8], origin.local_addr().unwrap())
                    .unwrap();
            }
        }
        for (t, origin) in origins.iter().enumerate() {
            let mut seen = [false; 2];
            for _ in &clients {
                let (n, from) = origin.recv_from(&mut buf).unwrap();
                assert_eq!(from.ip(), egress);
                assert_eq!(n, 3);
                let c = usize::from(buf[1]);
                assert_eq!(buf[..n], [round, c as u8, t as u8]);
                assert!(!std::mem::replace(&mut seen[c], true));
                // A packet that bypassed TPROXY would retain its client port.
                assert!(
                    !clients
                        .iter()
                        .any(|client| client.local_addr().unwrap() == from)
                );
                assert_eq!(*paths[t][c].get_or_insert(from), from);
            }
            assert_ne!(paths[t][0], paths[t][1]);
        }
        // Delay all replies until all four requests have arrived. Reverse the
        // target order and return two datagrams per request, including empty.
        for (t, origin) in origins.iter().enumerate().rev() {
            for (c, peer) in paths[t].iter().enumerate() {
                let peer = peer.unwrap();
                origin.send_to(&[round, c as u8, t as u8, 1], peer).unwrap();
                origin.send_to(&[], peer).unwrap();
            }
        }
        for (c, client) in clients.iter().enumerate() {
            let mut seen = [[false; 2]; 2];
            for _ in 0..4 {
                let (n, from) = client.recv_from(&mut buf).unwrap();
                let t = origins
                    .iter()
                    .position(|origin| origin.local_addr().unwrap() == from)
                    .unwrap();
                if n != 0 {
                    assert_eq!(buf[..n], [round, c as u8, t as u8, 1]);
                }
                assert!(!std::mem::replace(&mut seen[t][usize::from(n == 0)], true));
            }
            assert_eq!(seen, [[true; 2]; 2]);
        }
    }
}

// Only the worker enters the peer namespace. Its sockets keep the namespace
// alive after join, so the test can drive both ends without polling a child.
fn peer(client: bool) -> [[UdpSocket; 2]; 2] {
    let gateway = std::process::id();
    std::thread::spawn(move || {
        // SAFETY: this new thread has no sockets and never enters the engine.
        // CLONE_NEWNET creates a private network namespace for this thread.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        require_empty_namespace();
        let (link, v4, v6, ports) = if client {
            ("lan", "192.0.2", "2001:db8:1", [19300, 19301])
        } else {
            ("wan", "198.51.100", "2001:db8:2", [19400, 19401])
        };
        ip(&format!(
            "link add peer0 type veth peer name {link} netns {gateway}"
        ));
        ip("link set lo up");
        ip("link set peer0 up");
        ip(&format!("addr add {v4}.2/24 dev peer0"));
        ip(&format!("-6 addr add {v6}::2/64 dev peer0 nodad"));
        if client {
            ip(&format!("route add 198.51.100.0/24 via {v4}.1 dev peer0"));
            ip(&format!(
                "-6 route add 2001:db8:2::/64 via {v6}::1 dev peer0"
            ));
        }
        // The origin has no route to the client. A raw forward cannot pass.
        [format!("{v4}.2"), format!("{v6}::2")]
            .map(|address| ports.map(|port| bind(address.parse().unwrap(), port, false)))
    })
    .join()
    .unwrap()
}

fn routed() {
    let clients = peer(true);
    let origins = peer(false);
    for (link, v4, v6) in [
        ("lan", "192.0.2.1", "2001:db8:1::1"),
        ("wan", "198.51.100.1", "2001:db8:2::1"),
    ] {
        ip(&format!("link set {link} up"));
        ip(&format!("addr add {v4}/24 dev {link}"));
        ip(&format!("-6 addr add {v6}/64 dev {link} nodad"));
    }
    let paths = [
        ("ip", "198.51.100.2", "127.0.0.1:19500", "198.51.100.1"),
        ("ip6", "2001:db8:2::2", "[::1]:19501", "2001:db8:2::1"),
    ];
    for ((family, destination, listen, egress), (clients, origins)) in
        paths.into_iter().zip(clients.into_iter().zip(origins))
    {
        let flag = if family == "ip" { "-4" } else { "-6" };
        ip(&format!(
            "{flag} route add local default dev lo table 40124"
        ));
        ip(&format!(
            "{flag} rule add priority 100 fwmark 0x2000/0x2000 lookup 40124"
        ));
        assert!(ip(&format!("{flag} route get {destination} mark 0x2000")).contains("local"));
        nft(&format!(
            "add rule inet corduit_test pre iifname lan {family} daddr {destination} udp dport 19400-19401 tproxy {family} to {listen} meta mark set 0x2000 accept"
        ));
        exercise(clients, origins, egress.parse().unwrap());
        ip(&format!(
            "{flag} rule del priority 100 fwmark 0x2000/0x2000 lookup 40124"
        ));
        ip(&format!(
            "{flag} route del local default dev lo table 40124"
        ));
    }
}

#[test]
#[ignore = "requires a fresh network namespace, CAP_SYS_ADMIN, CAP_NET_ADMIN, veth, nft and nft_tproxy"]
fn intercepted_udp_preserves_each_original_endpoint() {
    require_empty_namespace();
    ip("link set lo up");
    api::start_proxy_from_yaml(
        r#"{
        "general":{"mode":"rule","ipv6":true},
        "dns":{"enable":false},
        "inbounds":[
            {"type":"tproxy","tag":"capture4","listen":"127.0.0.1","port":19500,"udp":true},
            {"type":"tproxy","tag":"capture6","listen":"::1","port":19501,"udp":true}
        ],
        "outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"reject","tag":"REJECT"}],
        "rules":[{"type":"in-type","payload":"TPROXY","outbound":"DIRECT"},
                 {"type":"match","outbound":"REJECT"}]
    }"#
        .into(),
    )
    .unwrap();
    nft("create table inet corduit_test");
    nft(
        "add chain inet corduit_test pre { type filter hook prerouting priority -150; policy accept; }",
    );
    for (family, ip, port) in [("ip", "127.0.0.1", 19500), ("ip6", "::1", 19501)] {
        let ip = ip.parse::<IpAddr>().unwrap();
        let listener = SocketAddr::new(ip, port);
        // Only the two fixture clients are intercepted. DIRECT's new socket
        // must be able to reach the real origin without looping back into TPROXY.
        nft(&format!(
            "add rule inet corduit_test pre iifname lo {family} daddr {ip} udp sport 19300-19301 udp dport 19400-19401 tproxy {family} to {listener} accept"
        ));
        exercise(
            [19300, 19301].map(|port| bind(ip, port, false)),
            [19400, 19401].map(|port| bind(ip, port, true)),
            ip,
        );
    }
    routed();
    nft("delete table inet corduit_test");
    api::stop_proxy().unwrap();
    for addr in ["127.0.0.1:19500", "[::1]:19501"] {
        let _udp = UdpSocket::bind(addr).unwrap();
        let _tcp = TcpListener::bind(addr).unwrap();
    }
}
