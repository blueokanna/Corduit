//! The test process stays outside the new cgroup. Only the short-lived socket
//! producers run inside it. Route changes disappear with the network namespace.
#[cfg(target_os = "linux")]
use super::{TIMEOUT, TunConfig, TunDevice};
use super::{ip, require_empty_namespace};
use corduit::netstack::ebpf::UidSelection;
#[cfg(target_os = "linux")]
use corduit::netstack::ebpf::{SocketMarkLink, SocketMarkRoutes};
#[cfg(target_os = "linux")]
use corduit::netstack::solidtcp::packet::{TransportInfo, parse_packet};
use socket2::{Domain, Socket, Type};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::time::Instant;

const BIT: u32 = 0x4000_0000;
const SELECTED: u32 = 65534;
const EXCLUDED: u32 = 65533;
const TARGETS: [&str; 2] = ["203.0.113.17:4443", "[2001:db8:2::17]:4443"];

struct Group(PathBuf);

impl Group {
    fn create() -> Self {
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/corduit-test-{}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn check(&self, uid: u32, marked: bool) {
        self.run(uid, u8::from(marked));
    }

    fn run(&self, uid: u32, action: u8) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "ebpf::socket_producer",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        // Do not let the child create any sockets until it has joined our group.
        let joined = fs::write(self.0.join("cgroup.procs"), child.id().to_string());
        let mut input = child.stdin.take().unwrap();
        let sent = joined.and_then(|()| input.write_all(&[uid as u8, (uid >> 8) as u8, action]));
        drop(input);
        let status = child.wait().unwrap();
        sent.unwrap();
        assert!(status.success(), "socket producer for UID {uid} failed");
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir(&self.0) {
            eprintln!("failed to remove {}: {e}", self.0.display());
            assert!(std::thread::panicking());
        }
    }
}

#[test]
#[ignore = "child process of the cgroup tests only"]
fn socket_producer() {
    let mut bytes = [0; 3];
    std::io::stdin().read_exact(&mut bytes).unwrap();
    let uid = u32::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    assert!(matches!(uid, 0 | SELECTED | EXCLUDED));
    // SAFETY: Only the separate producer process drops its privileges. Both
    // calls take scalar IDs, with no borrowed storage or pointers.
    assert_eq!(unsafe { libc::setgid(uid) }, 0);
    assert_eq!(unsafe { libc::setuid(uid) }, 0);
    for address in TARGETS {
        let peer: SocketAddr = address.parse().unwrap();
        if bytes[2] == 2 {
            super::dns_round_trip(peer.ip());
            continue;
        }
        for kind in [Type::DGRAM, Type::STREAM] {
            let socket = Socket::new(Domain::for_address(peer), kind, None).unwrap();
            assert_eq!(socket.mark().unwrap() & BIT, BIT * u32::from(bytes[2]));
            if bytes[2] == 0 {
                continue;
            }
            if kind == Type::DGRAM {
                assert_eq!(socket.send_to(b"marked", &peer.into()).unwrap(), 6);
            } else {
                socket.set_nonblocking(true).unwrap();
                let err = socket.connect(&peer.into()).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINPROGRESS));
            }
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires an isolated network namespace, writable cgroup v2, BPF links and TUN"]
fn marked_sockets_reach_tun() {
    require_empty_namespace();
    assert!(std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").is_file());
    ip("link set lo up");
    let mut device = TunDevice::with_config(TunConfig {
        name: "marktest".into(),
        ..Default::default()
    })
    .unwrap();
    device.start().unwrap();
    let mut rx = device.take_receiver().unwrap();
    ip("-6 addr add fdfe:dcba:9876::1/128 dev marktest nodad");
    ip("link add marklan type dummy");
    ip("link set marklan up");
    ip("addr add 192.168.23.1/24 dev marklan");
    ip("route add 224.0.0.0/4 dev marklan");
    ip("route add 100.64.0.0/10 dev marklan");
    let group = Group::create();
    let directory = File::open(&group.0).unwrap();
    let attach = |dir: &File| {
        SocketMarkRoutes::attach(
            dir,
            "marktest",
            40123,
            100,
            BIT,
            UidSelection::Except(&[EXCLUDED]),
        )
    };
    let snapshot = || {
        [
            ip("-4 rule show"),
            ip("-6 rule show"),
            ip("-4 route show table all"),
            ip("-6 route show table all"),
        ]
    };
    // A table may be in use even when no rule refers to it. Do not adopt it.
    ip("-6 route add 2001:db8:7::/64 dev marktest table 40123");
    let existing = snapshot();
    assert_eq!(
        attach(&directory).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(snapshot(), existing);
    ip("-6 route del 2001:db8:7::/64 dev marktest table 40123");
    ip("-4 rule add priority 100 from 192.0.2.1 table 124");
    let existing = snapshot();
    assert_eq!(
        attach(&directory).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(snapshot(), existing);
    ip("-4 rule del priority 100 from 192.0.2.1 table 124");
    ip("-6 rule add priority 90 fwmark 0x40000000/0x40000000 table 124");
    let existing = snapshot();
    assert_eq!(
        attach(&directory).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(snapshot(), existing);
    ip("-6 rule del priority 90 fwmark 0x40000000/0x40000000 table 124");
    ip("-4 rule add priority 90 fwmark 0/0x40000000 table 124");
    let existing = snapshot();
    assert_eq!(
        attach(&directory).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(snapshot(), existing);
    ip("-4 rule del priority 90 fwmark 0/0x40000000 table 124");
    // A different, explicitly masked bit remains available to another manager.
    ip("-4 rule add priority 90 fwmark 1/1 table 124");
    let existing = snapshot();
    drop(attach(&directory).unwrap());
    assert_eq!(snapshot(), existing);
    ip("-4 rule del priority 90 fwmark 1/1 table 124");
    // A higher-priority policy can shadow an otherwise successful install.
    ip("-6 rule add priority 90 to 2001:db8:2::/64 unreachable");
    let existing = snapshot();
    assert!(attach(&directory).is_err());
    assert_eq!(snapshot(), existing);
    ip("-6 rule del priority 90 to 2001:db8:2::/64 unreachable");
    let initial = snapshot();
    // Reject a non-cgroup directory before any route changes.
    assert!(attach(&File::open("/proc").unwrap()).is_err());
    assert_eq!(snapshot(), initial);
    let mut routes = attach(&directory).unwrap();
    let installed = snapshot();
    assert_ne!(installed, initial);
    assert!(attach(&directory).is_err());
    assert_eq!(snapshot(), installed);
    for address in ["192.168.23.2", "224.0.0.167", "100.100.100.100"] {
        let route = ip(&format!("route get {address} mark {BIT}"));
        assert!(route.contains(" dev marklan "), "{route}");
    }
    group.check(0, false);
    group.check(EXCLUDED, false);
    group.check(SELECTED, true);
    let end = Instant::now() + TIMEOUT;
    let mut seen = [[false; 2]; 2];
    while seen != [[true; 2]; 2] {
        let packet = rx
            .recv_timeout(end.checked_duration_since(Instant::now()).unwrap())
            .unwrap();
        let ip = parse_packet(&packet).unwrap();
        let family = usize::from(ip.dst_addr.is_ipv6());
        if ip.dst_socket() != Some(TARGETS[family].parse().unwrap()) {
            continue;
        }
        if ip.is_tcp_syn() {
            seen[family][0] = true;
        } else if matches!(ip.transport, TransportInfo::Udp(_)) {
            assert_eq!(&packet[ip.payload_offset + 8..], b"marked");
            seen[family][1] = true;
        }
    }
    routes.detach();
    group.check(SELECTED, false);
    assert_eq!(snapshot(), installed);
    let second = SocketMarkLink::attach(&directory, BIT, UidSelection::Only(&[SELECTED])).unwrap();
    group.check(EXCLUDED, false);
    group.check(SELECTED, true);
    drop(second);
    group.check(SELECTED, false);
    routes.stop().unwrap();
    routes.stop().unwrap();
    assert_eq!(snapshot(), initial);
    drop(attach(&directory).unwrap());
    assert_eq!(snapshot(), initial);
    device.stop().unwrap();
}

fn start_dns_proxy() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    corduit::api::start_proxy_from_yaml(format!(
        r#"{{
        "general":{{"mode":"rule","ipv6":true,"socks_port":{port},"tun":{{"auto-route":false}}}},
        "dns":{{"enable":false,"hosts":{{"tun.test":"192.0.2.99"}}}},
        "inbounds":[{{"type":"socks5","tag":"local","listen":"127.0.0.1","port":{port}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}}],
        "rules":[{{"type":"match","outbound":"DIRECT"}}]
    }}"#
    ))
    .unwrap();
}

#[cfg(target_os = "android")]
#[test]
#[ignore = "requires a rooted Android device and a fresh network namespace with TUN"]
fn rooted_tun_forwards_host_routed_dns_and_stops() {
    use corduit::api;
    require_empty_namespace();
    ip("link set lo up");
    start_dns_proxy();
    let status =
        api::start_rooted_android_tun("rule", "fdfe:dcba:9876::1/128".parse().unwrap()).unwrap();
    assert!(status.enabled && status.error.is_none(), "{status:?}");
    for target in TARGETS {
        let addr = target.parse::<SocketAddr>().unwrap().ip();
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        ip(&format!("route add {addr}/{prefix} dev corduit0"));
        super::dns_round_trip(addr);
    }
    api::stop_proxy().unwrap();
    let status = api::get_tun_status().unwrap();
    assert!(!status.enabled && status.error.is_none(), "{status:?}");
    assert!(!ip("-o link show").contains(": corduit0:"));
}

#[test]
#[ignore = "requires an isolated network namespace, writable cgroup v2, BPF links and TUN"]
fn runtime_uid_policy_forwards_dns_and_cleans_up_on_stop() {
    use corduit::api;
    require_empty_namespace();
    ip("link set lo up");
    ip("link add testwan type dummy");
    ip("link set testwan up");
    ip("addr add 192.0.2.2/24 dev testwan");
    ip("-6 addr add 2001:db8:1::2/64 dev testwan nodad");
    ip("route add default dev testwan");
    ip("-6 route add default dev testwan");
    let group = Group::create();
    let dir = File::open(&group.0).unwrap();
    let attach =
        || api::attach_tun_uid_policy(&dir, 40123, 100, BIT, UidSelection::Only(&[SELECTED]));
    assert!(attach().is_err());
    let original = [ip("-4 rule show"), ip("-6 rule show")];
    start_dns_proxy();
    for drain in [true, false] {
        #[cfg(target_os = "linux")]
        let status = api::enable_tun_mode_with_mode("rule".into()).unwrap();
        #[cfg(target_os = "android")]
        let status =
            api::start_rooted_android_tun("rule", "fdfe:dcba:9876::1/128".parse().unwrap())
                .unwrap();
        assert!(status.enabled && status.error.is_none(), "{status:?}");
        attach().unwrap();
        assert!(attach().is_err());
        for addr in ["203.0.113.17", "2001:db8:2::17"] {
            assert!(ip(&format!("route get {addr}")).contains(" dev testwan "));
            assert!(ip(&format!("route get {addr} mark 0x40000001")).contains(" dev corduit0 "));
        }
        group.check(EXCLUDED, false);
        group.run(SELECTED, 2);
        if drain {
            api::detach_tun_uid_policy();
            api::detach_tun_uid_policy();
            group.check(SELECTED, false);
            assert!(ip("route get 203.0.113.17 mark 0x40000001").contains(" dev corduit0 "));
        }
        let status = if cfg!(target_os = "android") && !drain {
            api::stop_proxy().unwrap();
            api::get_tun_status().unwrap()
        } else {
            api::disable_tun_mode().unwrap()
        };
        assert!(!status.enabled && status.error.is_none(), "{status:?}");
        group.check(SELECTED, false);
        assert_eq!([ip("-4 rule show"), ip("-6 rule show")], original);
        for family in ["-4", "-6"] {
            assert!(!ip(&format!("{family} route show table all")).contains("table 40123"));
        }
    }
    api::stop_proxy().unwrap();
}
