//! Exercise UID selection, policy routing and both transparent listeners in an
//! empty Android namespace. A veth peer acts as an independent origin.
use super::{
    Command, Domain, IpAddr, Protocol, Socket, SocketAddr, TIMEOUT, TcpListener, Type, bind,
    exercise,
};
use crate::{ip, require_empty_namespace};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

fn mangle(tool: &str, args: &str) -> String {
    let output = Command::new(tool)
        .args(["-t", "mangle"])
        .args(args.split_ascii_whitespace())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{tool} {args}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn snapshot() -> [String; 6] {
    [
        ip("-4 rule show"),
        ip("-6 rule show"),
        ip("-4 route show table 31481"),
        ip("-6 route show table 31481"),
        mangle("iptables", "-S"),
        mangle("ip6tables", "-S"),
    ]
}

fn tcp(client_ip: IpAddr, server: TcpListener) {
    let destination = server.local_addr().unwrap();
    let ip = destination.ip();
    let socket = Socket::new(
        Domain::for_address(destination),
        Type::STREAM,
        Some(Protocol::TCP),
    )
    .unwrap();
    socket
        .bind(&SocketAddr::new(client_ip, 19302).into())
        .unwrap();
    socket
        .connect_timeout(&destination.into(), TIMEOUT)
        .unwrap();
    let mut client = std::net::TcpStream::from(socket);
    client.write_all(b"through proxy").unwrap();
    server.set_nonblocking(true).unwrap();
    let end = Instant::now() + TIMEOUT;
    let (mut peer, address) = loop {
        match server.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{ip} TPROXY TCP: {e}"),
        }
    };
    assert_ne!(address.port(), 19302, "client bypassed TPROXY");
    peer.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut data = [0; 13];
    peer.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"through proxy");
    peer.write_all(b"ok").unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    client.read_exact(&mut data[..2]).unwrap();
    assert_eq!(&data[..2], b"ok");
}

const CLIENT: u32 = 65534;
const GATEWAY: [&str; 2] = ["198.51.100.1", "2001:db8:2::1"];

fn policy() -> Command {
    let mut helper = Command::new("sh");
    helper.args([
        "-c",
        include_str!("../../platform/android/tproxy.sh"),
        "corduit-tproxy",
        &std::process::id().to_string(),
        "0",
        &CLIENT.to_string(),
        "19500",
        "19501",
    ]);
    helper
}

#[test]
#[ignore = "child process of the Android TPROXY test only"]
fn client() {
    assert!(mangle("ip6tables", "-S OUTPUT").contains("CDOUT_"));
    let origins = super::peer_sockets(false, |addresses, ports| {
        addresses.map(|addr| {
            let udp = ports.map(|p| bind(addr, p, false));
            (udp, TcpListener::bind((addr, 19402)).unwrap())
        })
    });
    ip("link set wan up");
    ip("addr add 198.51.100.1/24 dev wan");
    ip("-6 addr add 2001:db8:2::1/64 dev wan nodad");
    // SAFETY: only the fixture subprocess drops privileges before creating client sockets.
    assert_eq!(unsafe { libc::setgid(CLIENT) }, 0);
    assert_eq!(unsafe { libc::setuid(CLIENT) }, 0);
    for (source, (servers, listener)) in GATEWAY.into_iter().zip(origins) {
        let client_ip = source.parse().unwrap();
        exercise(
            [19300, 19301].map(|p| bind(client_ip, p, false)),
            servers,
            client_ip,
        );
        tcp(client_ip, listener);
    }
}

#[test]
#[ignore = "requires root and a fresh Android network namespace with iptables TPROXY"]
fn dual_stack_relay_and_policy_teardown() {
    require_empty_namespace();
    ip("link set lo up");
    super::start();
    let before = snapshot();
    // An IPv6 conflict must roll back IPv4 and preserve the foreign rule.
    ip("-6 rule add priority 9950 lookup 40120");
    let conflict = snapshot();
    assert!(!policy().status().unwrap().success());
    assert_eq!(snapshot(), conflict);
    ip("-6 rule del priority 9950 lookup 40120");
    let mut helper = policy().spawn().unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while !mangle("ip6tables", "-S OUTPUT").contains("CDOUT_") {
        assert!(helper.try_wait().unwrap().is_none() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(30));
    }
    let live = snapshot();
    assert!(!policy().status().unwrap().success());
    assert_eq!(snapshot(), live);
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "tproxy::android::client",
            "--nocapture",
        ])
        .status()
        .unwrap();
    // SAFETY: The helper is our own foreground child in the test namespace.
    assert_eq!(unsafe { libc::kill(helper.id() as i32, libc::SIGTERM) }, 0);
    assert!(helper.wait().unwrap().success());
    assert_eq!(snapshot(), before);
    super::stop();
    assert!(status.success());
}
