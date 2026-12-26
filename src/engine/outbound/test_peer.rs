//! Readiness for local sing-box interoperability tests. Binding the same port
//! to probe startup can win the race and prevent the server from starting.
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) struct Peer(pub(super) Child);

pub(super) fn accept(listener: &std::net::TcpListener, timeout: Duration) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + timeout;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept on {:?}: {e}", listener.local_addr()),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(timeout)).unwrap();
    socket.set_write_timeout(Some(timeout)).unwrap();
    socket
}

/// Keep peer diagnostics for an assertion failure even with a temporary directory.
pub(crate) struct Diagnostics<'a>(pub &'a Path);

impl Drop for Diagnostics<'_> {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Ok(log) = std::fs::read_to_string(self.0.join("peer.log"))
        {
            eprintln!(
                "{}",
                log.lines()
                    .rev()
                    .take(20)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Drop the child before removing the directory, including during unwinding.
pub(super) fn temporary(settings: String) -> (Peer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    (launch(dir.path(), settings), dir)
}

// PacketAddr and legacy UoT have no connection-level destination. Give the
// peer a second routing decision on each UDP mapping, with only the local
// test endpoints permitted to leave the inner listener.
fn datagram_hop() -> (String, String, &'static str) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).unwrap();
    let secret = u128::from_ne_bytes(key);
    let hop = format!(r#""type":"shadowsocks","method":"aes-128-gcm","password":"{secret:032x}""#);
    (
        format!(
            r#",{{{hop},"tag":"datagram","network":"udp","listen":"127.0.0.1","listen_port":{port}}}"#
        ),
        format!(r#",{{{hop},"tag":"envelope","server":"127.0.0.1","server_port":{port}}}"#),
        r#"{"inbound":"peer","network":"udp","action":"route","outbound":"envelope"},"#,
    )
}

pub(super) fn loopback_settings(inbound: &str, tcp: u16, udp: u16, packet_addr: bool) -> String {
    let (listener, relay, rule) = if packet_addr {
        datagram_hop()
    } else {
        (String::new(), String::new(), "")
    };
    format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "inbounds":[{{"tag":"peer",{inbound}}}{listener}],
        "outbounds":[{{"type":"direct","tag":"origin","inet4_bind_address":"127.0.0.1","inet6_bind_address":"::1"}}{relay}],
        "route":{{"rules":[{rule}
            {{"network":"tcp","ip_cidr":"127.0.0.1/32","port":{tcp},"action":"route","outbound":"origin"}},
            {{"network":"udp","ip_cidr":"127.0.0.1/32","port":{udp},"action":"route","outbound":"origin"}},
            {{"action":"reject"}}]}}
    }}"#
    )
}

pub(super) fn addressed_settings(inbound: &str, tcp: u16, v4: u16, v6: u16) -> String {
    let (listener, relay, rule) = datagram_hop();
    format!(
        r#"{{
        "log":{{"level":"info","output":"peer.log"}},
        "dns":{{"servers":[{{"type":"hosts","tag":"fixed","predefined":{{"v4.test":"127.0.0.1","v6.test":"::1"}}}}]}},
        "inbounds":[{{"tag":"peer",{inbound}}}{listener}],
        "outbounds":[{{"type":"direct","tag":"origin","inet4_bind_address":"127.0.0.1","inet6_bind_address":"::1"}}{relay}],
        "route":{{"rules":[{rule}
            {{"network":"tcp","ip_cidr":"127.0.0.1/32","port":{tcp},"action":"route","outbound":"origin"}},
            {{"inbound":"datagram","domain":["v4.test","v6.test"],"action":"resolve","server":"fixed"}},
            {{"inbound":"datagram","ip_cidr":"127.0.0.1/32","port":{v4},"action":"route","outbound":"origin","udp_disable_domain_unmapping":true}},
            {{"inbound":"datagram","ip_cidr":"::1/128","port":{v6},"action":"route","outbound":"origin","udp_disable_domain_unmapping":true}},
            {{"action":"reject"}}]}}
    }}"#
    )
}

pub(crate) fn launch(directory: &Path, settings: String) -> Peer {
    let exe = std::fs::canonicalize(std::env::var_os("CORDUIT_SING_BOX").unwrap()).unwrap();
    std::fs::write(directory.join("config.json"), settings).unwrap();
    let mut peer = Peer(
        Command::new(exe)
            .args(["run", "-c", "config.json"])
            .stdin(Stdio::null())
            .current_dir(directory)
            .spawn()
            .unwrap(),
    );
    wait_ready(&mut peer.0, directory);
    peer
}

pub(super) fn wait_ready(child: &mut Child, directory: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let path = directory.join("peer.log");
    loop {
        let log = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            child.try_wait().unwrap().is_none(),
            "sing-box exited during startup: {log}"
        );
        if log.contains("sing-box started") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "sing-box startup timed out: {log}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
