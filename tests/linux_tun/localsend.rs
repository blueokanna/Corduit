//! Exercise LocalSend's discovery and transfer addresses across a veth pair.
use super::{TIMEOUT, ip, tun_peer};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 168, 23, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 23, 2);
const PORT: u16 = 53317;
const ANNOUNCEMENT: &[u8] =
    br#"{"alias":"Corduit test","version":"2.0","port":53317,"protocol":"http","announce":true}"#;
const PAYLOAD: [u8; 8192] = [0x37; 8192];

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(output: &mut impl BufRead, message: &str) {
    let mut line = String::new();
    loop {
        assert_ne!(output.read_line(&mut line).unwrap(), 0, "missing {message}");
        if line.trim_end() == message {
            return;
        }
        line.clear();
    }
}

pub(super) fn round_trip() -> File {
    let mut peer = Peer(
        Command::new("unshare")
            .args(["--net", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "localsend::peer", "--nocapture"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(peer.0.stdout.take().unwrap());
    wait_for(&mut output, "LocalSend peer namespace ready");
    let pid = peer.0.id();
    // Keep the veth peer and the default egress up after the child exits.
    let namespace = File::open(format!("/proc/{pid}/ns/net")).unwrap();
    ip(&format!("link set testpeer netns {pid}"));
    peer.0.stdin.take().unwrap().write_all(b"\n").unwrap();
    wait_for(&mut output, "LocalSend peer sockets ready");

    let discovery = UdpSocket::bind((CLIENT, 0)).unwrap();
    discovery.set_read_timeout(Some(TIMEOUT)).unwrap();
    assert_eq!(
        discovery.send_to(ANNOUNCEMENT, (GROUP, PORT)).unwrap(),
        ANNOUNCEMENT.len()
    );
    let mut response = [0; 128];
    let (len, source) = discovery.recv_from(&mut response).unwrap();
    assert_eq!(source, SocketAddr::from((PEER, PORT)));
    assert_eq!(&response[..len], b"discovered");

    let mut transfer =
        TcpStream::connect_timeout(&SocketAddr::from((PEER, PORT)), TIMEOUT).unwrap();
    assert_eq!(transfer.local_addr().unwrap().ip(), CLIENT);
    transfer.set_read_timeout(Some(TIMEOUT)).unwrap();
    transfer.set_write_timeout(Some(TIMEOUT)).unwrap();
    transfer.write_all(&PAYLOAD).unwrap();
    transfer.read_exact(&mut response[..2]).unwrap();
    assert_eq!(&response[..2], b"ok");
    assert!(peer.0.wait().unwrap().success());
    namespace
}

#[test]
#[ignore = "child process of global_capture_and_teardown only"]
fn peer() {
    super::require_empty_namespace();
    println!("LocalSend peer namespace ready");
    io::stdout().flush().unwrap();
    io::stdin().read_exact(&mut [0]).unwrap();
    ip("link set testpeer up");
    ip(&format!("addr add {PEER}/24 dev testpeer"));
    let discovery = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT)).unwrap();
    discovery.join_multicast_v4(&GROUP, &PEER).unwrap();
    discovery.set_read_timeout(Some(TIMEOUT)).unwrap();
    let transfer = TcpListener::bind((PEER, PORT)).unwrap();
    println!("LocalSend peer sockets ready");
    io::stdout().flush().unwrap();

    let mut packet = [0; 1024];
    let (len, source) = discovery.recv_from(&mut packet).unwrap();
    assert_eq!(source.ip(), CLIENT);
    assert_eq!(&packet[..len], ANNOUNCEMENT);
    discovery.send_to(b"discovered", source).unwrap();
    let mut stream = tun_peer::accept_connection(&transfer);
    assert_eq!(stream.peer_addr().unwrap().ip(), CLIENT);
    let mut payload = [0; PAYLOAD.len()];
    stream.read_exact(&mut payload).unwrap();
    assert_eq!(payload, PAYLOAD);
    stream.write_all(b"ok").unwrap();
}
