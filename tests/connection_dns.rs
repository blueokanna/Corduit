//! Exercise the mixed listener, the final dialer and the live connection list
//! against a loopback DNS server. A remote SOCKS5 target stays a domain.
#![cfg(feature = "std")]

use corduit::engine::connection_tracker::global_tracker;
use recurse_x::{Message, Name, RData, Record, RrType, qtype::RrClass};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

fn connect(proxy: SocketAddr, host: &str, port: u16, http: bool) -> TcpStream {
    let mut client = TcpStream::connect_timeout(&proxy, TIMEOUT).unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    if http {
        write!(
            client,
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = String::new();
        let mut reader = BufReader::new(&client);
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    } else {
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 3, host.len() as u8])
            .unwrap();
        client.write_all(host.as_bytes()).unwrap();
        client.write_all(&port.to_be_bytes()).unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
    }
    client.write_all(b"ping").unwrap();
    let mut reply = [0; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    client
}

#[test]
fn remote_names_do_not_reach_local_dns_and_direct_records_the_peer() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = dns.local_addr().unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = peer.local_addr().unwrap().port();
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = inbound.local_addr().unwrap();
    let port = proxy.port();
    let config = nextjson::from_str(&format!(
        r#"{{
        "general":{{"mode":"rule","ipv6":false,"log_level":"warn"}},
        "dns":{{"enable":true,"listen":"127.0.0.1:0","nameservers":["{endpoint}"],"ipv6":false}},
        "inbounds":[{{"type":"mixed","tag":"mixed","listen":"127.0.0.1","port":{port}}}],
        "outbounds":[{{"type":"direct","tag":"DIRECT"}},
                     {{"type":"socks5","tag":"REMOTE","server":"127.0.0.1","port":{remote}}}],
        "rules":[{{"type":"domain","payload":"direct.test","outbound":"DIRECT"}},
                 {{"type":"match","outbound":"REMOTE"}}]
    }}"#
    ))
    .unwrap();
    drop(inbound);
    let engine = corduit::Corduit::new(config).unwrap();
    engine.start().unwrap();
    let server = std::thread::spawn(move || {
        let mut sockets = Vec::new();
        for host in ["http.private.test", "socks.private.test", "direct.test"] {
            let mut stream = peer.accept().unwrap().0;
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            if host != "direct.test" {
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).unwrap();
                let mut target = vec![0; host.len() + 7];
                stream.read_exact(&mut target).unwrap();
                assert_eq!(&target[..5], &[5, 1, 0, 3, host.len() as u8]);
                assert_eq!(&target[5..target.len() - 2], host.as_bytes());
                assert!(target.ends_with(&443u16.to_be_bytes()));
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            }
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").unwrap();
            sockets.push(stream);
        }
        sockets
    });
    let http = connect(proxy, "http.private.test", 443, true);
    let socks = connect(proxy, "socks.private.test", 443, false);
    // A direct dial is the positive control for the same resolver. Any
    // earlier display query would also be queued on this socket.
    let direct = std::thread::spawn(move || connect(proxy, "direct.test", remote, true));
    dns.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut buf = [0; 4096];
    let mut expected = vec![RrType::A, RrType::AAAA];
    while !expected.is_empty() {
        let (n, from) = dns.recv_from(&mut buf).unwrap();
        let query = Message::parse(&buf[..n]).unwrap();
        let q = query.question().unwrap();
        assert_eq!(q.qname, Name::from_ascii("direct.test").unwrap());
        assert!(expected.contains(&q.qtype));
        expected.retain(|kind| *kind != q.qtype);
        let mut reply = Message::new(query.id);
        reply.flags.qr = true;
        reply.flags.ra = true;
        reply.flags.rd = query.flags.rd;
        reply.questions.clone_from(&query.questions);
        if q.qtype == RrType::A {
            reply.answers.push(Record {
                name: q.qname.clone(),
                rr_type: RrType::A,
                class: RrClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::LOCALHOST),
            });
        }
        dns.send_to(&reply.to_bytes().unwrap(), from).unwrap();
    }
    let direct = direct.join().unwrap();
    let peers = server.join().unwrap();
    dns.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    assert!(matches!(
        dns.recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    let rows = global_tracker().get_all();
    assert_eq!(rows.len(), 3);
    for (host, expected) in [
        ("http.private.test", None),
        ("socks.private.test", None),
        ("direct.test", Some("127.0.0.1")),
    ] {
        let row = rows.iter().find(|row| row.host == host).unwrap();
        assert_eq!(row.destination_ip().as_deref(), expected, "{host}");
    }
    drop((http, socks, direct, peers));
    engine.stop().unwrap();
}
