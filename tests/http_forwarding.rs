#![cfg(feature = "std")]

use corduit::api;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

fn headers(input: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(input.read_line(&mut head).unwrap(), 0, "{head}");
    }
    head
}

#[test]
fn literal_cidr_forwards_large_response_without_waiting_for_origin_eof() {
    const SIZE: usize = 512 * 1024 + 7;
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = origin.local_addr().unwrap();
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = inbound.local_addr().unwrap();
    let port = address.port();
    drop(inbound);
    api::initialize_corduit(format!(r#"{{
        "general":{{"mode":"rule","ipv6":false,"mixed_port":{port},"bind_address":"127.0.0.1","allow_lan":false,"log_level":"warn","tcp_concurrent":false}},
        "dns":{{"enable":false,"listen":"127.0.0.1:0","nameservers":[],"fallback":[],"enhanced_mode":"normal"}},
        "inbounds":[{{"inbound_type":"mixed","tag":"mixed","listen":"127.0.0.1","port":{port},"options":"{{}}"}}],
        "outbounds":[{{"tag":"DIRECT","outbound_type":"direct","options":"{{}}"}},{{"tag":"REJECT","outbound_type":"reject","options":"{{}}"}}],
        "rules":[{{"rule_type":"ip_cidr","payload":"127.0.0.1/32","outbound":"DIRECT","no_resolve":true}},{{"rule_type":"match","payload":"","outbound":"REJECT"}}]
    }}"#)).unwrap();
    api::start_corduit().unwrap();
    let (received, release) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let mut socket = BufReader::new(origin.accept().unwrap().0);
        socket
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .get_ref()
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let head = headers(&mut socket);
        assert!(head.starts_with("GET /path?q=1 HTTP/1.1\r\n"), "{head}");
        assert!(head.contains(&format!("Host: {target}\r\n")), "{head}");
        assert!(head.contains("Connection: close\r\n"));
        let stream = socket.get_mut();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\nConnection: keep-alive\r\n\r\n"
        )
        .unwrap();
        stream.write_all(&vec![0x5a; SIZE]).unwrap();
        release.recv_timeout(Duration::from_secs(10)).unwrap();
    });
    let mut client = BufReader::new(TcpStream::connect(address).unwrap());
    client
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client.get_mut(),
        "GET http://{target}/path?q=1 HTTP/1.1\r\nHost: ignored.test\r\n\r\n"
    )
    .unwrap();
    let head = headers(&mut client);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = vec![0; SIZE];
    client.read_exact(&mut body).unwrap();
    assert!(body.iter().all(|byte| *byte == 0x5a));
    received.send(()).unwrap();
    server.join().unwrap();
    // Reuse the inbound connection. The second literal must hit REJECT.
    client
        .get_mut()
        .write_all(
            b"GET http://127.0.0.2/ HTTP/1.1\r\nHost: 127.0.0.2\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let head = headers(&mut client);
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    api::stop_corduit().unwrap();
}
