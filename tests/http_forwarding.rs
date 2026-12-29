#![cfg(feature = "std")]

use corduit::api;
use corduit::engine::{Config, Corduit};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

fn headers(input: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(input.read_line(&mut head).unwrap(), 0, "{head}");
    }
    head
}

fn start_mixed() -> SocketAddr {
    // Profiles require a nonzero port. Reserve it through initialization and
    // only retry a confirmed collision during the handoff to the listener.
    let mut retries = 3;
    loop {
        let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = inbound.local_addr().unwrap();
        let port = address.port();
        api::initialize_corduit(format!(r#"{{
        "general":{{"mode":"rule","ipv6":false,"mixed_port":{port},"bind_address":"127.0.0.1","allow_lan":false,"log_level":"warn","tcp_concurrent":false}},
        "dns":{{"enable":false,"listen":"127.0.0.1:0","nameservers":[],"fallback":[],"enhanced_mode":"normal"}},
        "inbounds":[{{"inbound_type":"mixed","tag":"mixed","listen":"127.0.0.1","port":{port},"options":"{{}}"}}],
        "outbounds":[{{"tag":"DIRECT","outbound_type":"direct","options":"{{}}"}},{{"tag":"REJECT","outbound_type":"reject","options":"{{}}"}}],
        "rules":[{{"rule_type":"ip_cidr","payload":"127.0.0.1/32","outbound":"DIRECT","no_resolve":true}},{{"rule_type":"match","payload":"","outbound":"REJECT"}}]
    }}"#)).unwrap();
        drop(inbound);
        match api::start_corduit() {
            Ok(()) => return address,
            Err(error)
                if retries > 0
                    && error
                        .to_string()
                        .contains(&format!("Failed to bind Mixed listener to {address}:"))
                    && TcpListener::bind(address)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                retries -= 1;
            }
            Err(error) => panic!("cannot start mixed listener: {error}"),
        }
    }
}

#[test]
fn literal_cidr_forwards_large_response_without_waiting_for_origin_eof() {
    const SIZE: usize = 512 * 1024 + 7;
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = origin.local_addr().unwrap();
    let address = start_mixed();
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

#[test]
fn http_and_mixed_route_get_and_connect_by_listener_and_socket_peer() {
    for kind in ["http", "mixed"] {
        let listen = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listen.local_addr().unwrap();
        let target = origin.local_addr().unwrap();
        let bind_client = || {
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            socket
                .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
                .unwrap();
            let port = socket.local_addr().unwrap().as_socket().unwrap().port();
            (socket, port)
        };
        let (get, get_port) = bind_client();
        let (connect, connect_port) = bind_client();
        let (blocked, _) = bind_client();
        let port = address.port();
        let profile = Config::import_yaml(&format!(
            "inbounds: [{{type: {kind}, tag: edge, listen: 127.0.0.1, port: {port}}}]\n\
             outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]\n\
             rules:\n  - {{match: 'AND,((IN-NAME,edge),(IN-TYPE,HTTP),(IN-PORT,{port}),(SRC-IP-CIDR,127.0.0.1/32),(SRC-PORT,{get_port}/{connect_port}),(USER-AGENT,\"Test?, Proxy*\"),(OR,((AND,((HTTP-METHOD,GET/HEAD),(URL-REGEX,^http://{target}/path$))),(AND,((HTTP-METHOD,CONNECT),(NOT,((URL-REGEX,.*))))))))', action: direct}}\n  - {{type: match, outbound: REJECT}}"
        )).unwrap();
        let proxy = Corduit::from_profile(profile).unwrap();
        drop(listen);
        proxy.start().unwrap();

        origin.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let accept = || {
                let end = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match origin.accept() {
                        Ok((stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            stream
                                .set_read_timeout(Some(Duration::from_secs(5)))
                                .unwrap();
                            return stream;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(std::time::Instant::now() < end, "origin was not reached");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("cannot accept origin connection: {error}"),
                    }
                }
            };
            let mut get = BufReader::new(accept());
            assert!(headers(&mut get).starts_with("GET /path HTTP/1.1\r\n"));
            get.get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            let mut tunnel = accept();
            let mut payload = [0; 2];
            tunnel.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"hi");
            tunnel.write_all(b"ok").unwrap();
        });
        let client = |socket: socket2::Socket| {
            socket.connect(&address.into()).unwrap();
            let stream = TcpStream::from(socket);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            BufReader::new(stream)
        };

        for (mut stream, request) in [
            (
                client(get),
                format!(
                    "GET http://{target}/path HTTP/1.1\r\nHost: ignored.test\r\nUser-Agent: Test1, Proxy/2\r\n\r\n"
                ),
            ),
            (
                client(connect),
                format!(
                    "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: Test2, Proxy\r\n\r\nhi"
                ),
            ),
        ] {
            stream.get_mut().write_all(request.as_bytes()).unwrap();
            assert!(headers(&mut stream).starts_with("HTTP/1.1 200"));
            let mut payload = [0; 2];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"ok");
        }
        server.join().unwrap();

        let mut stream = client(blocked);
        write!(
            stream.get_mut(),
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        )
        .unwrap();
        assert!(headers(&mut stream).starts_with("HTTP/1.1 403"));
        let mut stream = client(bind_client().0);
        write!(stream.get_mut(), "GET http://{target}/path HTTP/1.1\r\nHost: {target}\r\nUser-Agent: Test1, Proxy\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n").unwrap();
        assert!(headers(&mut stream).starts_with("HTTP/1.1 502"));
        let hits = proxy.proxy_manager().router().rule_hits();
        for request in [
            "CONNECT /example.org:443 HTTP/1.1",
            "GET http://example.org:0/a HTTP/1.1",
            "GET https://example.org:8443/a HTTP/1.1",
            "CONNECT example.org:443 HTTP/1.1\r\nhost: bad.test",
            "CONNECT bad.test:443 HTTP/1.1",
            "CONNECT example.org:80 HTTP/1.1",
            "CONNECT example.org:443 HTTP/1.1\r\nContent-Length: 0",
            "CONNECT example.org:443 HTTP/1.1\r\nContent-Length: 5",
            "CONNECT example.org:443 HTTP/1.1\r\nTransfer-Encoding: chunked",
            "GET / HTTP/1.1\r\nUser-Agent: one\r\nuser-agent: two",
        ] {
            let mut stream = client(bind_client().0);
            write!(stream.get_mut(), "{request}\r\nHost: example.org\r\n\r\n").unwrap();
            assert!(
                headers(&mut stream).starts_with("HTTP/1.1 400"),
                "{request}"
            );
        }
        assert_eq!(proxy.proxy_manager().router().rule_hits(), hits);
        proxy.stop().unwrap();
    }
}
