use super::{TIMEOUT, ip, require_empty_namespace, tun_peer};
use corduit::api;
use courierust::courierust_h1;
use courierust::courierust_io::{BufReader, Write as _};
use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor, TlsVersion};
use recurse_x::edns::{Ecs, Edns, EdnsOption};
use recurse_x::{Message, Name, RData, Rcode, Record, RrClass, RrType};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};

const CERT: &[u8] = include_bytes!("../../src/protocol/tls13/testdata/ec_cert.der");
const KEY: &[u8] = include_bytes!("../../src/protocol/tls13/testdata/ec_key.der");

fn serve_doh(stream: TcpStream, acceptor: &TlsAcceptor, expected: &str) {
    let mut tls = acceptor.accept(&stream, &stream).unwrap();
    let mut reader = BufReader::new(&mut tls, 4096);
    assert_eq!(
        reader.read_until(b'\n', 1024).unwrap(),
        b"POST /dns-query HTTP/1.1\r\n"
    );
    let headers = courierust_h1::read_headers(&mut reader).unwrap();
    assert_eq!(
        headers.get("content-type").unwrap().as_bytes(),
        b"application/dns-message"
    );
    let length = headers
        .get("content-length")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let body = courierust_h1::read_body_fixed(&mut reader, length, 4096).unwrap();
    let query = Message::parse(&body).unwrap();
    let question = query.question().unwrap();
    assert_eq!(question.qname, Name::from_ascii(expected).unwrap());
    assert_eq!(question.qtype, RrType::TXT);
    assert!(query.edns.as_ref().and_then(Edns::ecs).is_none());
    let mut reply = query.error_response(Rcode::NOERROR);
    reply.answers.push(Record {
        name: question.qname.clone(),
        rr_type: RrType::TXT,
        class: RrClass::IN,
        ttl: 30,
        rdata: RData::Txt(vec![b"via-proxy".to_vec()]),
    });
    let wire = reply.to_bytes().unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        wire.len()
    );
    tls.write_all(head.as_bytes()).unwrap();
    tls.write_all(&wire).unwrap();
    tls.flush().unwrap();
}

fn ask(target: SocketAddr, name: &str, tcp: bool) -> Message {
    let mut query = Message::query(0x3791, Name::from_ascii(name).unwrap(), RrType::TXT, true);
    let mut edns = Edns::new(1232);
    edns.options.push(EdnsOption::Ecs(
        Ecs::ipv4([192, 0, 2, 0].into(), 24).unwrap(),
    ));
    query.edns = Some(edns);
    let wire = query.to_bytes().unwrap();
    let bytes = if tcp {
        let mut client = TcpStream::connect_timeout(&target, TIMEOUT).unwrap();
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        client.set_write_timeout(Some(TIMEOUT)).unwrap();
        let mut length = (wire.len() as u16).to_be_bytes();
        let mut frame = length.to_vec();
        frame.extend_from_slice(&wire);
        client.write_all(&frame).unwrap();
        client.read_exact(&mut length).unwrap();
        let mut bytes = vec![0; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut bytes).unwrap();
        bytes
    } else {
        let client = UdpSocket::bind("0.0.0.0:0").unwrap();
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        client.connect(target).unwrap();
        client.send(&wire).unwrap();
        let mut bytes = vec![0; 1232];
        let size = client.recv(&mut bytes).unwrap();
        bytes.truncate(size);
        bytes
    };
    let reply = Message::parse(&bytes).unwrap();
    assert!(reply.flags.qr);
    assert_eq!(reply.id, query.id);
    assert_eq!(reply.questions, query.questions);
    reply
}

#[test]
#[ignore = "requires isolated mount and network namespaces, fixture trust and /dev/net/tun"]
fn fake_ip_doh_uses_only_the_selected_proxy() {
    require_empty_namespace();
    ip("link set lo up");
    ip("link add testwan type dummy");
    ip("link set testwan up");
    ip("addr add 192.0.2.2/24 dev testwan");
    ip("route add default dev testwan");

    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    let upstream = direct.local_addr().unwrap();
    let bootstrap = UdpSocket::bind("127.0.0.1:0").unwrap();
    bootstrap.set_nonblocking(true).unwrap();
    let bootstrap_addr = bootstrap.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let inbound_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let profile = format!(
        r##"{{
          "general": {{"mode":"rule", "tun":{{"enable":true}}}},
          "inbounds": [{{"type":"socks5", "tag":"local", "listen":"127.0.0.1", "port":{inbound_port}}}],
          "outbounds": [{{"type":"direct", "tag":"DIRECT"}},
                        {{"type":"socks5", "tag":"peer", "server":"127.0.0.1", "port":{proxy_port}}},
                        {{"type":"selector", "tag":"exit", "outbounds":["peer"]}}],
          "dns": {{"enhanced-mode":"fake-ip", "query-budget-ms":2000,
                   "default-nameserver":["{bootstrap_addr}"], "proxy-server-nameserver":["{bootstrap_addr}"],
                   "nameservers":["https://{upstream}/dns-query#localhost#proxy=exit"]}},
          "rules": [{{"type":"match", "outbound":"DIRECT"}}]
        }}"##
    );
    api::start_proxy_from_yaml(profile).unwrap();
    let target: SocketAddr = "203.0.113.53:53".parse().unwrap();
    let route = ip(&format!("route get {}", target.ip()));
    assert!(route.contains(" dev corduit0 "), "{route}");
    let acceptor = TlsAcceptor::new(ServerConfig {
        identity: Identity::from_der(vec![CERT.to_vec()], KEY.to_vec()).unwrap(),
        alpn: vec![b"http/1.1".to_vec()],
        min_version: TlsVersion::Tls13,
        max_version: TlsVersion::Tls13,
        session_ticket_key: None,
        client_auth: None,
    });
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            for name in ["udp.example.test", "tcp.example.test"] {
                serve_doh(tun_peer::accept(&proxy, upstream), &acceptor, name);
            }
        });
        for (name, tcp) in [("udp.example.test", false), ("tcp.example.test", true)] {
            let reply = ask(target, name, tcp);
            assert_eq!(reply.flags.rcode, Rcode::NOERROR);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(
                reply.answers[0].rdata,
                RData::Txt(vec![b"via-proxy".to_vec()])
            );
        }
        worker.join().unwrap();
    });
    for (name, tcp) in [
        ("failed-udp.example.test", false),
        ("failed-tcp.example.test", true),
    ] {
        let reply = ask(target, name, tcp);
        assert_eq!(reply.flags.rcode, Rcode::SERVFAIL);
        assert!(reply.answers.is_empty());
    }
    assert_eq!(direct.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    assert_eq!(
        bootstrap.recv(&mut [0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    api::stop_proxy().unwrap();
    assert!(!ip("-o link show").contains("corduit0"));
}
