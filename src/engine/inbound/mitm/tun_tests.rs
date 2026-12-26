use super::*;
use crate::engine::http_module::HttpModule;
use crate::engine::routing::{proxy_mode, tests::ModeGuard};
use crate::engine::{Config, Corduit};
use crate::flow::tun_bridge::{Flow, Registration, TcpRejection};
use crate::protocol::tls::{ClientConfig as ClientOptions, TlsConnector as Client};
use std::net::{SocketAddr, TcpListener};

const HOST: &str = "video.example";
const WAIT: Duration = Duration::from_secs(6);

fn connect(
    bridge: SocketAddr,
    dst: SocketAddr,
    flow: Option<Flow>,
    host: &str,
    alpn: &str,
    trust: &CertificateAuthority,
) -> (BoxStream, std::sync::mpsc::Receiver<TcpRejection>) {
    let mut socket = TcpStream::connect(bridge).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    // Even a matching cached observation cannot stand in for an actual SNI.
    let _registration = flow.map(|flow| {
        Registration::tcp(
            &socket,
            flow,
            None,
            Some(HOST.into()),
            Some(Box::new(move |why| {
                let _ = tx.send(why);
            })),
        )
        .unwrap()
    });
    socket
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1])
        .unwrap();
    socket.write_all(&dst.port().to_be_bytes()).unwrap();
    let mut reply = [0; 12];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
    let mut client = Client::new(ClientOptions {
        server_name: Some(host.into()),
        alpn: vec![alpn.into()],
        skip_cert_verify: false,
        enable_sni: true,
    })
    .unwrap();
    client.trust_fixture(trust.certificate_der());
    (client.connect(socket, host).unwrap(), rx)
}

#[test]
fn tun_mitm_checks_both_scopes_retains_ip_and_rechecks_each_request() {
    let _mode = ModeGuard::pin(proxy_mode::RULE);
    let reserve = || TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = reserve();
    let dst = origin.local_addr().unwrap();
    let port = dst.port();
    let (first, second) = (reserve(), reserve());
    let bridge = first.local_addr().unwrap();
    let (ca, key) = CertificateAuthority::generate_with_key("Bridge Test CA").unwrap();
    let (root, _) = CertificateAuthority::generate_with_key("Private Origin CA").unwrap();
    let source = format!(
        r#"
inbounds:
  - {{type: mixed, tag: bridge, listen: 127.0.0.1, port: {}, tun-mitm: inspect, allowed-hosts: [video.example, bridge.example]}}
  - {{type: mitm, tag: inspect, listen: 127.0.0.1, port: {}, allowed-hosts: [video.example, inspect.example]}}
outbounds:
  - {{type: direct, tag: DIRECT}}
  - {{type: reject, tag: REJECT}}
"#,
        bridge.port(),
        second.local_addr().unwrap().port()
    );
    let mut config = Config::import_yaml(&source).unwrap().config;
    config.rules = [
        "DSCP,45,REJECT-DROP",
        "AND,((IN-TYPE,TUN),(IN-NAME,bridge),(SRC-PORT,42001),(DSCP,46),(IP-CIDR,127.0.0.1/32),(URL-REGEX,/new$)),DIRECT",
        "MATCH,DIRECT",
    ].into_iter().map(|line| crate::engine::config::parse_clash_rule(line).unwrap()).collect();
    let opts = &mut config.inbounds[1].options;
    opts.insert("ca-cert".into(), ca.certificate_pem().into());
    opts.insert(
        "ca-key".into(),
        crate::protocol::cert::pkcs8_pem(&key).into(),
    );
    opts.insert("upstream-ca-cert".into(), root.certificate_pem().into());
    let engine = Corduit::new(config).unwrap();
    let manager = engine.proxy_manager();
    let scripts = manager.inbound_manager().mitm_scripts();
    let bind = |enabled| {
        let text = format!(
            "[URL Rewrite]\n^https://video[.]example:{port}/old$ /new header\n[Body Rewrite]\nhttp-response /new$ origin checked\n[MITM]\nhostname = %APPEND% *.example:0\ntcp-connection = {enabled}"
        );
        scripts
            .install_module(
                "inspect",
                &[
                    HOST.into(),
                    "bridge.example".into(),
                    "inspect.example".into(),
                ],
                port,
                HttpModule::parse(&text).unwrap(),
                &HashMap::new(),
                false,
            )
            .unwrap();
    };
    bind(true);
    drop((first, second));
    engine.start().unwrap();
    let flow = Flow {
        src: "192.0.2.2:42001".parse().unwrap(),
        dst,
        dscp: 46,
    };
    let identity = root
        .issue_server(
            HOST,
            &[
                HOST.into(),
                "bridge.example".into(),
                "inspect.example".into(),
                "unbound.example".into(),
            ],
            &[],
        )
        .unwrap()
        .identity;
    let peer = std::thread::spawn(move || {
        let acceptor = TlsAcceptor::new(ServerConfig {
            identity,
            alpn: inspection_alpn(true),
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            session_ticket_key: None,
            client_auth: None,
        });
        for (i, name) in [
            HOST,
            HOST,
            "inspect.example",
            "bridge.example",
            "unbound.example",
            HOST,
            HOST,
        ]
        .iter()
        .enumerate()
        {
            let (socket, _) = origin.accept().unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            let socket = Arc::new(socket);
            let tls = acceptor.accept(socket.clone(), socket.clone()).unwrap();
            assert_eq!(tls.server_name(), Some(*name));
            if i == 5 {
                assert_eq!(tls.alpn(), Some(b"h2".as_slice()));
                continue;
            }
            let mut reader = BufReader::new(ClientTlsStream::new(tls, socket));
            let head = read_buffered_head(&mut reader, MAX_HEAD).unwrap().unwrap();
            let (_, target, _, headers) = parse_request_head(&head).unwrap();
            assert_eq!(target, if i == 0 { "/new" } else { "/old" });
            assert_eq!(
                headers.get("host").unwrap().as_bytes(),
                format!("{name}:{port}").as_bytes()
            );
            reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\norigin").unwrap();
            reader.get_mut().flush().unwrap();
        }
    });
    let get = |client: &mut BoxStream, name: &str| {
        write!(client, "GET /old HTTP/1.1\r\nHost: {name}:{port}\r\n\r\n").unwrap();
        client.flush().unwrap();
    };
    let (client, _) = connect(bridge, dst, Some(flow), HOST, "http/1.1", &ca);
    let mut client = BufReader::new(client);
    get(client.get_mut(), HOST);
    let (status, _, _, len) = read_response_head_stream(&mut client).unwrap();
    assert_eq!((status, len), (StatusCode::OK, Some(7)));
    let mut body = [0; 7];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"checked");
    assert_eq!(manager.router().rule_hits(), [0, 1, 0]);
    bind(false);
    get(client.get_mut(), HOST);
    assert_eq!(
        read_response_head_stream(&mut client).unwrap().0,
        StatusCode::FORBIDDEN
    );
    bind(true);
    let (mut rejected, why) = connect(
        bridge,
        dst,
        Some(Flow { dscp: 45, ..flow }),
        HOST,
        "http/1.1",
        &ca,
    );
    get(&mut rejected, HOST);
    assert!(matches!(
        why.recv_timeout(WAIT).unwrap(),
        TcpRejection::Silent
    ));
    // A plain SOCKS client, either allowlist exclusion, an unbound SNI, an
    // incompatible ALPN and a removed binding all keep the origin certificate.
    for (registered, name, alpn) in [
        (None, HOST, "http/1.1"),
        (Some(flow), "inspect.example", "http/1.1"),
        (Some(flow), "bridge.example", "http/1.1"),
        (Some(flow), "unbound.example", "http/1.1"),
        (Some(flow), HOST, "h2"),
        (Some(flow), HOST, "http/1.1"),
    ] {
        if registered.is_some() && name == HOST && alpn == "http/1.1" {
            assert!(scripts.remove("inspect", HOST, port));
        }
        let (mut raw, _) = connect(bridge, dst, registered, name, alpn, &root);
        if alpn == "h2" {
            continue;
        }
        get(&mut raw, name);
        let mut reader = BufReader::new(raw);
        assert_eq!(
            read_response_head_stream(&mut reader).unwrap().0,
            StatusCode::OK
        );
        let mut body = [0; 6];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"origin");
    }
    peer.join().unwrap();
    engine.stop().unwrap();
}
