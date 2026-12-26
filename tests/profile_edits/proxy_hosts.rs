//! Observe the wire destination separately from the domain used to select a route.
use super::{BASE, Config, ProfileEdits};
use corduit::engine::outbound::{TargetAddr, UdpReplySink};
use corduit::engine::routing::{Network, RouteRequest};
use corduit::engine::{Corduit, ImportedConfig};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn profile(peer: &TcpListener, dns: &UdpSocket, enabled: bool) -> ImportedConfig {
    let config = Config::import_yaml(&format!(r#"
mixed-port: 17890
dns:
  nameserver: ['{default}']
  proxy-server-hosts: {{ node.test: 192.0.2.44 }}
proxies:
  - {{ name: entry, type: socks5, server: 127.0.0.1, port: {port}, udp: true }}
  - {{ name: exit, type: http, server: exit.test, port: 3128 }}
  - {{ name: packet, type: vless, server: 127.0.0.1, port: 1080, uuid: 00112233-4455-6677-8899-aabbccddeeff, udp: true, packet-encoding: packetaddr }}
proxy-groups:
  - {{ name: chain, type: relay, proxies: [entry, exit] }}
  - {{ name: pool, type: select, proxies: [entry, DIRECT] }}
rules: ['DOMAIN,api.test,packet','MATCH,REJECT']
"#, default = dns.local_addr().unwrap(), port = peer.local_addr().unwrap().port())).unwrap();
    let text = format!(
        "[General]\nuse-local-host-item-for-proxy = {enabled}\nencrypted-dns-follow-outbound-mode = false\n[Host]\napi.test = 192.0.2.1\n*.cdn.test = 192.0.2.1\nv6.test = 2001:db8::1\nexit.test = 192.0.2.2\nmany.test = 192.0.2.3, 192.0.2.4\nresolver.test = server:{}",
        dns.local_addr().unwrap()
    );
    let (edits, _) = ProfileEdits::parse_module(&text, &Default::default()).unwrap();
    let (profile, report) = edits.apply(config).unwrap();
    assert_eq!(report.use_local_host_item_for_proxy, Some(enabled));
    assert_eq!(report.encrypted_dns_follow_outbound_mode, Some(false));
    Config::import_binary(&profile.to_binary().unwrap()).unwrap()
}

fn greeting(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + WAIT;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("missing SOCKS connection: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).unwrap();
    stream
}

fn no_query(dns: &UdpSocket) {
    dns.set_nonblocking(true).unwrap();
    assert_eq!(
        dns.recv(&mut [0; 512]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn only_static_pins_change_the_final_proxy_handshake_and_reload_revokes_them() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut engine = Corduit::from_profile(profile(&listener, &dns, true)).unwrap();
    let manager = engine.proxy_manager();
    let outbounds = manager.outbound_manager();
    let entry = outbounds.get_proxy("entry").unwrap();
    let chain = outbounds.get_proxy("chain").unwrap();
    let route = || {
        manager
            .router()
            .route_with_outbounds(
                &RouteRequest {
                    domain: Some("api.test"),
                    dst_port: Some(443),
                    network: Network::Udp,
                    ..Default::default()
                },
                outbounds,
            )
            .outbound
    };
    assert_eq!(route(), "packet");
    let dial = |name: &str, wire: &str, chained: bool| {
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut stream = greeting(&listener);
                let mut expected = vec![5, 1, 0];
                let first = if chained { "exit.test" } else { wire };
                match first.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(ip)) => {
                        expected.push(1);
                        expected.extend(ip.octets());
                    }
                    Ok(std::net::IpAddr::V6(ip)) => {
                        expected.push(4);
                        expected.extend(ip.octets());
                    }
                    Err(_) => {
                        expected.extend([3, first.len() as u8]);
                        expected.extend(first.as_bytes());
                    }
                }
                expected.extend(if chained { 3128u16 } else { 443u16 }.to_be_bytes());
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request, expected, "{name}");
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                if chained {
                    let mut headers = BufReader::new(&stream).lines().map(Result::unwrap);
                    assert_eq!(
                        headers.next().unwrap(),
                        format!("CONNECT {wire}:443 HTTP/1.1")
                    );
                    assert!(headers.any(|line| line.is_empty()));
                    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                }
                stream.write_all(b"ok").unwrap();
            });
            let proxy = if chained { &chain } else { &entry };
            let mut upstream = proxy
                .tcp_dialer()
                .unwrap()
                .dial_tcp(&Default::default(), &TargetAddr::Domain(name.into(), 443))
                .unwrap();
            upstream.set_read_timeout(Some(WAIT)).unwrap();
            let mut data = [0; 2];
            upstream.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ok");
            peer.join().unwrap();
        })
    };
    dial("API.test.", "192.0.2.1", false);
    dial("v6.test", "2001:db8::1", false);
    dial("a.b.cdn.test", "192.0.2.1", true);
    for host in ["cdn.test", "resolver.test", "node.test", "localhost"] {
        dial(host, host, false);
    }
    engine
        .reload_profile(profile(&listener, &dns, false))
        .unwrap();
    assert_eq!(route(), "REJECT");
    dial("api.test", "api.test", false);
    no_query(&dns);
}

#[test]
fn mapped_udp_keeps_one_address_per_flow_and_separates_names_sharing_an_ip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let engine = Corduit::from_profile(profile(&listener, &dns, true)).unwrap();
    let manager = engine.proxy_manager();
    let proxy = manager.outbound_manager().get_proxy("pool").unwrap();
    let tracker = manager.connection_tracker();
    let (tx, rx) = mpsc::channel();
    let sink = UdpReplySink::with_tracker(tracker.clone(), move |source, bytes| {
        tx.send((source.clone(), bytes.to_vec())).unwrap();
    });
    let mut peers = Vec::new();
    for (index, host) in ["api.test", "a.cdn.test", "many.test"]
        .into_iter()
        .enumerate()
    {
        let target = TargetAddr::Domain(host.into(), 443);
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay.set_read_timeout(Some(WAIT)).unwrap();
        let control = std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut stream = greeting(&listener);
                let mut request = [0; 10];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                    .unwrap();
                stream
            });
            proxy.udp_submit(&target, &[index as u8], &sink).unwrap();
            peer.join().unwrap()
        });
        let mut packet = [0; 32];
        let (n, from) = relay.recv_from(&mut packet).unwrap();
        assert_eq!(n, 11);
        assert_eq!(&packet[..7], &[0, 0, 0, 1, 192, 0, 2]);
        if index == 2 {
            assert!(matches!(packet[7], 3 | 4));
        } else {
            assert_eq!(packet[7], 1);
        }
        assert_eq!(&packet[8..n], &[1, 187, index as u8]);
        for _ in 0..3 {
            proxy.udp_submit(&target, &[index as u8], &sink).unwrap();
            let mut next = [0; 32];
            assert_eq!(relay.recv_from(&mut next).unwrap(), (n, from));
            assert_eq!(next, packet);
        }
        peers.push((control, relay, from, packet, target));
    }
    for (_, relay, from, packet, target) in peers.iter().rev() {
        for _ in 0..2 {
            relay.send_to(&packet[..11], from).unwrap();
            assert_eq!(
                rx.recv_timeout(WAIT).unwrap(),
                (target.clone(), vec![packet[10]])
            );
        }
    }
    assert_eq!(tracker.total_upload(), 12);
    assert_eq!(tracker.total_download(), 6);
    no_query(&dns);
}

#[test]
fn relay_uot_preserves_control_and_hop_names_and_counts_only_datagram_payloads() {
    for (version, control) in [(1, "sp.udp-over-tcp.arpa"), (2, "sp.v2.udp-over-tcp.arpa")] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let config = Config::import_yaml(&format!(r#"
mixed-port: 17890
dns:
  nameserver: ['{}']
proxies:
  - {{name: entry, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: exit, type: http, server: exit.test, port: 3128, udp-over-tcp: true, udp-over-tcp-version: {version}}}
proxy-groups:
  - {{name: chain, type: relay, proxies: [entry, exit]}}
rules: ['MATCH,chain']
"#, dns.local_addr().unwrap(), listener.local_addr().unwrap().port())).unwrap();
        let text = format!(
            "[General]\nuse-local-host-item-for-proxy=true\n[Host]\nexit.test=192.0.2.1\n{control}=192.0.2.2\nservice.test=192.0.2.3"
        );
        let (edits, _) = ProfileEdits::parse_module(&text, &Default::default()).unwrap();
        let engine = Corduit::from_profile(edits.apply(config).unwrap().0).unwrap();
        let manager = engine.proxy_manager();
        let chain = manager.outbound_manager().get_proxy("chain").unwrap();
        assert!(chain.supports_udp());
        let tracker = manager.connection_tracker();
        let (tx, rx) = mpsc::channel();
        let sink = UdpReplySink::with_tracker(tracker.clone(), move |addr, data| {
            tx.send((addr.clone(), data.to_vec())).unwrap();
        });
        let target = TargetAddr::Domain("service.test".into(), 53);
        for persistent in [false, true] {
            std::thread::scope(|scope| {
                let peer = scope.spawn(|| {
                    let mut socket = greeting(&listener);
                    let mut request = [0; 16];
                    socket.read_exact(&mut request).unwrap();
                    assert_eq!(&request, b"\x05\x01\x00\x03\x09exit.test\x0c\x38");
                    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                    let mut stream = BufReader::new(socket);
                    let mut lines = stream.by_ref().lines().map(Result::unwrap);
                    assert_eq!(
                        lines.next().unwrap(),
                        format!("CONNECT {control}:0 HTTP/1.1")
                    );
                    assert_eq!(lines.next().unwrap(), format!("Host: {control}:0"));
                    assert!(lines.any(|line| line.is_empty()));
                    stream
                        .get_mut()
                        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                        .unwrap();
                    if version == 2 {
                        let mut start = [0; 8];
                        stream.read_exact(&mut start).unwrap();
                        assert_eq!(start, [1, 1, 192, 0, 2, 3, 0, 53]);
                    }
                    for _ in 0..if persistent { 2 } else { 1 } {
                        let mut packet = [0; 12];
                        let n = if version == 1 { 12 } else { 5 };
                        stream.read_exact(&mut packet[..n]).unwrap();
                        if version == 1 {
                            assert_eq!(&packet[..7], &[0, 192, 0, 2, 3, 0, 53]);
                        }
                        assert_eq!(&packet[n - 5..n], b"\0\x03ask");
                        stream.get_mut().write_all(&packet[..n - 5]).unwrap();
                        stream.get_mut().write_all(b"\0\x02ok").unwrap();
                    }
                });
                if persistent {
                    for _ in 0..2 {
                        chain.udp_submit(&target, b"ask", &sink).unwrap();
                        assert_eq!(
                            rx.recv_timeout(WAIT).unwrap(),
                            (target.clone(), b"ok".to_vec())
                        );
                    }
                } else {
                    assert_eq!(chain.relay_udp_packet(&target, b"ask").unwrap(), b"ok");
                }
                peer.join().unwrap();
            });
        }
        assert_eq!(tracker.total_upload(), 9);
        assert_eq!(tracker.total_download(), 6);
        no_query(&dns);
    }
}

#[test]
fn proxy_host_settings_require_explicit_supported_booleans() {
    for invalid in [
        "encrypted-dns-follow-outbound-mode=1",
        "encrypted-dns-server=192.0.2.1",
        "dns-server=https://192.0.2.1",
        "encrypted-dns-server=tcp://192.0.2.1,tls://192.0.2.2",
        "encrypted-dns-server=tls://192.0.2.1\nencrypted-dns-server=tls://192.0.2.2",
        "use-local-host-item-for-proxy=1",
        "use-local-host-item-for-proxy=true\nUSE-LOCAL-HOST-ITEM-FOR-PROXY=false",
        "encrypted-dns-follow-outbound-mode=false\nencrypted-dns-follow-outbound-mode=false",
    ] {
        assert!(
            ProfileEdits::parse_module(&format!("[General]\n{invalid}"), &Default::default())
                .is_err()
        );
    }
    let text = "[General]\nuse-local-host-item-for-proxy=true\n[Host]\napi.test=192.0.2.1";
    let (edits, _) =
        ProfileEdits::parse_module_with_options(text, &Default::default(), true).unwrap();
    let (copy, report) = edits.apply(Config::import_yaml(BASE).unwrap()).unwrap();
    assert!(!copy.config.dns.use_local_host_item_for_proxy);
    assert_eq!(report.skipped_sections, [1]);
    assert_eq!(report.use_local_host_item_for_proxy, None);
    assert!(
        Config::import_yaml(
            "mixed-port: 17890\ndns: {use-hosts: false, use_local_host_item_for_proxy: true}"
        )
        .is_err()
    );
}
