//! Loopback HTTPS with a private test root. The client still checks the names
//! and IP addresses used by the production measurements.
use super::*;
use crate::{common::socket::HostResolver, protocol::cert::CertificateAuthority};
use courierust::{
    courierust_io::{BufReader, Write as CourierWrite},
    courierust_tls::{ClientConfig, RootStore, ServerConfig, TlsAcceptor, TlsVersion},
};
use std::io::{self, BufRead, Write};
use std::net::TcpListener;

const WAIT: Duration = Duration::from_secs(8);

#[test]
fn speed_path_direct_and_connect_use_one_verified_tls_session_each() {
    use crate::engine::{Corduit, config::Config, speed::Path};
    let peer = Peer::new();
    for (proxy, concurrent_dns) in [(false, false), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let dns = if concurrent_dns {
            "\nhosts: {speed.cloudflare.com: 192.0.2.44}\ndns: {use-hosts: true, concurrent-encrypted-dns: true, nameserver: ['https://192.0.2.53/dns-query', 'https://192.0.2.54/dns-query']}"
        } else {
            ""
        };
        let config = Config::import_yaml(&format!(
            "proxies:\n  - {{name: tunnel, type: http, server: 127.0.0.1, port: {}}}\nrules: ['MATCH,tunnel']{dns}",
            address.port()
        )).unwrap();
        let engine = Corduit::new(config.config).unwrap();
        let dial = DialContext::new(Some(Arc::new(Local(address))), false);
        let path = if proxy {
            Path::proxy(&engine, "tunnel").unwrap()
        } else {
            dial.scope(Path::system)
        };
        std::thread::scope(|scope| {
            let client = scope.spawn(|| {
                path.measure_with(&peer.client, &crate::common::CancellationToken::new())
            });
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + WAIT;
            let mut socket = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            && !client.is_finished()
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(e) => panic!(
                        "speed test did not reach selected path: {e}: {:?}",
                        client.join()
                    ),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket.set_write_timeout(Some(WAIT)).unwrap();
            if proxy {
                let mut lines = std::io::BufReader::new(&socket).lines();
                assert_eq!(
                    lines.next().unwrap().unwrap(),
                    if concurrent_dns {
                        "CONNECT 192.0.2.44:443 HTTP/1.1"
                    } else {
                        "CONNECT speed.cloudflare.com:443 HTTP/1.1"
                    }
                );
                while !lines.next().unwrap().unwrap().is_empty() {}
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            }
            let mut tls = peer.server.accept(&socket, &socket).unwrap();
            let mut block = [0u8; 16384];
            for (i, path) in [
                "GET /meta",
                "GET /__down?bytes=8388608",
                "POST /__up",
                "GET /locations",
            ]
            .iter()
            .enumerate()
            {
                let mut reader = BufReader::new(&mut tls, 4096);
                assert_eq!(
                    reader.read_until(b'\n', 1024).unwrap(),
                    format!("{path} HTTP/1.1\r\n").as_bytes()
                );
                let headers = courierust::courierust_h1::read_headers(&mut reader).unwrap();
                assert_eq!(
                    headers.get("host").unwrap().to_str().unwrap(),
                    "speed.cloudflare.com"
                );
                if i == 2 {
                    assert_eq!(
                        headers.get("content-length").unwrap().to_str().unwrap(),
                        "2097152"
                    );
                    for _ in 0..128 {
                        reader.read_exact_into(&mut block).unwrap();
                    }
                    tls.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
                } else if i == 1 {
                    tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .unwrap();
                    for _ in 0..512 {
                        tls.write_all(b"4000\r\n").unwrap();
                        tls.write_all(&block).unwrap();
                        tls.write_all(b"\r\n").unwrap();
                    }
                    tls.write_all(b"0\r\n\r\n").unwrap();
                } else {
                    let body = if i == 0 {
                        r#"{"clientIp":"2001:db8::1","asOrganization":"Test network","city":"Origin","colo":"XYZ"}"#
                    } else {
                        r#"[{"iata":"XYZ","city":"Destination"}]"#
                    };
                    tls.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                }
                tls.flush().unwrap();
            }
            let result = client.join().unwrap().unwrap();
            assert_eq!(result.tag.as_deref(), proxy.then_some("tunnel"));
            assert_eq!(result.ip, "2001:db8::1");
            assert_eq!(result.city.as_deref(), Some("Origin"));
            assert_eq!(result.server_city.as_deref(), Some("Destination"));
            assert_eq!(
                (result.download_bytes, result.upload_bytes),
                (8 << 20, 2 << 20)
            );
            assert!(result.download_mbps > 0. && result.upload_mbps > 0.);
            assert!(listener.accept().is_err());
        });
    }
}

struct Local(SocketAddr);
impl HostResolver for Local {
    fn resolve(&self, _: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        assert_eq!(port, 443);
        Ok(vec![self.0])
    }
}

struct Peer {
    client: Arc<TlsConnector>,
    server: TlsAcceptor,
}

impl Peer {
    fn new() -> Self {
        let ca = CertificateAuthority::generate("Local panel test").unwrap();
        let names = [
            "sub.test",
            "speed.cloudflare.com",
            "cp.cloudflare.com",
            "www.baidu.com",
            "www.bilibili.com",
            "www.github.com",
            "www.google.com",
            "www.youtube.com",
        ]
        .map(String::from);
        let addresses = ["162.159.36.1", "2606:4700:4700::1111"].map(|ip| ip.parse().unwrap());
        let leaf = ca.issue_server("sub.test", &names, &addresses).unwrap();
        let mut roots = RootStore::new();
        roots.add_der(ca.certificate_der().to_vec());
        Self {
            client: Arc::new(TlsConnector::new(ClientConfig {
                roots,
                verify: true,
                alpn: vec![b"http/1.1".to_vec()],
                now: timestamp().unwrap() as i64,
                min_version: TlsVersion::Tls13,
                max_version: TlsVersion::Tls13,
                identity: None,
                profile: None,
            })),
            server: TlsAcceptor::new(ServerConfig {
                identity: leaf.identity,
                alpn: vec![b"http/1.1".to_vec()],
                min_version: TlsVersion::Tls13,
                max_version: TlsVersion::Tls13,
                session_ticket_key: None,
                client_auth: None,
            }),
        }
    }

    fn run(
        &self,
        mut measurement: Measurement<'_>,
        count: usize,
        reply: impl Fn(&str, &str) -> Vec<u8> + Sync,
    ) -> Result<Value> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tunnel = matches!(measurement, Measurement::Warp { .. });
        if tunnel {
            measurement = Measurement::Warp { proxy: addr };
        }
        let dial = DialContext::new(Some(Arc::new(Local(addr))), false);
        let registry = TaskRegistry::default();
        listener.set_nonblocking(true).unwrap();
        let end = Instant::now() + WAIT;
        std::thread::scope(|scope| {
            let client = scope.spawn(move || {
                registry.measure_with(measurement, &dial, None, WAIT, || self.client.clone())
            });
            for _ in 0..count {
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < end
                                && !client.is_finished() =>
                        {
                            std::thread::sleep(Duration::from_millis(1))
                        }
                        Err(e) => panic!("missing HTTPS connection: {e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(WAIT)).unwrap();
                socket.set_write_timeout(Some(WAIT)).unwrap();
                let reply = &reply;
                scope.spawn(move || {
                    let target = if tunnel {
                        let mut lines = std::io::BufReader::new(&socket).lines();
                        let connect = lines.next().unwrap().unwrap();
                        let target = connect
                            .strip_prefix("CONNECT ")
                            .unwrap()
                            .strip_suffix(" HTTP/1.1")
                            .unwrap()
                            .to_owned();
                        assert_eq!(lines.next().unwrap().unwrap(), format!("Host: {target}"));
                        assert_eq!(lines.next().unwrap().unwrap(), "");
                        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                        Some(target)
                    } else {
                        None
                    };
                    let mut tls = self.server.accept(&socket, &socket).unwrap();
                    let mut reader = BufReader::new(&mut tls, 4096);
                    let line = String::from_utf8(reader.read_until(b'\n', 1024).unwrap().to_vec())
                        .unwrap();
                    let mut authority = None;
                    loop {
                        let line = reader.read_until(b'\n', 1024).unwrap();
                        if line == b"\r\n" {
                            break;
                        }
                        if let Some(h) = std::str::from_utf8(&line)
                            .unwrap()
                            .to_ascii_lowercase()
                            .strip_prefix("host:")
                        {
                            assert!(authority.replace(h.trim().to_owned()).is_none());
                        }
                    }
                    let authority = authority.unwrap();
                    if let Some(target) = target {
                        assert_eq!(authority, target);
                    }
                    let host = authority.strip_suffix(":443").unwrap();
                    let data = reply(host, line.trim_end());
                    tls.write_all(&data).unwrap();
                    tls.flush().unwrap();
                });
            }
            client.join().unwrap()
        })
    }
}

#[test]
fn subscription_head_ignores_representation_length_and_rejects_redirects_and_duplicates() {
    let peer = Peer::new();
    let run = |status: &str, extra: &str| {
        let subscription = Measurement::Subscription {
            url: "https://sub.test/feed?key=private",
            offset_minutes: 480,
        };
        peer.run(subscription, 1, |host, line| {
            assert_eq!(host, "sub.test");
            assert_eq!(line, "HEAD /feed?key=private HTTP/1.1");
            format!("HTTP/1.1 {status}\r\nContent-Length: 10485760\r\nSubscription-Userinfo: upload=1; download=2; total=4\r\n{extra}\r\n").into_bytes()
        })
    };
    let result = run("200 OK", "").unwrap();
    assert_eq!(
        result["subscription_userinfo"].as_str(),
        Some("upload=1; download=2; total=4")
    );
    assert_eq!(result["offset_minutes"].as_i64(), Some(480));
    assert!(!nextjson::to_string(&result).unwrap().contains("private"));
    assert!(run("302 Found", "Location: https://sub.test/other\r\n").is_err());
    assert!(run("200 OK", "subscription-userinfo: upload=10\r\n").is_err());
}

#[test]
fn subscription_rejects_unlisted_identity_before_sending_the_url_and_times_out_on_stall() {
    let peer = Peer::new();
    let registry = TaskRegistry::default();
    for mismatch in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let dial = DialContext::new(Some(Arc::new(Local(listener.local_addr().unwrap()))), false);
        let url = if mismatch {
            "https://different.test/private"
        } else {
            "https://sub.test/private"
        };
        let timeout = if mismatch {
            WAIT
        } else {
            Duration::from_millis(800)
        };
        std::thread::scope(|scope| {
            let start = Instant::now();
            let client = scope.spawn(|| {
                registry.measure_with(
                    Measurement::Subscription {
                        url,
                        offset_minutes: 0,
                    },
                    &dial,
                    None,
                    timeout,
                    || peer.client.clone(),
                )
            });
            let socket = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            && start.elapsed() < WAIT
                            && !client.is_finished() =>
                    {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("missing test TLS connection: {e}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket.set_write_timeout(Some(WAIT)).unwrap();
            if mismatch {
                assert!(peer.server.accept(&socket, &socket).is_err());
            } else {
                let mut tls = peer.server.accept(&socket, &socket).unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                assert_eq!(
                    &reader.read_until(b'\n', 1024).unwrap()[..],
                    b"HEAD /private HTTP/1.1\r\n"
                );
                while reader.read_until(b'\n', 1024).unwrap() != b"\r\n" {}
                tls.write_all(b"HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=100\r\n")
                    .unwrap();
                tls.flush().unwrap();
                // Hold the TLS connection open without completing the response.
                while !client.is_finished() && start.elapsed() < Duration::from_secs(4) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(client.is_finished());
                assert!(start.elapsed() >= timeout.saturating_sub(Duration::from_millis(50)));
            }
            let error = client.join().unwrap().unwrap_err().to_string();
            assert!(
                error.contains("Panel measurement failed") && !error.contains("private"),
                "{error}"
            );
        });
    }
}

#[test]
fn warp_keeps_either_family_when_only_one_trace_is_valid() {
    let peer = Peer::new();
    for v6 in [false, true] {
        let measurement = Measurement::Warp {
            proxy: "127.0.0.1:0".parse().unwrap(),
        };
        let ip = if v6 { "2001:db8::5" } else { "192.0.2.5" };
        // Both endpoints return the same address. Only one matches the requested family.
        let result = peer
            .run(measurement, 2, |_, _| {
                let body = format!("ip={ip}\nloc=US\ncolo=SJC\nwarp=plus\n");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
            })
            .unwrap();
        let (good, bad) = if v6 {
            ("ipv6", "ipv4")
        } else {
            ("ipv4", "ipv6")
        };
        assert_eq!(result[good]["ip"].as_str(), Some(ip));
        assert!(result[bad].is_null());
    }
}

#[test]
fn speed_requires_the_full_unencoded_body_and_a_separate_204() {
    let peer = Peer::new();
    let run = |bytes: usize, extra: &str, ping: bool| {
        peer.run(
            Measurement::Speed {
                mib: 1,
                offset_minutes: -90,
            },
            1 + usize::from(ping),
            |host, line| {
                if host == "cp.cloudflare.com" {
                    assert!(ping);
                    assert_eq!(line, "GET /generate_204 HTTP/1.1");
                    return b"HTTP/1.1 204 No Content\r\n\r\n".to_vec();
                }
                assert_eq!(host, "speed.cloudflare.com");
                assert_eq!(line, "GET /__down?bytes=1048576 HTTP/1.1");
                let mut data = format!("HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\n{extra}\r\n")
                    .into_bytes();
                data.resize(data.len() + bytes, 0x5a);
                data
            },
        )
    };
    let result = run(1 << 20, "", true).unwrap();
    assert_eq!(result["bytes"].as_u64(), Some(1 << 20));
    assert!(result["elapsed_ms"].as_u64().unwrap() > 0);
    assert_eq!(result["offset_minutes"].as_i64(), Some(-90));
    assert!(run((1 << 20) - 1, "", false).is_err());
    assert!(run(1 << 20, "Content-Encoding: gzip\r\n", false).is_err());
    assert!(run(1 << 20, "Content-Range: bytes 0-1048575/2097152\r\n", false).is_err());
}

#[test]
fn connectivity_uses_independent_posts_and_warp_checks_both_tls_identities() {
    let peer = Peer::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let result = peer
        .run(Measurement::Connectivity, 5, |host, line| {
            tx.send(host.to_owned()).unwrap();
            let path = if host == "www.google.com" {
                "/generate_204"
            } else {
                "/"
            };
            assert_eq!(line, format!("POST {path} HTTP/1.1"));
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .unwrap();
    let mut hosts = rx.try_iter().collect::<Vec<_>>();
    hosts.sort();
    assert_eq!(
        hosts,
        [
            "www.baidu.com",
            "www.bilibili.com",
            "www.github.com",
            "www.google.com",
            "www.youtube.com"
        ]
    );
    assert_eq!(result["latency_ms"].as_object().unwrap().len(), 5);
    let result = peer
        .run(
            Measurement::Warp {
                proxy: "127.0.0.1:0".parse().unwrap(),
            },
            2,
            |host, line| {
                assert_eq!(line, "GET /cdn-cgi/trace HTTP/1.1");
                let ip = match host {
                    "162.159.36.1" => "192.0.2.1",
                    "[2606:4700:4700::1111]" => "2001:db8::1",
                    _ => panic!("unexpected trace authority {host}"),
                };
                let body = format!("ip={ip}\nloc=JP\ncolo=KIX\nwarp=on\n");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
            },
        )
        .unwrap();
    assert_eq!(result["ipv4"]["ip"].as_str(), Some("192.0.2.1"));
    assert_eq!(result["ipv6"]["ip"].as_str(), Some("2001:db8::1"));
}
