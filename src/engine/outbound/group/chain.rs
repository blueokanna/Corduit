//! Ordered CONNECT handshakes for TCP and explicit UoT exits.
use super::GroupOutbound;
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::{interrupt_owned, left};
use crate::engine::config::chain_options::endpoint;
#[cfg(test)]
pub(in crate::engine::outbound) use crate::engine::config::chain_options::validate_chains;
use crate::engine::config::proxy_options::UotVersion;
#[cfg(test)]
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::error::{Error, Result};
#[cfg(test)]
use crate::engine::outbound;
use crate::engine::outbound::tcp::RelayHandshake;
use crate::engine::outbound::{
    OutboundProxy, ProxyRegistry, TargetAddr, TcpHop, UdpReplySink, uot,
};
#[cfg(test)]
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(in crate::engine::outbound) fn open(
    registry: &ProxyRegistry,
    members: &[String],
    target: &TargetAddr,
    timeout: Duration,
) -> Result<BoxStream> {
    open_cancellable(registry, members, target, timeout, None)
}

pub(in crate::engine::outbound) fn open_cancellable(
    registry: &ProxyRegistry,
    members: &[String],
    target: &TargetAddr,
    timeout: Duration,
    cancel: Option<CancellationToken>,
) -> Result<BoxStream> {
    crate::engine::config::group_options::check_relay_members(members)?;
    let end = Instant::now() + timeout.min(Duration::from_secs(30));
    // Pin one generation, then release the registry before doing network I/O.
    let hops = snapshot(&registry.read(), members)?;
    open_pinned(&hops, target, end, &cancel.unwrap_or_default())
}

type RegistryView = std::collections::HashMap<String, Arc<dyn OutboundProxy>>;

fn snapshot(view: &RegistryView, members: &[String]) -> Result<Vec<Arc<dyn OutboundProxy>>> {
    members
        .iter()
        .map(|tag| {
            view.get(tag)
                .cloned()
                .ok_or_else(|| Error::config(format!("Missing relay hop '{tag}'")))
        })
        .collect()
}

fn open_pinned(
    proxies: &[Arc<dyn OutboundProxy>],
    target: &TargetAddr,
    end: Instant,
    cancel: &CancellationToken,
) -> Result<BoxStream> {
    let check = || {
        if cancel.is_cancelled() {
            Err(Error::network("TCP relay handshake cancelled"))
        } else {
            Ok(())
        }
    };
    check()?;
    let mut hops = Vec::with_capacity(proxies.len());
    for (i, proxy) in proxies.iter().enumerate() {
        let hop = proxy
            .tcp_hop()
            .ok_or_else(|| Error::config("Unsupported TCP relay member"))?
            .handshake();
        if i != 0 && !matches!(hop, RelayHandshake::Stream(_)) {
            return Err(Error::config(
                "This transport requires the first relay position",
            ));
        }
        let (host, port) = proxy
            .server_addr()
            .ok_or_else(|| Error::config("Missing relay endpoint"))?;
        hops.push((hop, endpoint(&host, port)?));
    }
    let next = |i: usize| hops.get(i + 1).map_or(target, |(_, addr)| addr);
    for (i, (hop, _)) in hops.iter().enumerate() {
        let compatible = match hop {
            RelayHandshake::Entry(entry) => entry.accepts_next_hop(next(i)),
            RelayHandshake::Socket(_) => true,
            RelayHandshake::Stream(handshake) => handshake.accepts_target(next(i)),
        };
        if !compatible {
            return Err(Error::config(format!(
                "Incompatible destination for TCP relay hop {}",
                i + 1
            )));
        }
    }
    check()?;
    left(end)?;
    let connect = || -> Result<_> {
        let entry = &hops[0].1;
        let tcp = crate::common::socket::connect_host(&entry.host(), entry.port(), left(end)?)?;
        check()?;
        tcp.set_read_timeout(Some(left(end)?))?;
        tcp.set_write_timeout(Some(left(end)?))?;
        Ok(tcp)
    };
    // Interrupting blocked I/O can surface as EOF, a TLS alert or a socket
    // error. Report cancellation or deadline expiry consistently across hops.
    let completed = |result: Result<BoxStream>| {
        check()?;
        left(end)?;
        result
    };
    let (mut stream, _handshake_socket) = match hops[0].0 {
        RelayHandshake::Entry(entry) => (completed(entry.dial_entry(cancel, next(0), end))?, None),
        RelayHandshake::Socket(hop) => {
            let guard = interrupt_owned(connect()?, end, cancel)?;
            check()?;
            let tcp = guard.socket.as_ref().clone();
            (
                completed(hop.handshake_socket(tcp, next(0), end))?,
                Some(guard),
            )
        }
        RelayHandshake::Stream(hop) => {
            let guard = interrupt_owned(connect()?, end, cancel)?;
            check()?;
            let io = Box::new(guard.socket.as_ref().clone());
            (completed(hop.tunnel_over(io, next(0), end))?, Some(guard))
        }
    };
    let setup = stream.setup_cancellation().map(Arc::new);
    let _registration = setup.as_ref().and_then(|token| {
        let weak = Arc::downgrade(token);
        cancel.on_cancel_scoped(move || {
            if let Some(token) = weak.upgrade() {
                token.cancel();
            }
        })
    });
    for (i, (hop, _)) in hops.iter().enumerate().skip(1) {
        let RelayHandshake::Stream(handshake) = hop else {
            return Err(Error::config("Expected a TCP stream handshake"));
        };
        stream = completed(handshake.tunnel_over(stream, next(i), end))?;
    }
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

fn uot_version(proxy: &dyn OutboundProxy) -> Option<UotVersion> {
    match proxy.tcp_hop()? {
        TcpHop::Http(proxy, false) => proxy.uot_version(),
        TcpHop::Socks4a(proxy) => proxy.uot_version(),
        TcpHop::Socks5(proxy) => proxy.uot_version(),
        TcpHop::Shadowsocks(proxy) => proxy.uot_version(),
        _ => None,
    }
}

pub(super) struct DatagramPath {
    proxies: Vec<Arc<dyn OutboundProxy>>,
    client: uot::Client,
    cancel: CancellationToken,
}

impl DatagramPath {
    pub(super) fn stop(&self) {
        self.cancel.cancel();
        self.client.disconnect();
    }

    fn open(&self, target: &TargetAddr, end: Instant) -> Result<BoxStream> {
        open_pinned(&self.proxies, target, end, &self.cancel)
    }

    pub(super) fn exchange(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.client
            .exchange(target, data, |host, end| self.open(host, end))
    }

    pub(super) fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<()> {
        self.client
            .submit(target, data, sink, |host, end| self.open(host, end))
    }
}

impl GroupOutbound {
    pub(super) fn chain_supports_udp(&self) -> bool {
        self.members
            .last()
            .and_then(|tag| self.find(tag))
            .is_some_and(|exit| uot_version(exit.as_ref()).is_some())
    }

    pub(super) fn chain_udp<T>(&self, send: impl FnOnce(&DatagramPath) -> Result<T>) -> Result<T> {
        if self.disable_udp {
            return Err(Error::protocol("UDP disabled for this group"));
        }
        let (path, retired) = {
            let registry = self.registry.read();
            let mut active = self.chain_datagrams.lock();
            let current = active.as_ref().filter(|path| {
                self.members
                    .iter()
                    .zip(&path.proxies)
                    .all(|(tag, previous)| {
                        registry
                            .get(tag)
                            .is_some_and(|proxy| Arc::ptr_eq(proxy, previous))
                    })
            });
            if let Some(path) = current {
                (Ok(Arc::clone(path)), None)
            } else {
                let retired = active.take();
                let path = snapshot(&registry, &self.members).and_then(|proxies| {
                    let version = proxies
                        .last()
                        .and_then(|exit| uot_version(exit.as_ref()))
                        .ok_or_else(|| {
                            Error::protocol(
                                "Relay exit requires explicit UoT on plain HTTP CONNECT, SOCKS4a, SOCKS5 or plugin-free Shadowsocks",
                            )
                        })?;
                    let path = Arc::new(DatagramPath {
                        proxies,
                        client: uot::Client::new(version),
                        cancel: CancellationToken::new(),
                    });
                    *active = Some(Arc::clone(&path));
                    Ok(path)
                });
                (path, retired)
            }
        };
        if let Some(retired) = retired {
            retired.stop();
        }
        let path = path?;
        self.dial.try_scope(|| send(&path))
    }
}

#[cfg(test)]
pub(in crate::engine::outbound) mod tests {
    use super::*;
    use crate::engine::config::Config;
    use crate::engine::outbound::{GroupOutbound, build_outbound_proxy};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    pub(in crate::engine::outbound) const CONNECT: &[u8] = b"CONNECT origin.invalid:80 HTTP/1.1\r\nHost: origin.invalid:80\r\nProxy-Connection: keep-alive\r\n\r\n";
    pub(in crate::engine::outbound) const CONNECTED: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nready";

    pub(in crate::engine::outbound) fn check_http_exit(mut entry: OutboundConfig, host: &str) {
        entry.tag = "entry".into();
        let mut exit: OutboundConfig =
            nextjson::from_str(r#"{"type":"http","tag":"exit","port":443}"#).unwrap();
        exit.server = Some(host.into());
        let group: OutboundConfig =
            nextjson::from_str(r#"{"type":"relay","tag":"path","outbounds":["entry","exit"]}"#)
                .unwrap();
        let mut nodes = [entry, exit, group];
        validate_chains(&nodes).unwrap();
        let registry = ProxyRegistry::default();
        for node in &nodes[..2] {
            registry.write().insert(
                node.tag.clone(),
                build_outbound_proxy(node).unwrap().unwrap(),
            );
        }
        let path = GroupOutbound::new(nodes[2].clone(), registry).unwrap();
        nodes[2].options.insert(
            "outbounds".into(),
            nextjson::from_str(r#"["exit","entry"]"#).unwrap(),
        );
        if matches!(
            nodes[0].outbound_type,
            OutboundType::Snell | OutboundType::ShadowsocksR
        ) {
            validate_chains(&nodes).unwrap();
        } else {
            assert!(validate_chains(&nodes).is_err());
        }
        let mut stream = path
            .tcp_dialer()
            .unwrap()
            .dial_tcp(
                &CancellationToken::new(),
                &TargetAddr::Domain("origin.invalid".into(), 80),
            )
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ready");
    }

    fn chain(port: u16) -> GroupOutbound {
        let profile = Config::import_json(&format!(
            r#"{{
          "proxies":[{{"type":"socks5","name":"entry","server":"127.0.0.1","port":{port}}},
                     {{"type":"http","name":"exit","server":"only-at-entry.invalid","port":3128}}],
          "proxy-groups":[{{"type":"relay","name":"path","proxies":["entry","exit"]}}],
          "rules":["MATCH,path"]
        }}"#
        ))
        .unwrap();
        let registry = ProxyRegistry::default();
        for leaf in &profile.config.outbounds {
            if let Some(proxy) = build_outbound_proxy(leaf).unwrap() {
                registry.write().insert(leaf.tag.clone(), proxy);
            }
        }
        GroupOutbound::new(profile.config.outbounds[2].clone(), registry).unwrap()
    }

    #[test]
    fn uot_paths_are_isolated_and_retire_when_a_hop_is_replaced() {
        let registry = ProxyRegistry::default();
        let entry =
            nextjson::from_str(r#"{"type":"http","tag":"entry","server":"127.0.0.1","port":8080}"#)
                .unwrap();
        let exit = nextjson::from_str(r#"{"type":"socks5","tag":"exit","server":"127.0.0.1","port":1080,"udp-over-tcp":true}"#).unwrap();
        let config: OutboundConfig =
            nextjson::from_str(r#"{"type":"relay","tag":"one","outbounds":["entry","exit"]}"#)
                .unwrap();
        let build = |config| build_outbound_proxy(config).unwrap().unwrap();
        registry.write().insert("entry".into(), build(&entry));
        registry.write().insert("exit".into(), build(&exit));
        let first = GroupOutbound::new(config.clone(), registry.clone()).unwrap();
        let mut second_config = config;
        second_config.tag = "two".into();
        let second = GroupOutbound::new(second_config, registry.clone()).unwrap();
        let prepare = |group: &GroupOutbound| {
            assert!(group.supports_udp());
            group.chain_udp(|_| Ok(())).unwrap();
            group.chain_datagrams.lock().as_ref().unwrap().clone()
        };

        let a = prepare(&first);
        let b = prepare(&second);
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&a, &prepare(&first)));
        first.disconnect().unwrap();
        assert!(a.cancel.is_cancelled());
        assert!(!b.cancel.is_cancelled());
        let a = prepare(&first);
        registry.write().insert("entry".into(), build(&entry));
        let fresh = prepare(&first);
        assert!(!Arc::ptr_eq(&a, &fresh));
        assert!(a.cancel.is_cancelled());
        assert!(!fresh.cancel.is_cancelled());
    }

    fn receive(stream: &mut TcpStream, expected: &[u8]) {
        let mut bytes = vec![0; expected.len()];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }

    pub(in crate::engine::outbound) fn accept(listener: TcpListener) -> TcpStream {
        let mut stream = listener.accept().unwrap().0;
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        receive(&mut stream, &[5, 1, 0]);
        stream.write_all(&[5, 0]).unwrap();
        receive(
            &mut stream,
            b"\x05\x01\x00\x03\x15only-at-entry.invalid\x0c\x38",
        );
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        stream
    }

    #[test]
    fn gost_entry_defers_status_until_the_socks_handshake_and_tls_requires_entry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let input = format!(
            r#"{{
            "proxies":[{{"type":"gost-relay","name":"entry","server":"127.0.0.1","port":{port}}},
                       {{"type":"socks5","name":"exit","server":"exit.invalid","port":1080}}],
            "proxy-groups":[{{"type":"relay","name":"path","proxies":["entry","exit"]}}],
            "rules":["MATCH,path"]}}"#
        );
        let profile = Config::import_json(&input).unwrap();
        let reversed = input.replace(r#"["entry","exit"]"#, r#"["exit","entry"]"#);
        Config::import_json(&reversed).unwrap();
        let tls = reversed.replace(
            r#""type":"gost-relay""#,
            r#""type":"gost-relay","tls":true"#,
        );
        assert!(Config::import_json(&tls).is_err());
        let manager = crate::engine::outbound::OutboundManager::new(Arc::new(
            parking_lot::RwLock::new(profile.config),
        ))
        .unwrap();
        let worker = thread::spawn(move || {
            let mut io = listener.accept().unwrap().0;
            io.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            receive(
                &mut io,
                b"\x01\x01\0\x13\x02\0\x10\x03\x0cexit.invalid\x04\x38\x05\x01\x00",
            );
            io.write_all(b"\x01\0\0\0\x05\0").unwrap();
            receive(&mut io, b"\x05\x01\0\x03\x06origin\x01\xbb");
            io.write_all(b"\x05\0\0\x01\x7f\0\0\x01\0\x50hello")
                .unwrap();
        });
        let path = manager.get_proxy("path").unwrap();
        let mut tunnel = path
            .tcp_dialer()
            .unwrap()
            .dial_tcp(
                &CancellationToken::new(),
                &TargetAddr::Domain("origin".into(), 443),
            )
            .unwrap();
        tunnel
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut greeting = [0; 5];
        tunnel.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"hello");
        worker.join().unwrap();
    }

    #[test]
    fn authenticated_hops_pin_one_generation_without_locking_the_registry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let profile = Config::import_json(&format!(r#"{{
            "proxies":[{{"type":"socks5","name":"entry","server":"127.0.0.1","port":{port},"username":"one","password":"p1"}},
                       {{"type":"http","name":"exit","server":"only-at-entry.invalid","port":3128,"username":"u","password":"p"}}],
            "proxy-groups":[{{"type":"relay","name":"path","proxies":["entry","exit"]}}],
            "rules":["MATCH,path"]}}"#)).unwrap();
        let manager = crate::engine::outbound::OutboundManager::new(Arc::new(
            parking_lot::RwLock::new(profile.config),
        ))
        .unwrap();
        assert!(manager.set_selector_proxy("path", "entry").is_err());
        assert!(manager.get_selector_proxy("path").is_none());
        let group = manager.get_proxy("path").unwrap();
        let registry = manager.registry();
        let worker = thread::spawn(move || {
            let mut io = listener.accept().unwrap().0;
            io.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            receive(&mut io, b"\x05\x01\x02");
            registry
                .try_write()
                .expect("no network IO under the lock")
                .remove("exit")
                .unwrap();
            io.write_all(b"\x05\x02").unwrap();
            receive(&mut io, b"\x01\x03one\x02p1");
            io.write_all(b"\x01\0").unwrap();
            receive(&mut io, b"\x05\x01\0\x03\x15only-at-entry.invalid\x0c\x38");
            io.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            receive(&mut io,b"CONNECT probe.invalid:80 HTTP/1.1\r\nHost: probe.invalid:80\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic dTpw\r\n\r\n");
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            receive(
                &mut io,
                b"GET /ok HTTP/1.1\r\nHost: probe.invalid:80\r\nConnection: close\r\n\r\n",
            );
            io.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        });
        group
            .test_http_latency("http://probe.invalid/ok", Duration::from_secs(5))
            .unwrap();
        worker.join().unwrap();
        let error = group
            .test_http_latency("http://probe.invalid/ok", Duration::from_secs(5))
            .unwrap_err();
        assert!(error.to_string().contains("Missing relay hop"));
    }

    #[test]
    fn stalled_exit_observes_timeout_and_cancellation() {
        for cancelled in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let registry = ProxyRegistry::default();
            let members = ["entry".to_owned(), "exit".to_owned()];
            for (tag, outbound_type, server, port) in [
                ("entry", OutboundType::Socks5, "127.0.0.1", port),
                ("exit", OutboundType::Http, "only-at-entry.invalid", 3128),
            ] {
                let leaf = OutboundConfig {
                    tag: tag.into(),
                    outbound_type,
                    server: Some(server.into()),
                    port: Some(port),
                    options: Default::default(),
                };
                registry
                    .write()
                    .insert(tag.into(), build_outbound_proxy(&leaf).unwrap().unwrap());
            }
            let token = CancellationToken::new();
            let cancel = token.clone();
            let worker = thread::spawn(move || {
                let mut stream = accept(listener);
                receive(&mut stream,b"CONNECT probe.invalid:80 HTTP/1.1\r\nHost: probe.invalid:80\r\nProxy-Connection: keep-alive\r\n\r\n");
                if cancelled {
                    cancel.cancel();
                }
                assert!(matches!(stream.read(&mut [0; 1]), Ok(0) | Err(_)));
            });
            let start = Instant::now();
            let timeout = if cancelled {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(350)
            };
            let error = open_cancellable(
                &registry,
                &members,
                &TargetAddr::Domain("probe.invalid".into(), 80),
                timeout,
                Some(token.clone()),
            )
            .err()
            .unwrap();
            assert_eq!(token.pending_hooks(), 0);
            if cancelled {
                assert!(error.to_string().contains("cancelled"), "{error}");
            } else {
                assert!(
                    matches!(&error, Error::Io(e) if e.kind() == io::ErrorKind::TimedOut),
                    "{error}"
                );
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            worker.join().unwrap();
        }
    }

    #[test]
    fn tcp_relay_crosses_both_servers_and_keeps_the_exit_greeting() {
        let entry = TcpListener::bind("127.0.0.1:0").unwrap();
        let exit = TcpListener::bind("127.0.0.1:0").unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let group = chain(entry.local_addr().unwrap().port());
        let entry_worker = thread::spawn(move || {
            let mut client = accept(entry);
            let mut peer = TcpStream::connect(exit_addr).unwrap();
            let mut uplink = peer.try_clone().unwrap();
            let mut rx = client.try_clone().unwrap();
            let upload = thread::spawn(move || io::copy(&mut rx, &mut uplink).unwrap());
            io::copy(&mut peer, &mut client).unwrap();
            upload.join().unwrap();
        });
        let server = thread::spawn(move || {
            let mut stream = exit.accept().unwrap().0;
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            receive(&mut stream, b"CONNECT target.invalid:443 HTTP/1.1\r\nHost: target.invalid:443\r\nProxy-Connection: keep-alive\r\n\r\n");
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
            receive(&mut stream, b"through-both");
            stream.write_all(b"reply").unwrap();
        });
        let target = TargetAddr::Domain("target.invalid".into(), 443);
        assert!(!group.supports_udp());
        assert!(
            group
                .relay_udp_packet(&target, b"must not be sent")
                .is_err()
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let inbound = listener.accept().unwrap().0;
        use crate::engine::connection_tracker::{ConnectionTracker, TrackedConnection};
        let tracker = ConnectionTracker::new();
        let tracked = tracker.track(TrackedConnection::new(
            "client".into(),
            group.tag().into(),
            target.host(),
            target.port(),
            "test".into(),
            "tcp".into(),
            String::new(),
            String::new(),
        ));
        let connection = tracked.clone();
        let relay = thread::spawn(move || {
            group.relay_tcp_with_connection(Box::new(inbound), target, Some(connection))
        });
        receive(&mut client, b"hello");
        client.write_all(b"through-both").unwrap();
        receive(&mut client, b"reply");
        drop(client);
        server.join().unwrap();
        entry_worker.join().unwrap();
        relay.join().unwrap().unwrap();
        assert!(
            tracked.destination_ip().is_none(),
            "a chain must not publish the proxy's address as the final destination"
        );
        assert_eq!(tracker.route_totals(), (0, 0, 12, 10));
    }

    #[test]
    fn three_hops_forward_ipv6_and_keep_intermediate_and_final_prefixes() {
        let entry = TcpListener::bind("127.0.0.1:0").unwrap();
        let nodes: Vec<OutboundConfig> = nextjson::from_str(&format!(
            r#"[
            {{"type":"socks5","tag":"entry","server":"127.0.0.1","port":{}}},
            {{"type":"http","tag":"middle","server":"only-at-entry.invalid","port":3128}},
            {{"type":"socks5","tag":"exit","server":"[2001:db8::3]","port":1080}},
            {{"type":"relay","tag":"path","outbounds":["entry","middle","exit"]}}
        ]"#,
            entry.local_addr().unwrap().port()
        ))
        .unwrap();
        validate_chains(&nodes).unwrap();
        let registry = ProxyRegistry::default();
        for node in &nodes[..3] {
            registry.write().insert(
                node.tag.clone(),
                build_outbound_proxy(node).unwrap().unwrap(),
            );
        }
        let worker = thread::spawn(move || {
            let mut stream = accept(entry);
            receive(&mut stream, b"CONNECT [2001:db8::3]:1080 HTTP/1.1\r\nHost: [2001:db8::3]:1080\r\nProxy-Connection: keep-alive\r\n\r\n");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n\x05\x00")
                .unwrap();
            receive(&mut stream, &[5, 1, 0]);
            receive(&mut stream, b"\x05\x01\x00\x03\x0etarget.invalid\x01\xbb");
            stream
                .write_all(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00ready")
                .unwrap();
            receive(&mut stream, b"request");
        });
        let members = nodes[3].group_list("outbounds").unwrap();
        let target = TargetAddr::Domain("target.invalid".into(), 443);
        let mut stream = open(&registry, &members, &target, Duration::from_secs(3)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, b"ready");
        stream.write_all(b"request").unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn incompatible_socks4a_hops_fail_before_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let input = format!(
            r#"[
            {{"type":"socks4","tag":"entry","server":"127.0.0.1","port":{}}},
            {{"type":"http","tag":"exit","server":"[2001:db8::1]","port":3128}},
            {{"type":"relay","tag":"path","outbounds":["entry","exit"]}}
        ]"#,
            listener.local_addr().unwrap().port()
        );
        let nodes: Vec<OutboundConfig> = nextjson::from_str(&input).unwrap();
        assert!(validate_chains(&nodes).is_err());
        let registry = ProxyRegistry::default();
        for node in &nodes[..2] {
            registry.write().insert(
                node.tag.clone(),
                build_outbound_proxy(node).unwrap().unwrap(),
            );
        }
        let target = TargetAddr::Domain("example.invalid".into(), 443);
        assert!(matches!(
            open(
                &registry,
                &["entry".into(), "exit".into()],
                &target,
                Duration::from_secs(1)
            ),
            Err(Error::Config { .. })
        ));
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let valid = input.replace("[2001:db8::1]", "remote.invalid");
        validate_chains(&nextjson::from_str::<Vec<_>>(&valid).unwrap()).unwrap();
        for tls in [r#""tls":true,"#, r#""security":"tls","#] {
            let bad = valid.replace("\"tag\":\"entry\"", &format!("{tls}\"tag\":\"entry\""));
            assert!(validate_chains(&nextjson::from_str::<Vec<_>>(&bad).unwrap()).is_err());
        }
    }

    #[cfg(feature = "sstp")]
    #[test]
    fn sstp_entry_requires_a_literal_in_a_configured_family() {
        let mut nodes: Vec<OutboundConfig> = nextjson::from_str(r#"[
            {"type":"sstp","tag":"vpn","server":"vpn.invalid","port":443,"username":"u","password":"p"},
            {"type":"http","tag":"exit","server":"10.2.0.2","port":1080},
            {"type":"relay","tag":"path","outbounds":["vpn","exit"]}
        ]"#).unwrap();
        validate_chains(&nodes).unwrap();
        let entry = build_outbound_proxy(&nodes[0]).unwrap().unwrap();
        assert!(entry.tcp_dialer().unwrap().peer_is_destination());
        let path = GroupOutbound::new(nodes[2].clone(), Default::default()).unwrap();
        assert!(!path.tcp_dialer().unwrap().peer_is_destination());
        for host in ["exit.invalid", "2001:db8::1", "127.0.0.1", "224.0.0.1"] {
            nodes[1].server = Some(host.into());
            assert!(validate_chains(&nodes).is_err(), "{host}");
        }
        nodes[0]
            .options
            .insert("ipv6-address".into(), "link-local".into());
        nodes[1].server = Some("fe80::1".into());
        validate_chains(&nodes).unwrap();
        nodes[1].server = Some("2001:db8::1".into());
        assert!(validate_chains(&nodes).is_err());
        nodes[0]
            .options
            .insert("ipv6-address".into(), "2001:db8::2".into());
        validate_chains(&nodes).unwrap();
        nodes[1].server = Some("exit.invalid".into());
        assert!(validate_chains(&nodes).is_err());
        nodes[1].server = Some("10.2.0.2".into());
        nodes[2].options.insert(
            "outbounds".into(),
            nextjson::from_str(r#"["exit","vpn"]"#).unwrap(),
        );
        assert!(validate_chains(&nodes).is_err());
    }

    #[cfg(feature = "ikev2")]
    #[test]
    fn ikev2_entry_uses_the_protocol_default_port_and_requires_a_compatible_peer() {
        let mut nodes: Vec<OutboundConfig> = nextjson::from_str(
            r#"[
            {"type":"ikev2","tag":"entry","server":"vpn.invalid","local-address":"10.2.0.1"},
            {"type":"socks5","tag":"exit","server":"10.2.0.2","port":1080},
            {"type":"relay","tag":"path","outbounds":["entry","exit"]}
        ]"#,
        )
        .unwrap();
        validate_chains(&nodes).unwrap();
        nodes[0].port = Some(0);
        assert!(validate_chains(&nodes).is_err());
        nodes[0].port = Some(500);
        nodes[1].server = Some("exit.invalid".into());
        assert!(validate_chains(&nodes).is_err());
    }

    #[test]
    fn shadowsocks_hops_require_unambiguous_aead_over_the_existing_stream() {
        let input = r#"{
            "proxies":[{"type":"ss","name":"entry","server":"127.0.0.1","port":10080,"password":"first","cipher":"aes-128-gcm"},
                       {"type":"ss","name":"exit","server":"second.invalid","port":10081,"password":"second","method":"chacha20-ietf-poly1305"}],
            "proxy-groups":[{"type":"relay","name":"path","proxies":["entry","exit"]}],
            "rules":["MATCH,path"]}"#;
        Config::import_json(input).unwrap();
        let modern = input.replace("aes-128-gcm", "2022-blake3-aes-128-gcm");
        Config::import_json(&modern.replace("\"first\"", "\"AAECAwQFBgcICQoLDA0ODw==\"")).unwrap();
        for bad in [
            input.replace("\"password\":\"second\",", ""),
            input.replace("\"first\"", "\"first\",\"plugin\":\"obfs\""),
            input.replace("\"second\"", "\"second\",\"plugin-opts\":{}"),
            input.replace("\"second\"", "\"second\",\"cipher\":\"aes-256-gcm\""),
            modern,
        ] {
            assert!(Config::import_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    #[ignore = "requires CORDUIT_SING_BOX"]
    fn reference_server_shadowsocks_chain_carries_three_nested_aead_streams() {
        check_shadowsocks_chain(false);
        check_shadowsocks_chain(true);
    }

    fn check_shadowsocks_chain(modern: bool) {
        let [first, middle, last] =
            ["aes-128-gcm", "chacha20-ietf-poly1305", "aes-256-gcm"].map(|name| {
                let method = if modern {
                    format!("2022-blake3-{}", name.replace("-ietf", ""))
                } else {
                    name.to_owned()
                };
                let mut bytes = [0; 32];
                getrandom::fill(&mut bytes).unwrap();
                let size = if name == "aes-128-gcm" { 16 } else { 32 };
                let password = courierust::courierust_crypto::base64::encode(&bytes[..size]);
                format!(r#""method":"{method}","password":"{password}""#)
            });
        let dir = tempfile::tempdir().unwrap();
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = bind();
        destination.set_nonblocking(true).unwrap();
        let port = destination.local_addr().unwrap().port();
        let reservations = [bind(), bind(), bind()];
        let [a, b, c] = reservations
            .each_ref()
            .map(|s| s.local_addr().unwrap().port());
        let settings = format!(
            r#"{{
          "log":{{"level":"info","output":"peer.log"}},
          "inbounds":[
            {{"type":"shadowsocks","tag":"a","listen":"127.0.0.1","listen_port":{a},"network":"tcp",{first}}},
            {{"type":"shadowsocks","tag":"b","listen":"127.0.0.1","listen_port":{b},"network":"tcp",{middle}}},
            {{"type":"shadowsocks","tag":"c","listen":"127.0.0.1","listen_port":{c},"network":"tcp",{last}}}],
          "outbounds":[{{"type":"direct","tag":"local"}}],
          "route":{{"rules":[
            {{"inbound":"a","domain":"middle.invalid","port":{b},"action":"route","outbound":"local","override_address":"127.0.0.1"}},
            {{"inbound":"b","ip_cidr":"2001:db8::c/128","port":{c},"action":"route","outbound":"local","override_address":"127.0.0.1"}},
            {{"inbound":"c","domain":"target.invalid","port":{port},"action":"route","outbound":"local","override_address":"127.0.0.1"}},
            {{"action":"reject"}}]}}
        }}"#
        );
        let input = format!(
            r#"{{
          "proxies":[
            {{"type":"ss","name":"a","server":"127.0.0.1","port":{a},{first}}},
            {{"type":"ss","name":"b","server":"middle.invalid","port":{b},{middle}}},
            {{"type":"ss","name":"c","server":"2001:db8::c","port":{c},{last}}}],
          "proxy-groups":[{{"type":"relay","name":"route","proxies":["a","b","c"]}}],
          "rules":["MATCH,route"]}}"#
        );
        let profile = Config::import_json(&input).unwrap();
        let manager = crate::engine::outbound::OutboundManager::new(Arc::new(
            parking_lot::RwLock::new(profile.config),
        ))
        .unwrap();
        drop(reservations);
        let mut peer = outbound::test_peer::launch(dir.path(), settings);
        let timeout = Duration::from_secs(10);
        let hops = ["a".into(), "b".into(), "c".into()];
        let target = TargetAddr::Domain("target.invalid".into(), port);
        let mut stream = open(&manager.registry(), &hops, &target, timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        stream.write_all(b"start").unwrap();
        let deadline = Instant::now() + timeout;
        let mut server = loop {
            match destination.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    assert!(peer.0.try_wait().unwrap().is_none());
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("three-hop connection failed: {e}"),
            }
        };
        server.set_nonblocking(false).unwrap();
        server.set_read_timeout(Some(timeout)).unwrap();
        server.set_write_timeout(Some(timeout)).unwrap();
        receive(&mut server, b"start");
        for size in [1, 16382, 16383, 16384, 65535, 65536, 131073] {
            let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            stream.write_all(&data).unwrap();
            receive(&mut server, &data);
            server.write_all(&data).unwrap();
            let mut reply = vec![0; size];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(reply, data);
        }
        stream.finish_write().unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        server.write_all(b"after FIN").unwrap();
        let mut reply = [0; 9];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"after FIN");
    }

    #[test]
    fn probe_uses_the_full_chain_and_propagates_exit_denial() {
        for allow in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let group = chain(listener.local_addr().unwrap().port());
            let worker = thread::spawn(move || {
                let mut io = accept(listener);
                receive(&mut io, b"CONNECT probe.invalid:80 HTTP/1.1\r\nHost: probe.invalid:80\r\nProxy-Connection: keep-alive\r\n\r\n");
                if allow {
                    io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                    receive(
                        &mut io,
                        b"GET /ok HTTP/1.1\r\nHost: probe.invalid:80\r\nConnection: close\r\n\r\n",
                    );
                    io.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
                } else {
                    io.write_all(b"HTTP/1.1 407 Denied\r\n\r\n").unwrap();
                    assert_eq!(io.read(&mut [0; 1]).unwrap(), 0);
                }
            });
            let result = group.test_http_latency("http://probe.invalid/ok", Duration::from_secs(3));
            worker.join().unwrap();
            if allow {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert!(matches!(error, Error::Auth { .. }));
                assert!(error.to_string().contains("407"));
            }
        }
    }
}
