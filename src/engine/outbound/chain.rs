//! Ordered CONNECT handshakes. Only the entry socket is dialled locally.
use super::{
    HttpOutbound, NaiveOutbound, OutboundProxy, ProxyRegistry, ShadowsocksOutbound, Socks4Outbound,
    Socks5Outbound, TargetAddr,
};
use crate::common::CancellationToken;
use crate::common::stream::{BoxStream, PrefixedStream, StreamHandle, SyncStream};
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::error::{Error, Result};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Entry transports and handshakes available on an established TCP stream.
#[non_exhaustive]
pub enum TcpHop<'a> {
    Http(&'a HttpOutbound, bool),
    Socks5(&'a Socks5Outbound),
    Socks4a(&'a Socks4Outbound),
    Shadowsocks(&'a ShadowsocksOutbound),
    Naive(&'a NaiveOutbound),
    #[cfg(feature = "ip-tunnel")]
    ConnectIp(&'a super::ConnectIpOutbound),
    #[cfg(feature = "wireguard")]
    Wireguard(&'a super::WireguardOutbound),
    #[cfg(feature = "ikev2")]
    Ikev2(&'a super::Ikev2Outbound),
}

pub(super) fn check_members(members: &[String]) -> Result<()> {
    if !(2..=8).contains(&members.len())
        || members
            .iter()
            .enumerate()
            .any(|(i, m)| members[..i].contains(m))
    {
        return Err(Error::config(
            "A TCP relay requires 2 to 8 distinct proxy hops",
        ));
    }
    Ok(())
}

pub(crate) fn validate_chains(nodes: &[OutboundConfig]) -> Result<()> {
    use OutboundType::*;
    if !nodes.iter().any(|n| n.outbound_type == Relay) {
        return Ok(());
    }
    let by_tag: HashMap<_, _> = nodes.iter().map(|n| (n.tag.as_str(), n)).collect();
    for group in nodes.iter().filter(|n| n.outbound_type == Relay) {
        if group.options.contains_key("use") {
            return Err(Error::config(
                "A relay requires an explicit, static hop order",
            ));
        }
        let members = group.group_list("outbounds")?;
        check_members(&members)?;
        for (index, name) in members.iter().enumerate() {
            let supported =
                by_tag
                    .get(name.as_str())
                    .is_some_and(|node| match node.outbound_type {
                        Socks5 => {
                            node.options
                                .get("tls")
                                .is_none_or(|v| v.as_bool() == Some(false))
                                && !node.options.contains_key("security")
                        }
                        Socks4 => node
                            .options
                            .get("version")
                            .is_none_or(|v| matches!(v.as_str(), Some("4a" | "socks4a"))),
                        Http => index == 0 || !super::http::wants_tls(node),
                        Shadowsocks => ShadowsocksOutbound::supports_hop(node),
                        Naive => index == 0,
                        #[cfg(feature = "ip-tunnel")]
                        ConnectIp if index == 0 => by_tag
                            .get(members[1].as_str())
                            .and_then(|next| next.server.as_deref())
                            .is_some_and(super::ConnectIpOutbound::accepts_hop),
                        #[cfg(feature = "wireguard")]
                        Wireguard if index == 0 => by_tag
                            .get(members[1].as_str())
                            .and_then(|next| next.server.as_deref())
                            .is_some_and(|host| super::WireguardOutbound::accepts_hop(node, host)),
                        #[cfg(feature = "ikev2")]
                        Ikev2 if index == 0 => by_tag
                            .get(members[1].as_str())
                            .and_then(|next| next.server.as_deref())
                            .is_some_and(|host| super::Ikev2Outbound::accepts_hop(node, host)),
                        _ => false,
                    });
            if !supported {
                return Err(Error::config(format!(
                    "Relay '{}' hop {} requires SOCKS5, SOCKS4a, HTTP or Shadowsocks AEAD without plugins. HTTPS, NaiveProxy, CONNECT-IP and WireGuard are entry-only. IP tunnels require a compatible unicast IP at hop 2",
                    group.tag,
                    index + 1
                )));
            }
        }
    }
    Ok(())
}

/// Re-arm each read and write from the same wall-clock budget. This wrapper
/// only borrows the transport and is removed before payload relay starts.
pub(super) struct Handshake<'a> {
    pub(super) io: &'a mut dyn SyncStream,
    pub(super) end: Instant,
}
pub(super) fn left(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP relay handshake deadline exceeded",
            )
        })
}
impl Read for Handshake<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.io.set_read_timeout(Some(left(self.end)?))?;
        self.io.read(bytes)
    }
}
impl Write for Handshake<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.io.set_write_timeout(Some(left(self.end)?))?;
        self.io.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io.set_write_timeout(Some(left(self.end)?))?;
        self.io.flush()
    }
}

pub(super) fn open(
    registry: &ProxyRegistry,
    members: &[String],
    target: &TargetAddr,
    timeout: Duration,
) -> Result<BoxStream> {
    open_cancellable(registry, members, target, timeout, None)
}

/// The hook must not keep a descriptor alive after the handshake. For a
/// shared tunnel the owner also disarms it before publishing the session.
pub(super) fn cancel_handshake(
    tcp: &std::net::TcpStream,
    token: &CancellationToken,
) -> io::Result<Arc<std::net::TcpStream>> {
    let socket = Arc::new(tcp.try_clone()?);
    let weak = Arc::downgrade(&socket);
    token.on_cancel(move || {
        if let Some(socket) = weak.upgrade() {
            let _ = socket.shutdown_shared(std::net::Shutdown::Both);
        }
    });
    Ok(socket)
}

pub(super) fn open_cancellable(
    registry: &ProxyRegistry,
    members: &[String],
    target: &TargetAddr,
    timeout: Duration,
    cancel: Option<CancellationToken>,
) -> Result<BoxStream> {
    check_members(members)?;
    let check = || {
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            Err(Error::network("TCP relay handshake cancelled"))
        } else {
            Ok(())
        }
    };
    check()?;
    let end = Instant::now() + timeout.min(Duration::from_secs(30));
    // Pin one generation, then release the registry before doing network I/O.
    let proxies: Vec<Arc<dyn OutboundProxy>> = {
        let view = registry.read();
        members
            .iter()
            .map(|tag| {
                view.get(tag)
                    .cloned()
                    .ok_or_else(|| Error::config(format!("Missing relay hop '{tag}'")))
            })
            .collect::<Result<_>>()?
    };
    let mut hops = Vec::with_capacity(proxies.len());
    for (i, proxy) in proxies.iter().enumerate() {
        let hop = proxy
            .tcp_hop()
            .ok_or_else(|| Error::config("Unsupported TCP relay member"))?;
        if i != 0
            && !matches!(
                hop,
                TcpHop::Socks5(_)
                    | TcpHop::Socks4a(_)
                    | TcpHop::Http(_, false)
                    | TcpHop::Shadowsocks(_)
            )
        {
            return Err(Error::config(
                "This transport requires the first relay position",
            ));
        }
        let (host, port) = proxy
            .server_addr()
            .ok_or_else(|| Error::config("Missing relay endpoint"))?;
        let addr = match host.parse() {
            Ok(ip) => TargetAddr::Ip(std::net::SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(host, port),
        };
        hops.push((hop, addr));
    }
    let (mut stream, _handshake_socket): (BoxStream, _) = match hops[0].0 {
        #[cfg(feature = "ip-tunnel")]
        TcpHop::ConnectIp(ip) => (ip.open_hop(&hops[1].1, end, cancel.as_ref())?, None),
        #[cfg(feature = "wireguard")]
        TcpHop::Wireguard(wg) => (wg.open_hop(&hops[1].1, end, cancel.as_ref())?, None),
        #[cfg(feature = "ikev2")]
        TcpHop::Ikev2(ip) => (ip.open_hop(&hops[1].1, end, cancel.as_ref())?, None),
        _ => {
            let entry = &hops[0].1;
            let tcp = crate::common::socket::connect_host(&entry.host(), entry.port(), left(end)?)?;
            let handshake_socket = cancel
                .as_ref()
                .map(|token| cancel_handshake(&tcp, token))
                .transpose()?;
            check()?;
            tcp.set_read_timeout(Some(left(end)?))?;
            tcp.set_write_timeout(Some(left(end)?))?;
            let stream: BoxStream = match hops[0].0 {
                TcpHop::Http(hop, true) => hop.wrap_tls(tcp)?,
                TcpHop::Naive(hop) => hop.tunnel_over(tcp, &hops[1].1, end)?,
                _ => Box::new(tcp),
            };
            (stream, handshake_socket)
        }
    };
    for (i, (hop, _)) in hops.iter().enumerate() {
        check()?;
        let next = hops.get(i + 1).map_or(target, |(_, addr)| addr);
        let mut io = Handshake {
            io: &mut *stream,
            end,
        };
        match hop {
            TcpHop::Naive(_) => continue,
            #[cfg(feature = "ip-tunnel")]
            TcpHop::ConnectIp(_) => continue,
            #[cfg(feature = "wireguard")]
            TcpHop::Wireguard(_) => continue,
            #[cfg(feature = "ikev2")]
            TcpHop::Ikev2(_) => continue,
            TcpHop::Socks5(socks) => socks.connect_over(&mut io, next)?,
            TcpHop::Socks4a(socks) => socks.connect_over(&mut io, next)?,
            TcpHop::Shadowsocks(ss) => stream = ss.tunnel_over(stream, next, end)?,
            TcpHop::Http(http, _) => {
                let prefix = http.connect_over(&mut io, next, end)?;
                if !prefix.is_empty() {
                    stream = Box::new(PrefixedStream::new(prefix, stream));
                }
            }
        }
    }
    check()?;
    left(end)?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::Config;
    use crate::engine::outbound::{GroupOutbound, build_outbound_proxy};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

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

    fn receive(stream: &mut TcpStream, expected: &[u8]) {
        let mut bytes = vec![0; expected.len()];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }

    fn accept(listener: TcpListener) -> TcpStream {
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
            assert!(
                open_cancellable(
                    &registry,
                    &members,
                    &TargetAddr::Domain("probe.invalid".into(), 80),
                    timeout,
                    Some(token)
                )
                .is_err()
            );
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
        let relay = thread::spawn(move || group.relay_tcp(Box::new(inbound), target));
        receive(&mut client, b"hello");
        client.write_all(b"through-both").unwrap();
        receive(&mut client, b"reply");
        drop(client);
        server.join().unwrap();
        entry_worker.join().unwrap();
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn shadowsocks_hops_require_unambiguous_aead_over_the_existing_stream() {
        let input = r#"{
            "proxies":[{"type":"ss","name":"entry","server":"127.0.0.1","port":10080,"password":"first","cipher":"aes-128-gcm"},
                       {"type":"ss","name":"exit","server":"second.invalid","port":10081,"password":"second","method":"chacha20-ietf-poly1305"}],
            "proxy-groups":[{"type":"relay","name":"path","proxies":["entry","exit"]}],
            "rules":["MATCH,path"]}"#;
        Config::import_json(input).unwrap();
        for bad in [
            input.replace("\"password\":\"second\",", ""),
            input.replace("\"first\"", "\"first\",\"plugin\":\"obfs\""),
            input.replace("\"second\"", "\"second\",\"plugin-opts\":{}"),
            input.replace("\"second\"", "\"second\",\"cipher\":\"aes-256-gcm\""),
            input.replace("aes-128-gcm", "2022-blake3-aes-128-gcm"),
        ] {
            assert!(Config::import_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    #[ignore = "requires CORDUIT_SING_BOX"]
    fn reference_server_shadowsocks_chain_carries_three_nested_aead_streams() {
        use std::process::{Child, Command};
        struct Peer(Child);
        impl Drop for Peer {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let exe = std::fs::canonicalize(std::env::var_os("CORDUIT_SING_BOX").unwrap()).unwrap();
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
          "log":{{"level":"warn"}},
          "inbounds":[
            {{"type":"shadowsocks","tag":"a","listen":"127.0.0.1","listen_port":{a},"network":"tcp","method":"aes-128-gcm","password":"first"}},
            {{"type":"shadowsocks","tag":"b","listen":"127.0.0.1","listen_port":{b},"network":"tcp","method":"chacha20-ietf-poly1305","password":"middle"}},
            {{"type":"shadowsocks","tag":"c","listen":"127.0.0.1","listen_port":{c},"network":"tcp","method":"aes-256-gcm","password":"last"}}],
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
            {{"type":"ss","name":"a","server":"127.0.0.1","port":{a},"password":"first","cipher":"aes-128-gcm"}},
            {{"type":"ss","name":"b","server":"middle.invalid","port":{b},"password":"middle","cipher":"chacha20-ietf-poly1305"}},
            {{"type":"ss","name":"c","server":"2001:db8::c","port":{c},"password":"last","cipher":"aes-256-gcm"}}],
          "proxy-groups":[{{"type":"relay","name":"route","proxies":["a","b","c"]}}],
          "rules":["MATCH,route"]}}"#
        );
        let profile = Config::import_json(&input).unwrap();
        let manager = crate::engine::outbound::OutboundManager::new(Arc::new(
            parking_lot::RwLock::new(profile.config),
        ))
        .unwrap();
        std::fs::write(dir.path().join("config.json"), settings).unwrap();
        drop(reservations);
        let mut peer = Peer(
            Command::new(exe)
                .args(["run", "-c", "config.json"])
                .current_dir(dir.path())
                .spawn()
                .unwrap(),
        );
        let timeout = Duration::from_secs(10);
        let deadline = Instant::now() + timeout;
        while TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, c)).is_ok() {
            assert!(peer.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
            thread::sleep(Duration::from_millis(25));
        }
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
        for size in [1, 16382, 16383, 16384, 131073] {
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
                assert!(result.unwrap_err().to_string().contains("407"));
            }
        }
    }
}
