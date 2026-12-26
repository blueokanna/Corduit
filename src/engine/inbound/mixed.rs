//! Mixed HTTP/SOCKS5 proxy inbound.
//!
//! One listener serves both proxy protocols, and the first byte decides
//! which one a connection is: `0x05` is a SOCKS5 greeting and goes to
//! [`super::socks5::serve_connection`], anything else is HTTP and goes to
//! [`serve_proxy_connection`]. Both branches are the same code the dedicated
//! `socks5` and `http` inbounds run — this module owns the sniffing and the
//! accept loop, nothing else.
//!
//! The sniff *peeks* the byte instead of consuming it, so the protocol
//! handler sees the connection from its first byte.

use crate::common::listener::{Accepted, ConnectionListener};
use crate::engine::config::InboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::inbound::ProxyAccess;
use crate::engine::inbound::http::{
    HttpProxyHandler, PROXY_MAX_CONNECTIONS, proxy_server_config, serve_proxy_connection,
};
use crate::engine::inbound::{InboundListener, bind_tcp_listener};
use crate::engine::outbound::OutboundManager;
use crate::engine::routing::Router;
use courierust::courierust_server::ServerConfig;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;

/// SOCKS5 version byte — the marker that selects the SOCKS5 branch.
const SOCKS5_VERSION: u8 = 0x05;
/// Budget for the first byte of a connection: a client that connects and
/// then says nothing is dropped.
const SNIFF_TIMEOUT: Duration = Duration::from_secs(60);

/// Mixed HTTP/SOCKS5 proxy inbound listener.
pub struct MixedInbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    access: Arc<ProxyAccess>,
    ready: Arc<parking_lot::RwLock<bool>>,
    server: Mutex<Option<ConnectionListener>>,
}

impl InboundListener for MixedInbound {
    fn start(&self) -> Result<()> {
        self.start_listener()
    }

    fn stop(&self) -> Result<()> {
        self.stop_listener()
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }
}

impl MixedInbound {
    /// Build the inbound. No socket is bound until [`start`](Self::start).
    pub fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        access: Arc<ProxyAccess>,
        ready: Arc<parking_lot::RwLock<bool>>,
    ) -> Self {
        Self {
            config,
            router,
            outbound_manager,
            access,
            ready,
            server: Mutex::new(None),
        }
    }

    fn start_listener(&self) -> Result<()> {
        let mut slot = self.server.lock();
        if slot.is_some() {
            return Ok(());
        }
        let ready = Arc::clone(&self.ready);

        let (listener, addr) = bind_tcp_listener(&self.config.listen, self.config.port, "Mixed")?;
        let handler = Arc::new(HttpProxyHandler::new(
            self.config.tag.clone(),
            Arc::clone(&self.router),
            Arc::clone(&self.outbound_manager),
            Arc::clone(&self.access),
            addr.port(),
        ));
        let server_config = Arc::new(proxy_server_config());
        let router = Arc::clone(&self.router);
        let outbound_manager = Arc::clone(&self.outbound_manager);
        let access = Arc::clone(&self.access);

        let mut server = ConnectionListener::new(listener, addr, PROXY_MAX_CONNECTIONS);
        server
            .start_owned("corduit-mixed-conn", move |client| {
                if !*ready.read() {
                    return;
                }
                let peer = client.peer;
                if let Err(e) = dispatch(
                    client,
                    &router,
                    &outbound_manager,
                    &access,
                    &handler,
                    &server_config,
                ) {
                    tracing::debug!("Mixed connection from {peer} ended: {e}");
                }
            })
            .map_err(|e| Error::network(format!("Failed to serve Mixed inbound on {addr}: {e}")))?;

        *slot = Some(server);
        tracing::info!("Mixed inbound (HTTP/SOCKS5) listening on {addr}");
        Ok(())
    }

    fn stop_listener(&self) -> Result<()> {
        tracing::info!(
            "Stopping Mixed inbound on {}:{}",
            self.config.listen,
            self.config.port
        );

        let mut server = self.server.lock().take();
        if let Some(server) = server.as_mut() {
            server.stop();
        }
        tracing::info!("Mixed inbound stopped");
        Ok(())
    }
}

/// Send one accepted connection to the protocol its first byte announces.
fn dispatch(
    client: Accepted,
    router: &Arc<Router>,
    outbound_manager: &Arc<OutboundManager>,
    access: &Arc<ProxyAccess>,
    handler: &Arc<HttpProxyHandler>,
    server_config: &Arc<ServerConfig>,
) -> Result<()> {
    let peer = client.peer;
    let stream = &client.stream;
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(SNIFF_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SNIFF_TIMEOUT));

    let mut first = [0u8; 1];
    let read = stream
        .peek(&mut first)
        .map_err(|e| Error::network(format!("Failed to read from {peer}: {e}")))?;
    if read == 0 {
        return Ok(());
    }

    if first[0] == SOCKS5_VERSION {
        tracing::debug!("Detected SOCKS5 protocol from {peer}");
        super::socks5::serve_connection(
            client,
            Arc::clone(router),
            Arc::clone(outbound_manager),
            Arc::clone(access),
            handler.tag(),
            handler.listen_port(),
        )
    } else {
        tracing::debug!("Detected HTTP protocol from {peer}");
        serve_proxy_connection(client, handler, server_config)
            .map_err(|e| Error::network(format!("HTTP connection from {peer} failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::Config;
    use crate::engine::routing::{proxy_mode, tests::ModeGuard};
    use parking_lot::RwLock;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn sniffer_connect_and_socks_tls_respect_both_denials_and_reload() {
        use crate::flow::sniff::tests::{client_hello, tls_record};
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = frontend.local_addr().unwrap();
        let tls = client_hello(b"edge.example");
        let records = [tls_record(&tls[..20]), tls_record(&tls[20..])].concat();
        for connect in [true, false] {
            for (rules, revoke, expected) in [
                ("'MATCH,via'", false, Some(true)),
                ("'MATCH,via'", true, Some(false)),
                (
                    "'DOMAIN,edge.example,via','IP-CIDR,203.0.113.9/32,REJECT,no-resolve','MATCH,via'",
                    false,
                    None,
                ),
                ("'DOMAIN,edge.example,REJECT','MATCH,via'", false, None),
            ] {
                let yaml = format!(
                    "proxies: [{{name: via, type: socks5, server: 127.0.0.1, port: {}}}]\nsniffer: {{enable: true, sniff: {{TLS: {{ports: [8443], override-destination: true}}}}}}\nrules: [{rules}]",
                    proxy.local_addr().unwrap().port()
                );
                let config = Arc::new(RwLock::new(Config::import_yaml(&yaml).unwrap().config));
                let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
                let outbounds =
                    Arc::new(OutboundManager::new_with_providers(config.clone(), vec![]).unwrap());
                let auth = Arc::new(ProxyAccess::default());
                let handler = Arc::new(HttpProxyHandler::new(
                    "mixed".into(),
                    router.clone(),
                    outbounds.clone(),
                    auth.clone(),
                    address.port(),
                ));
                let request = [5, 1, 0, 1, 203, 0, 113, 9, 0x20, 0xfb];
                let timeout = Some(Duration::from_secs(4));
                let mut client = TcpStream::connect(address).unwrap();
                client.set_read_timeout(timeout).unwrap();
                let accepted = Accepted::for_test(frontend.accept().unwrap().0);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        dispatch(
                            accepted,
                            &router,
                            &outbounds,
                            &auth,
                            &handler,
                            &Arc::new(proxy_server_config()),
                        )
                        .unwrap()
                    });
                    if connect {
                        client.write_all(b"CONNECT 203.0.113.9:8443 HTTP/1.1\r\nHost: 203.0.113.9:8443\r\n\r\n").unwrap();
                        let mut ok = [0; 19];
                        client.read_exact(&mut ok).unwrap();
                        assert_eq!(&ok, b"HTTP/1.1 200 OK\r\n\r\n");
                    } else {
                        client.write_all(&[5, 1, 0]).unwrap();
                        client.read_exact(&mut [0; 2]).unwrap();
                        client.write_all(&request).unwrap();
                        let mut ok = [0; 10];
                        client.read_exact(&mut ok).unwrap();
                        assert_eq!(&ok[..2], &[5, 0]);
                    }
                    if revoke {
                        config.write().general.sniffer.as_mut().unwrap().enable = Some(false);
                        router.reload().unwrap();
                    }
                    client.write_all(&records).unwrap();
                    if let Some(replaced) = expected {
                        let until = std::time::Instant::now() + Duration::from_secs(3);
                        let mut peer = loop {
                            match proxy.accept() {
                                Ok((peer, _)) => break peer,
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        && std::time::Instant::now() < until =>
                                {
                                    std::thread::sleep(Duration::from_millis(2))
                                }
                                Err(e) => panic!("missing upstream connection: {e}"),
                            }
                        };
                        peer.set_nonblocking(false).unwrap();
                        peer.set_read_timeout(timeout).unwrap();
                        peer.read_exact(&mut [0; 3]).unwrap();
                        peer.write_all(&[5, 0]).unwrap();
                        let wanted = if replaced {
                            b"\x05\x01\x00\x03\x0cedge.example\x20\xfb".as_slice()
                        } else {
                            &request
                        };
                        let mut actual = vec![0; wanted.len()];
                        peer.read_exact(&mut actual).unwrap();
                        assert_eq!(actual, wanted);
                        peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                        actual.resize(records.len(), 0);
                        peer.read_exact(&mut actual).unwrap();
                        assert_eq!(actual, records);
                    } else {
                        match client.read(&mut [0; 1]) {
                            Ok(0) => (),
                            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
                            result => panic!("denied tunnel did not close: {result:?}"),
                        }
                        assert_eq!(
                            proxy.accept().unwrap_err().kind(),
                            std::io::ErrorKind::WouldBlock
                        );
                    }
                    drop(client);
                });
            }
        }
    }

    #[test]
    fn reject_drop_withholds_http_connect_and_socks_responses() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let yaml = "rules: ['DOMAIN,silent.example,REJECT-DROP', 'MATCH,DIRECT']";
        let config = Arc::new(RwLock::new(Config::import_yaml(yaml).unwrap().config));
        let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
        let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
        let auth = Arc::new(ProxyAccess::default());
        let handler = Arc::new(HttpProxyHandler::new(
            "mixed".into(),
            router.clone(),
            outbounds.clone(),
            auth.clone(),
            address.port(),
        ));
        for request in [
            &b"GET http://silent.example/ad HTTP/1.1\r\nHost: silent.example\r\n\r\n"[..],
            b"CONNECT silent.example:443 HTTP/1.1\r\nHost: silent.example:443\r\n\r\n",
            b"\x05\x01\x00\x05\x01\x00\x03\x0esilent.example\x00\x50",
        ] {
            let mut client = TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            let accepted = Accepted::for_test(listener.accept().unwrap().0);
            std::thread::scope(|scope| {
                let serving = scope.spawn(|| {
                    dispatch(
                        accepted,
                        &router,
                        &outbounds,
                        &auth,
                        &handler,
                        &Arc::new(proxy_server_config()),
                    )
                });
                client.write_all(request).unwrap();
                if request[0] == 5 {
                    let mut auth_response = [0; 2];
                    client.read_exact(&mut auth_response).unwrap();
                    assert_eq!(auth_response, [5, 0]);
                }
                let read = client.read(&mut [0; 1]);
                drop(client);
                assert!(
                    matches!(read, Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock))
                );
                let _ = serving.join().unwrap();
            });
        }
        assert_eq!(router.rule_hits(), [3, 0]);
    }

    #[test]
    fn tinygif_rejections_answer_plain_http_and_both_tunnel_types() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let base = Config::import_yaml("rules: ['MATCH,REJECT']").unwrap();
        let module = r#"[Rule]
URL-REGEX,"^http:\/\/inner\.example\/banner$",REJECT-TINYGIF,extended-matching"#;
        let (edits, _) =
            crate::engine::ProfileEdits::parse_module(module, &Default::default()).unwrap();
        let (copy, _) = edits.apply(base).unwrap();
        let config = Arc::new(RwLock::new(copy.config));
        let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
        let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
        let auth = Arc::new(ProxyAccess::default());
        let handler = Arc::new(HttpProxyHandler::new(
            "mixed".into(),
            router.clone(),
            outbounds.clone(),
            auth.clone(),
            address.port(),
        ));
        for tunnel in ["http", "connect", "socks"] {
            for method in ["GET", "HEAD"] {
                let mut client = TcpStream::connect(address).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let accepted = Accepted::for_test(listener.accept().unwrap().0);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        dispatch(
                            accepted,
                            &router,
                            &outbounds,
                            &auth,
                            &handler,
                            &Arc::new(proxy_server_config()),
                        )
                        .unwrap()
                    });
                    if tunnel == "socks" {
                        client
                            .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x0bsvc.example\x00\x50")
                            .unwrap();
                        let mut ack = [0; 12];
                        client.read_exact(&mut ack).unwrap();
                        assert_eq!(&ack[..4], &[5, 0, 5, 0]);
                    } else if tunnel == "connect" {
                        client
                            .write_all(
                                b"CONNECT svc.example:80 HTTP/1.1\r\nHost: svc.example:80\r\n\r\n",
                            )
                            .unwrap();
                        let mut ack = [0; 19];
                        client.read_exact(&mut ack).unwrap();
                        assert_eq!(&ack, b"HTTP/1.1 200 OK\r\n\r\n");
                    }
                    let origin = if tunnel == "http" {
                        "http://inner.example"
                    } else {
                        ""
                    };
                    write!(client,"{method} {origin}/banner HTTP/1.1\r\nHost: inner.example\r\nConnection: close\r\n\r\n").unwrap();
                    let mut reply = Vec::new();
                    client.read_to_end(&mut reply).unwrap();
                    let split = reply.windows(4).position(|p| p == b"\r\n\r\n").unwrap() + 4;
                    let head = String::from_utf8_lossy(&reply[..split]).to_ascii_lowercase();
                    assert!(
                        head.starts_with("http/1.1 200")
                            && head.contains("content-type: image/gif"),
                        "{tunnel} {method} {head}"
                    );
                    let gif = crate::engine::http_module::TINY_GIF;
                    assert_eq!(
                        &reply[split..],
                        if method == "HEAD" { &[][..] } else { gif }
                    );
                });
            }
        }
        assert_eq!(router.rule_hits(), [6, 0]);
    }

    #[test]
    fn domain_tunnels_route_on_inner_http_and_keep_original_destination() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = frontend.local_addr().unwrap();
        let yaml = format!(
            "proxies: [{{name: via, type: socks5, server: 127.0.0.1, port: {}}}]
rules:
  - DOMAIN,inner.example,REJECT
  - URL-REGEX,.*,REJECT
  - AND,((DOMAIN,svc.example),(DOMAIN,inner.example,extended-matching),(PROTOCOL,HTTP),(URL-REGEX,^http://inner[.]example/item$,extended-matching)),via
  - MATCH,REJECT",
            proxy.local_addr().unwrap().port()
        );
        let config = Arc::new(RwLock::new(Config::import_yaml(&yaml).unwrap().config));
        let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
        let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
        let auth = Arc::new(ProxyAccess::default());
        let handler = Arc::new(HttpProxyHandler::new(
            "mixed".into(),
            router.clone(),
            outbounds.clone(),
            auth.clone(),
            address.port(),
        ));
        let timeout = Some(Duration::from_secs(5));
        let request = b"\x05\x01\x00\x03\x0bsvc.example\x00\x50";
        let payload = b"GET /item HTTP/1.1\r\nHost: inner.example\r\n\r\n";
        for connect in [false, true] {
            let mut client = TcpStream::connect(address).unwrap();
            client.set_read_timeout(timeout).unwrap();
            let accepted = Accepted::for_test(frontend.accept().unwrap().0);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    dispatch(
                        accepted,
                        &router,
                        &outbounds,
                        &auth,
                        &handler,
                        &Arc::new(proxy_server_config()),
                    )
                    .unwrap();
                });
                scope.spawn(|| {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match proxy.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    && std::time::Instant::now() < deadline =>
                            {
                                std::thread::sleep(Duration::from_millis(5))
                            }
                            Err(e) => panic!("expected a SOCKS5 dial for the original host: {e}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(timeout).unwrap();
                    let mut greeting = [0; 3];
                    stream.read_exact(&mut greeting).unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    stream.write_all(&[5, 0]).unwrap();
                    let mut actual = vec![0; request.len()];
                    stream.read_exact(&mut actual).unwrap();
                    assert_eq!(actual.as_slice(), request);
                    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    actual.resize(payload.len(), 0);
                    stream.read_exact(&mut actual).unwrap();
                    assert_eq!(actual.as_slice(), payload);
                    stream.write_all(b"origin").unwrap();
                });
                if connect {
                    let head = b"CONNECT svc.example:80 HTTP/1.1\r\nHost: svc.example:80\r\n\r\n";
                    client
                        .write_all(&[head.as_slice(), payload].concat())
                        .unwrap();
                    let mut reply = [0; 19];
                    client.read_exact(&mut reply).unwrap();
                    assert_eq!(&reply, b"HTTP/1.1 200 OK\r\n\r\n");
                } else {
                    client.write_all(&[5, 1, 0]).unwrap();
                    let mut method = [0; 2];
                    client.read_exact(&mut method).unwrap();
                    assert_eq!(method, [5, 0]);
                    client.write_all(request).unwrap();
                    let mut reply = [0; 10];
                    client.read_exact(&mut reply).unwrap();
                    assert_eq!(&reply[..2], &[5, 0]);
                    client.write_all(payload).unwrap();
                }
                let mut reply = [0; 6];
                client.read_exact(&mut reply).unwrap();
                assert_eq!(&reply, b"origin");
                drop(client);
            });
        }
        assert_eq!(router.rule_hits(), [0, 0, 2, 0]);
    }
}
