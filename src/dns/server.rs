//! The client-facing DNS listener.
//!
//! `dns.enable` and `dns.listen` exist in every Corduit profile. Until this
//! module existed they were parsed, validated, plumbed through the RPC and FFI
//! layers — and then ignored, because nothing ever started a listener. A setting
//! that reads as if it works and does nothing is worse than one that is
//! rejected: the operator debugs the wrong layer.
//!
//! # What it answers
//!
//! Engine profiles use a managed listener. It validates each datagram or TCP
//! frame and applies one client quota across transports before choosing the
//! current network's resolver. Standalone fixed resolvers use [`recurse_x::Server`].
//!
//! # What it deliberately does not do
//!
//! - **Fake-IP.** A synthesized address is only useful to something that can map
//!   it back, and the only component here that can is the netstack's responder,
//!   which allocates from its own pool for TUN traffic. A listener that handed a
//!   client an address nothing can reverse would be strictly worse than one that
//!   answers with the real address. `enhanced-mode: fake-ip` therefore belongs
//!   to `netstack`, and the engine says so when a profile sets both.
//! - **Upstream AD trust.** With `dns.dnssec`, RecurseX authenticates the chain
//!   locally and handles client CD, DO and AD flags.
//! - **Public recursion.** Loopback clients are allowed by default. The engine's
//!   explicit allow-lan setting adds private and link-local client ranges;
//!   binding a wildcard address alone never opens recursion.

use std::net::SocketAddr;
use std::sync::Arc;

use recurse_x::{Resolver, Server, ServerConfig};
use tracing::info;

mod managed;
pub(crate) use managed::ManagedServer;

/// Cap on concurrent TCP queries a listener will serve.
///
/// A TCP query costs a thread for as long as its client keeps the connection
/// open, so this cap is a thread bound. RecurseX's default (1024) is sized for a
/// resolver serving a network; a listener is bound to one address that a local
/// client reaches, and 64 concurrent queries is already more than a stub
/// resolver generates. The idle timeout still reclaims a parked connection, so
/// this bounds the burst rather than the total.
const MAX_TCP_CONNECTIONS: usize = 64;

/// How many ephemeral ports the listener tries before giving up.
const EPHEMERAL_BIND_ATTEMPTS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindFirst {
    Udp,
    Tcp,
}

/// Windows can allocate consecutive UDP ports inside a busy or reserved TCP
/// range. On conflict, let the other transport pick the next ephemeral port.
/// Each attempt releases both sockets on error. Fixed ports never move.
fn bind_pair<T>(
    listen: SocketAddr,
    mut bind: impl FnMut(SocketAddr, BindFirst) -> std::io::Result<T>,
) -> std::io::Result<T> {
    use std::io::ErrorKind;
    let mut first = BindFirst::Udp;
    let mut remaining = if listen.port() == 0 {
        EPHEMERAL_BIND_ATTEMPTS
    } else {
        1
    };
    loop {
        match bind(listen, first) {
            Err(e)
                if remaining > 1
                    && matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) =>
            {
                remaining -= 1;
                first = match first {
                    BindFirst::Udp => BindFirst::Tcp,
                    BindFirst::Tcp => BindFirst::Udp,
                };
            }
            result => return result,
        }
    }
}

/// The listener's configuration for one attempt.
fn server_config(allow_lan: bool) -> ServerConfig {
    ServerConfig {
        allowed_clients: allowed_client_networks(allow_lan),
        max_tcp_connections: MAX_TCP_CONNECTIONS,
        ..ServerConfig::default()
    }
}

struct Listener {
    server: Option<Server>,
    maintenance: Option<std::thread::JoinHandle<()>>,
    shed: u64,
}

/// A running client-facing DNS listener.
pub struct DnsServer {
    listener: parking_lot::Mutex<Listener>,
    /// Actual addresses in UDP, TCP order, whichever picked the port.
    ///
    /// Recorded rather than assumed: a configured port of `0` is resolved by the
    /// binder, and keeping what it chose is what makes the listener testable
    /// without a fixed port.
    bound: Vec<SocketAddr>,
}

impl DnsServer {
    /// Bind and start.
    ///
    /// UDP **and** TCP, always. A truncated UDP answer is a client's only signal
    /// to retry over TCP (RFC 7766 §5), and a listener that speaks only UDP
    /// hands out truncation with nowhere to go — so there is no knob for it.
    pub fn start(resolver: Arc<Resolver>, listen: SocketAddr) -> std::io::Result<Self> {
        Self::start_with_lan_access(resolver, listen, false)
    }

    /// Run maintenance for a dedicated, fixed resolver until this listener
    /// stops. Use `start` for a resolver shared with other listeners.
    pub fn start_managed(
        resolver: Arc<Resolver>,
        listen: SocketAddr,
        allow_lan: bool,
    ) -> std::io::Result<Self> {
        let mut listener = Self::start_with_lan_access(resolver.clone(), listen, allow_lan)?;
        listener.listener.get_mut().maintenance = Some(resolver.spawn_maintenance());
        Ok(listener)
    }

    /// Start with the profile's explicit LAN permission. Public client ranges
    /// remain denied; a wildcard listen address is not an access policy.
    pub fn start_with_lan_access(
        resolver: Arc<Resolver>,
        listen: SocketAddr,
        allow_lan: bool,
    ) -> std::io::Result<Self> {
        bind_pair(listen, |listen, first| {
            let server = Server::with_config((*resolver).clone(), server_config(allow_lan));
            let pair = match first {
                BindFirst::Udp => server
                    .bind_udp(listen)
                    .and_then(|udp| server.bind_tcp(udp).map(|tcp| (udp, tcp))),
                BindFirst::Tcp => server
                    .bind_tcp(listen)
                    .and_then(|tcp| server.bind_udp(tcp).map(|udp| (udp, tcp))),
            };
            match pair {
                Ok((udp, tcp)) => {
                    let bound = vec![udp, tcp];
                    info!(
                        "DNS listener serving {} over UDP and TCP",
                        bound
                            .iter()
                            .map(SocketAddr::to_string)
                            .collect::<Vec<_>>()
                            .join(" / ")
                    );
                    Ok(Self {
                        listener: parking_lot::Mutex::new(Listener {
                            server: Some(server),
                            maintenance: None,
                            shed: 0,
                        }),
                        bound,
                    })
                }
                Err(error) => {
                    server.shutdown();
                    server.join();
                    Err(error)
                }
            }
        })
    }

    /// The UDP and TCP addresses the listener is bound to, in that order.
    pub fn bound(&self) -> &[SocketAddr] {
        &self.bound
    }

    /// Datagrams dropped because the handler pool was saturated.
    ///
    /// Non-zero means the listener is answering slower than it is being asked,
    /// which is the one number that separates "the client is broken" from "the
    /// listener is".
    pub fn shed(&self) -> u64 {
        let state = self.listener.lock();
        state.server.as_ref().map_or(state.shed, Server::udp_shed)
    }

    /// Stop and wait for every loop to exit.
    pub fn stop(&self) {
        let mut state = self.listener.lock();
        let Some(server) = state.server.take() else {
            return;
        };
        server.shutdown();
        server.join();
        state.shed = server.udp_shed();
        if let Some(handle) = state.maintenance.take() {
            server.resolver().shutdown();
            if handle.join().is_err() {
                tracing::warn!("DNS listener maintenance worker panicked during shutdown");
            }
        }
        drop(server);
        drop(state);
        info!("DNS listener stopped");
    }
}

impl Drop for DnsServer {
    /// A safety net for a listener dropped without [`DnsServer::stop`].
    ///
    /// It signals but does not join: a `Drop` that blocks needs a reason, and
    /// every loop notices the flag within 100 ms, so the threads end with or
    /// without the join. [`DnsServer::stop`] is what an orderly shutdown calls.
    fn drop(&mut self) {
        let state = self.listener.get_mut();
        if let Some(server) = &state.server {
            server.shutdown();
            if state.maintenance.is_some() {
                server.resolver().shutdown();
            }
        }
    }
}

impl std::fmt::Debug for DnsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsServer")
            .field("bound", &self.bound)
            .field("shed", &self.shed())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::engine_resolver::{EngineDnsSettings, client_resolver};
    use recurse_x::{Message, Name, RData, RrType};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::time::Duration;

    #[test]
    fn only_ephemeral_port_conflicts_retry_and_attempts_are_bounded() {
        use std::io::ErrorKind::{AddrInUse, InvalidInput, PermissionDenied};
        for (port, error, expected) in [
            (0, AddrInUse, EPHEMERAL_BIND_ATTEMPTS),
            (0, PermissionDenied, EPHEMERAL_BIND_ATTEMPTS),
            (0, InvalidInput, 1),
            (5353, AddrInUse, 1),
            (5353, PermissionDenied, 1),
        ] {
            let mut calls = 0;
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            let err = bind_pair::<()>(addr, |target, first| {
                assert_eq!(target, addr);
                assert_eq!(first, [BindFirst::Udp, BindFirst::Tcp][calls % 2]);
                calls += 1;
                Err(error.into())
            })
            .unwrap_err();
            assert_eq!(err.kind(), error);
            assert_eq!(calls, expected);
        }
    }

    /// A query for `name`, ready to put on the wire.
    fn query_for(name: &str) -> Vec<u8> {
        Message::query(
            0x4242,
            Name::from_ascii(name).expect("name"),
            RrType::A,
            true,
        )
        .to_bytes()
        .expect("encode")
    }

    fn ask_udp(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind a client socket");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        socket.send_to(query, addr).expect("send");
        let mut buf = vec![0u8; 4096];
        let (len, _) = socket.recv_from(&mut buf).expect("recv");
        buf.truncate(len);
        buf
    }

    fn ask_tcp(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .expect("length prefix");
        stream.write_all(query).expect("query");
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).expect("length prefix");
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).expect("body");
        buf
    }

    /// A listener built from `settings`, bound to an ephemeral port.
    fn listener(settings: EngineDnsSettings) -> DnsServer {
        let resolver = client_resolver(settings).expect("a resolver can be built");
        DnsServer::start(resolver, "127.0.0.1:0".parse().expect("loopback"))
            .expect("the listener binds a loopback port")
    }

    #[test]
    fn listener_only_stops_its_own_maintenance() {
        let resolver = client_resolver(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:53".to_owned()],
            ..Default::default()
        })
        .unwrap();
        let addr = "127.0.0.1:0".parse().unwrap();
        DnsServer::start(resolver.clone(), addr).unwrap().stop();
        assert!(!resolver.is_shutting_down());
        let server = DnsServer::start_managed(resolver.clone(), addr, false).unwrap();
        server.stop();
        server.stop();
        assert!(resolver.is_shutting_down());
    }

    #[test]
    fn managed_listener_starts_maintenance_after_binding_and_signals_on_drop() {
        let resolver = client_resolver(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:53".into()],
            ..Default::default()
        })
        .unwrap();
        let occupied = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(
            DnsServer::start_managed(resolver.clone(), occupied.local_addr().unwrap(), false)
                .is_err()
        );
        assert!(!resolver.is_shutting_down());
        let server =
            DnsServer::start_managed(resolver.clone(), "127.0.0.1:0".parse().unwrap(), false)
                .unwrap();
        drop(server);
        assert!(resolver.is_shutting_down());
    }

    /// The profile's `hosts` pin answers over both transports.
    ///
    /// The pin is what proves the answer came from the listener rather than from
    /// the network: the only configured upstream is a TEST-NET-1 address
    /// (RFC 5737), so a query that reached a server would time out instead.
    #[test]
    fn a_pinned_name_is_answered_over_udp_and_tcp() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "pinned.example".to_string(),
            "203.0.113.9".parse().expect("ip"),
        );
        let server = listener(EngineDnsSettings {
            nameservers: vec!["udp://192.0.2.53:53".to_string()],
            hosts,
            ..EngineDnsSettings::default()
        });

        assert_eq!(server.bound().len(), 2);
        assert_ne!(server.bound()[0].port(), 0);
        assert_eq!(server.bound()[0].port(), server.bound()[1].port());

        let query = query_for("pinned.example");
        for reply in [
            ask_udp(server.bound()[0], &query),
            ask_tcp(server.bound()[1], &query),
        ] {
            let reply = Message::parse(&reply).expect("a parsable reply");
            assert_eq!(reply.id, 0x4242, "the transaction id is echoed");
            assert!(reply.flags.qr, "a reply, not a query");
            assert_eq!(reply.answers.len(), 1, "exactly the pin");
            assert_eq!(
                reply.answers[0].rdata,
                RData::A("203.0.113.9".parse().expect("ip"))
            );
        }

        assert_eq!(server.shed(), 0, "nothing should have been dropped");
        server.stop();
    }

    #[test]
    fn localhost_pin_does_not_send_subdomains_upstream_or_merge_with_the_default() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        for (pattern, child) in [("localhost", 1), ("*.LOCALHOST.", 42)] {
            let server = listener(EngineDnsSettings {
                nameservers: vec![upstream.local_addr().unwrap().to_string()],
                hosts: HashMap::from([(pattern.into(), [127, 0, 0, 42].into())]),
                query_budget_ms: 300,
                ..Default::default()
            });
            for (host, last) in [("localhost", 42), ("app.localhost", child)] {
                let packet = ask_udp(server.bound()[0], &query_for(host));
                let reply = Message::parse(&packet).unwrap();
                assert_eq!(reply.answers.len(), 1, "{pattern} / {host}");
                assert_eq!(reply.answers[0].rdata, RData::A([127, 0, 0, last].into()));
            }
            server.stop();
        }
        assert_eq!(
            upstream.recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    /// `nameserver-policy` reaches a listener the same way it reaches the
    /// engine: the policy group answers, not the default group.
    #[test]
    fn a_policy_group_answers_a_listener() {
        let (port, handle) = crate::dns::engine_resolver::testing::spawn_udp_server(|_| {
            Some([203, 0, 113, 7].into())
        });

        let mut policy = HashMap::new();
        policy.insert(
            "exact.test, +.node.test".to_string(),
            vec![format!("udp://127.0.0.1:{port}")],
        );
        let server = listener(EngineDnsSettings {
            nameservers: vec!["udp://127.0.0.1:1".to_string()],
            policy,
            ..EngineDnsSettings::default()
        });

        for response in [
            ask_udp(server.bound()[0], &query_for("entry.node.test")),
            ask_tcp(server.bound()[1], &query_for("exact.test")),
        ] {
            let reply = Message::parse(&response).expect("a parsable reply");
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
        }

        server.stop();
        drop(handle);
    }

    /// A listener must not answer with an address nothing can reverse: fake-IP
    /// belongs to the netstack's responder, which owns the pool that maps a
    /// synthetic address back to a name.
    #[test]
    fn a_listener_never_synthesizes_a_fake_address() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "real.example".to_string(),
            "198.18.0.9".parse().expect("ip"),
        );
        let server = listener(EngineDnsSettings {
            nameservers: vec!["udp://192.0.2.53:53".to_string()],
            hosts,
            ..EngineDnsSettings::default()
        });

        let reply = Message::parse(&ask_udp(server.bound()[0], &query_for("real.example")))
            .expect("a parsable reply");
        assert_eq!(
            reply.answers[0].rdata,
            RData::A("198.18.0.9".parse().expect("ip"))
        );
        server.stop();
    }
}

fn allowed_client_networks(allow_lan: bool) -> Vec<recurse_x::cidr::IpCidr> {
    if !allow_lan {
        return Vec::new();
    }
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ]
    .into_iter()
    .filter_map(recurse_x::cidr::IpCidr::parse)
    .collect()
}

#[cfg(test)]
mod access_regressions {
    use super::*;
    #[test]
    fn lan_permission_never_enables_public_recursion() {
        assert!(allowed_client_networks(false).is_empty());
        let allowed = allowed_client_networks(true);
        for ip in ["192.168.1.2", "10.1.2.3", "fd00::2", "fe80::2"] {
            assert!(allowed.iter().any(|net| net.contains(ip.parse().unwrap())));
        }
        for ip in ["1.1.1.1", "2001:4860:4860::8888"] {
            assert!(!allowed.iter().any(|net| net.contains(ip.parse().unwrap())));
        }
    }
}
