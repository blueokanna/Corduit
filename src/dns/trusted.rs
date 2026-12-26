//! DNS captured before TUN route installation. Each network owns its RecurseX
//! cache and upstream selector. An empty capture blocks system resolution until
//! teardown, including during bootstrap of a hostname-based profile upstream.

use super::engine_resolver::{
    AddressAnswer, EngineDnsSettings, EngineResolver, NegativeDnsAnswer, negative_dns_answer,
};
use parking_lot::RwLock;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

const MAX_SERVERS: usize = 8;

struct Network {
    servers: Vec<SocketAddr>,
    resolver: Option<EngineResolver>,
    unscoped: Option<EngineResolver>,
}

static NETWORK: RwLock<Option<Arc<Network>>> = RwLock::new(None);

/// Install a physical DNS snapshot, or disarm when the list is empty.
pub fn set_servers(servers: Vec<SocketAddr>) {
    if servers.is_empty() {
        clear();
    } else {
        capture(servers);
    }
}

pub(crate) fn capture(servers: Vec<SocketAddr>) {
    crate::common::socket::register_physical_dns(|| is_active().then_some(resolve_any));
    let mut unique = Vec::new();
    for server in servers {
        if server.port() != 0
            && !server.ip().is_unspecified()
            && !server.ip().is_multicast()
            && !unique.contains(&server)
        {
            unique.push(server);
            if unique.len() == MAX_SERVERS {
                break;
            }
        }
    }
    // RecurseX endpoints carry an IP and port. A scoped Windows link-local
    // endpoint is usable only through its matching IPV6_UNICAST_IF pin.
    let build = |include_scoped: bool| {
        let nameservers = unique
            .iter()
            .filter(|s| include_scoped || !scoped(s))
            .map(|s| SocketAddr::new(s.ip(), s.port()).to_string())
            .collect();
        EngineResolver::from_settings(EngineDnsSettings {
            nameservers,
            cache_size: 1024,
            ..Default::default()
        })
    };
    let resolver = build(true);
    let unscoped = if unique.iter().any(scoped) {
        build(false)
    } else {
        None
    };
    let network = Arc::new(Network {
        servers: unique,
        resolver,
        unscoped,
    });
    let previous = NETWORK.write().replace(network);
    drop(previous);
}

#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
fn physical_servers(text: &str, darwin: bool, available: [bool; 2]) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in text.lines().map(str::trim) {
        let address = if darwin {
            // The scoped section can repeat the same servers on other links.
            if line.starts_with("DNS configuration (for scoped queries)")
                || (line.starts_with("resolver #") && line != "resolver #1")
            {
                break;
            }
            if !line.starts_with("nameserver[") {
                continue;
            }
            let Some((_, address)) = line.split_once(':') else {
                continue;
            };
            address.trim()
        } else {
            let mut fields = line.split_ascii_whitespace();
            if fields.next() != Some("nameserver") {
                continue;
            }
            let Some(address) = fields.next() else {
                continue;
            };
            address
        };
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        let ip = ip.to_canonical();
        if !available[usize::from(ip.is_ipv6())]
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        {
            continue;
        }
        servers.push(SocketAddr::new(ip, 53));
    }
    servers
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(crate) fn capture_desktop(available: [bool; 2]) {
    #[cfg(target_os = "linux")]
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    #[cfg(target_os = "macos")]
    let text = std::process::Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_default();
    let servers = physical_servers(&text, cfg!(target_os = "macos"), available);
    if servers.is_empty() {
        tracing::warn!(
            "No independent desktop DNS endpoint. TUN hostname resolution needs a profile with literal DNS or default-nameserver"
        );
    }
    capture(servers);
}

/// Release the snapshot after removing the capture routes.
pub fn clear() {
    let previous = NETWORK.write().take();
    drop(previous);
}

/// Active even with no reachable physical server, to prevent DNS recursion.
pub fn is_active() -> bool {
    NETWORK.read().is_some()
}

pub fn servers() -> Vec<SocketAddr> {
    NETWORK
        .read()
        .as_ref()
        .map(|n| n.servers.clone())
        .unwrap_or_default()
}

fn scoped(server: &SocketAddr) -> bool {
    matches!(server, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.ip().is_unicast_link_local())
}

pub(super) fn reachable_scope(server: &SocketAddr) -> bool {
    #[cfg(windows)]
    if let SocketAddr::V6(address) = server
        && address.scope_id() != 0
    {
        return crate::common::socket::outbound_interface_index(true) == Some(address.scope_id());
    }
    !scoped(server)
}

fn with_resolver<T>(lookup: impl FnOnce(&EngineResolver) -> io::Result<T>) -> io::Result<T> {
    let network = NETWORK
        .read()
        .clone()
        .ok_or_else(|| io::Error::other("no physical DNS snapshot"))?;
    let selected = if network.servers.iter().all(reachable_scope) {
        &network.resolver
    } else {
        &network.unscoped
    };
    let resolver = selected.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "TUN requires a physical DNS server or a profile with IP-based DNS bootstrap",
        )
    })?;
    let result = lookup(resolver);
    if !NETWORK
        .read()
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, &network))
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "physical DNS changed during lookup",
        ));
    }
    result
}

pub(crate) fn query(domain: &str, want_v6: bool) -> io::Result<AddressAnswer> {
    with_resolver(|resolver| resolver.address_answer(domain, want_v6))
}

/// Preserve the public empty-list result for a name without this RR type.
pub fn resolve(domain: &str, want_v6: bool) -> io::Result<Vec<IpAddr>> {
    match query(domain, want_v6).map(|answer| answer.addresses) {
        Err(error) if negative_dns_answer(&error) == Some(NegativeDnsAnswer::NoData) => {
            Ok(Vec::new())
        }
        result => result,
    }
}

/// Ask for A and AAAA concurrently within one network generation.
pub fn resolve_any(domain: &str) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = domain.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    with_resolver(|resolver| {
        resolver
            .resolve(domain, 0)
            .map(|addresses| addresses.into_iter().map(|addr| addr.ip()).collect())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::engine_resolver::testing::spawn_udp_server;
    use recurse_x::{Message, Name, RData, RrClass, RrType};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    /// The module's state is process-wide, so the tests that move it take
    /// turns instead of racing each other's `set_servers`/`clear`.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn exclusive() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Arms the fallback for one test and disarms it on drop, so a panicking
    /// assertion cannot leak the global state into the next test.
    struct Armed;

    impl Armed {
        fn new(servers: Vec<SocketAddr>) -> Self {
            set_servers(servers);
            Self
        }
    }

    impl Drop for Armed {
        fn drop(&mut self) {
            clear();
        }
    }

    #[test]
    fn desktop_dns_excludes_local_stubs_missing_families_and_supplemental_resolvers() {
        let linux =
            "nameserver 127.0.0.53\nnameserver 192.0.2.1 # physical\nnameserver 2001:db8::53";
        assert_eq!(
            physical_servers(linux, false, [false, true]),
            ["[2001:db8::53]:53".parse::<SocketAddr>().unwrap()]
        );
        let mac = "resolver #1\n nameserver[0] : 192.0.2.1\n nameserver[1] : fe80::1%en0\nresolver #2\n nameserver[0] : 192.0.2.2";
        assert_eq!(
            physical_servers(mac, true, [true, true]),
            [SocketAddr::from(([192, 0, 2, 1], 53))]
        );
    }

    #[test]
    fn arming_dedupes_and_caps_the_server_list() {
        let _exclusive = exclusive();
        let mut pinned = Vec::new();
        for index in 0..12u16 {
            pinned.push(SocketAddr::from(([127, 0, 0, 1], 5300 + index)));
        }
        pinned.push(SocketAddr::from(([127, 0, 0, 1], 5300)));
        set_servers(pinned);
        let armed = servers();
        assert_eq!(armed.len(), MAX_SERVERS);
        assert_eq!(armed[0], SocketAddr::from(([127, 0, 0, 1], 5300)));
        clear();
        assert!(!is_active());
        assert!(resolve("example.test", false).is_err());
    }

    #[test]
    fn a_query_round_trips_through_an_armed_server() {
        let _exclusive = exclusive();
        let wanted = Name::from_ascii("example.test").expect("a query name");
        let (port, _thread) =
            spawn_udp_server(move |name| (name == &wanted).then(|| Ipv4Addr::new(203, 0, 113, 7)));
        let _armed = Armed::new(vec![SocketAddr::from(([127, 0, 0, 1], port))]);

        let found = resolve("example.test", false).expect("the armed server answers");
        assert_eq!(found, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);

        // The second call is answered from the cache, which must agree.
        let again = resolve("example.test", false).expect("cached answer");
        assert_eq!(again, found);
    }

    /// A loopback server that answers with whatever the closure builds from
    /// the query — the tool for proving that replies which do not belong to
    /// the question are thrown away rather than trusted.
    fn spawn_responder(respond: impl Fn(&Message) -> Option<Message> + Send + 'static) -> u16 {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a loopback socket");
        let port = server.local_addr().expect("bound address").port();
        serve_udp(server, respond);
        port
    }

    fn serve_udp(
        server: std::net::UdpSocket,
        respond: impl Fn(&Message) -> Option<Message> + Send + 'static,
    ) {
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("a read timeout, so the thread cannot outlive the test forever");
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, peer)) = server.recv_from(&mut buf) {
                let Ok(query) = Message::parse(&buf[..len]) else {
                    continue;
                };
                if let Some(response) = respond(&query)
                    && let Ok(bytes) = response.to_bytes()
                {
                    let _ = server.send_to(&bytes, peer);
                }
            }
        });
    }

    // A port selected for one transport may already be reserved for the other.
    // Acquire both sockets before starting any worker or arming the resolver.
    fn loopback_pair() -> (std::net::TcpListener, std::net::UdpSocket) {
        for attempt in 1..=16 {
            let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            match std::net::UdpSocket::bind(tcp.local_addr().unwrap()) {
                Ok(udp) => return (tcp, udp),
                Err(err)
                    if attempt < 16
                        && matches!(
                            err.kind(),
                            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                        ) =>
                {
                    continue;
                }
                Err(err) => panic!("cannot reserve a shared DNS port: {err}"),
            }
        }
        unreachable!()
    }

    fn poisoned_answer() -> recurse_x::Record {
        recurse_x::Record {
            name: Name::from_ascii("example.test").expect("a record name"),
            rr_type: RrType::A,
            class: RrClass::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(203, 0, 113, 9)),
        }
    }

    /// A raced or injected reply with the wrong transaction id is discarded,
    /// addresses and all — accepting it is exactly what the random id exists
    /// to prevent.
    #[test]
    fn a_reply_with_the_wrong_transaction_id_is_discarded() {
        let _exclusive = exclusive();
        let port = spawn_responder(|query| {
            let mut response = Message::new(query.id.wrapping_add(1));
            response.flags.qr = true;
            response.questions.clone_from(&query.questions);
            response.answers.push(poisoned_answer());
            Some(response)
        });
        let _armed = Armed::new(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
        assert!(resolve("example.test", false).is_err());
    }

    /// A reply that does not echo the question is discarded even when it
    /// carries syntactically valid answers.
    #[test]
    fn a_reply_to_another_question_is_discarded() {
        let _exclusive = exclusive();
        let port = spawn_responder(|query| {
            let mut response = Message::new(query.id);
            response.flags.qr = true;
            response.questions.push(recurse_x::Question {
                qname: Name::from_ascii("evil.test").expect("a question name"),
                qtype: RrType::A,
                qclass: RrClass::IN,
            });
            response.answers.push(poisoned_answer());
            Some(response)
        });
        let _armed = Armed::new(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
        assert!(resolve("example.test", false).is_err());
    }

    #[test]
    fn missing_link_local_scope_does_not_disable_an_independent_server() {
        let _exclusive = exclusive();
        let (port, _) = spawn_udp_server(|_| Some(Ipv4Addr::new(192, 0, 2, 9)));
        let scoped = "[fe80::1]:53".parse().unwrap();
        let _armed = Armed::new(vec![scoped, ([127, 0, 0, 1], port).into()]);
        assert_eq!(
            resolve("example.test", false).unwrap(),
            [IpAddr::from([192, 0, 2, 9])]
        );
        capture(vec![scoped]);
        assert_eq!(
            resolve("example.test", false).unwrap_err().kind(),
            io::ErrorKind::NetworkUnreachable
        );
    }

    /// A truncated UDP response with no working TCP endpoint must fail.
    #[test]
    fn a_truncated_reply_is_discarded() {
        let _exclusive = exclusive();
        let port = spawn_responder(|query| {
            let mut response = Message::new(query.id);
            response.flags.qr = true;
            response.flags.tc = true;
            response.questions.clone_from(&query.questions);
            response.answers.push(poisoned_answer());
            Some(response)
        });
        let _armed = Armed::new(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
        assert!(resolve("example.test", false).is_err());
    }

    #[test]
    fn a_name_without_a_record_is_an_empty_answer_not_an_error() {
        let _exclusive = exclusive();
        let (port, _thread) = spawn_udp_server(|_| None);
        let _armed = Armed::new(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
        let found = resolve("nothing.test", false).expect("an empty answer is still an answer");
        assert!(found.is_empty());
    }

    #[test]
    fn no_ipv6_hosts_only_uses_only_a_on_the_physical_network() {
        let _exclusive = exclusive();
        let (tx, rx) = std::sync::mpsc::channel();
        let port = spawn_responder(move |query| {
            let question = query.question()?;
            tx.send(question.qtype).ok()?;
            let mut reply = Message::new(query.id);
            reply.flags.qr = true;
            reply.flags.ra = true;
            reply.questions.clone_from(&query.questions);
            let mut record = poisoned_answer();
            record.name = question.qname.clone();
            record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, 3));
            reply.answers.push(record);
            Some(reply)
        });
        let _armed = Armed::new(vec![([127, 0, 0, 1], port).into()]);
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            ipv6: false,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            engine.resolve("dial.test", 8043).unwrap(),
            [SocketAddr::from(([192, 0, 2, 3], 8043))]
        );
        assert_eq!(
            engine.resolve_ips("lookup.test", false).unwrap(),
            [IpAddr::from([192, 0, 2, 3])]
        );
        assert!(engine.resolve_ips("denied.test", true).is_err());
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [RrType::A, RrType::A]);
        capture(Vec::new());
        assert!(engine.resolve("unavailable.test", 443).is_err());
    }

    #[test]
    fn physical_dns_keeps_both_families_and_replaces_its_cache_on_network_change() {
        let _exclusive = exclusive();
        let port = spawn_responder(|query| {
            let mut reply = Message::new(query.id);
            reply.flags.qr = true;
            reply.flags.ra = true;
            reply.questions.clone_from(&query.questions);
            let mut unrelated = poisoned_answer();
            unrelated.name = Name::from_ascii("other.test").unwrap();
            reply.answers.push(unrelated);
            let mut record = poisoned_answer();
            if query.question()?.qtype == RrType::AAAA {
                record.rr_type = RrType::AAAA;
                record.rdata = RData::Aaaa("2001:db8::9".parse().unwrap());
            } else {
                record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, 7));
            }
            reply.answers.push(record);
            Some(reply)
        });
        let _armed = Armed::new(vec![([127, 0, 0, 1], port).into()]);
        let expected: Vec<IpAddr> =
            vec!["192.0.2.7".parse().unwrap(), "2001:db8::9".parse().unwrap()];
        assert_eq!(resolve_any("example.test").unwrap(), expected);
        let (port, _) = spawn_udp_server(|_| Some(Ipv4Addr::new(192, 0, 2, 8)));
        capture(vec![([127, 0, 0, 1], port).into()]);
        assert_eq!(
            resolve_any("example.test").unwrap(),
            [IpAddr::from([192, 0, 2, 8])]
        );
        capture(Vec::new());
        assert!(crate::common::socket::resolve_system_ips("example.test").is_err());
    }

    #[test]
    fn truncated_udp_uses_the_same_tcp_endpoint() {
        use std::io::{Read, Write};
        let _exclusive = exclusive();
        let (server, udp) = loopback_pair();
        serve_udp(udp, |query| {
            let mut reply = Message::new(query.id);
            reply.flags.qr = true;
            reply.flags.tc = true;
            reply.questions.clone_from(&query.questions);
            Some(reply)
        });
        let _armed = Armed::new(vec![server.local_addr().unwrap()]);
        let worker = std::thread::spawn(|| resolve("example.test", false));
        server.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server.accept() {
                Ok((stream, _)) => break stream,
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(err) => panic!("missing TCP retry: {err}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut size = [0; 2];
        stream.read_exact(&mut size).unwrap();
        let mut packet = vec![0; u16::from_be_bytes(size) as usize];
        stream.read_exact(&mut packet).unwrap();
        let mut reply = Message::parse(&packet).unwrap();
        reply.flags.qr = true;
        reply.flags.ra = true;
        reply.answers.push(poisoned_answer());
        let packet = reply.to_bytes().unwrap();
        stream
            .write_all(&(packet.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&packet).unwrap();
        assert_eq!(
            worker.join().unwrap().unwrap(),
            [IpAddr::from([203, 0, 113, 9])]
        );
    }

    #[test]
    fn a_literal_needs_no_server() {
        let _exclusive = exclusive();
        clear();
        let found = resolve_any("198.51.100.9").expect("a literal resolves itself");
        assert_eq!(found, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);
    }
}
