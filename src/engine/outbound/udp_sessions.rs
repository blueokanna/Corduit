//! Bounded UDP registration by client association and destination.

use super::{TargetAddr, UdpReplySink};
use crate::engine::error::{Error, Result};
use courierust::courierust_net::outbound::generation;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 1024;

/// UDP connect only chooses a local route. For a native SS/SSR endpoint,
/// prefer a recent TCP winner if this lookup still authorizes the address.
/// Keep no extra allocation for IP literals, UDP-only or unused outbounds.
#[derive(Default)]
pub(super) struct ServerPreference(parking_lot::Mutex<Option<Box<RecentPeer>>>);

struct RecentPeer {
    address: SocketAddr,
    network: u64,
    at: Instant,
}

impl ServerPreference {
    pub(super) fn connected(&self, address: SocketAddr, network: u64) {
        if generation() != network {
            return;
        }
        let peer = RecentPeer {
            address,
            network,
            at: Instant::now(),
        };
        let mut recent = self.0.lock();
        if let Some(slot) = recent.as_deref_mut() {
            *slot = peer;
        } else {
            *recent = Some(Box::new(peer));
        }
    }

    pub(super) fn clear(&self) {
        self.0.lock().take();
    }

    fn order(&self, addresses: &mut [SocketAddr], network: u64, now: Instant) {
        if addresses.len() > 1
            && let Some(peer) = self.0.lock().as_deref()
            && peer.network == network
            && now.saturating_duration_since(peer.at) < Duration::from_secs(60)
            && let Some(pos) = addresses.iter().position(|addr| addr == &peer.address)
        {
            addresses[..=pos].rotate_right(1);
        }
    }

    pub(super) fn open(
        &self,
        server: &str,
        port: u16,
        end: Instant,
        poll: Duration,
    ) -> Result<UdpSocket> {
        use crate::common::socket;
        use std::io::{Error as IoError, ErrorKind};
        let left = || {
            end.checked_duration_since(Instant::now())
                .filter(|t| !t.is_zero())
                .ok_or_else(|| IoError::from(ErrorKind::TimedOut))
        };
        let network = socket::transport::begin_dial();
        let mut addresses = socket::resolve_host(server, port, left()?)?;
        self.order(&mut addresses, network, Instant::now());
        let mut last = IoError::from(ErrorKind::NotFound);
        for peer in addresses {
            // Setup errors are safe to retry. The caller sends exactly once.
            let connect = || -> std::io::Result<_> {
                let socket = socket::udp_bind_for(([0; 4], 0).into(), poll, Some(peer.ip()))?;
                socket.set_write_timeout(Some(left()?))?;
                socket.connect(peer)?;
                Ok(socket)
            };
            match connect() {
                Ok(_) if generation() != network => {
                    return Err(Error::network("Network changed during UDP setup"));
                }
                Ok(socket) => return Ok(socket),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(e.into()),
                Err(e) => last = e,
            }
        }
        Err(Error::network_io("Cannot open proxy UDP socket", last))
    }
}

#[test]
fn udp_server_preference_is_scoped_to_dns_network_and_time() {
    let preference = ServerPreference::default();
    let v4 = "127.0.0.1:8080".parse().unwrap();
    let v6 = "[::1]:8080".parse().unwrap();
    let other = "[::1]:8081".parse().unwrap();
    let network = crate::common::socket::transport::begin_dial();
    preference.connected(v6, network);
    let order = |mut candidates: [SocketAddr; 2], net, age| {
        preference.order(
            &mut candidates,
            net,
            Instant::now() + Duration::from_secs(age),
        );
        candidates
    };
    assert_eq!(order([v4, v6], network, 0), [v6, v4]);
    assert_eq!(order([v4, other], network, 0), [v4, other]);
    assert_eq!(order([v4, v6], network.wrapping_add(1), 0), [v4, v6]);
    assert_eq!(order([v4, v6], network, 60), [v4, v6]);
    preference.clear();
    assert_eq!(order([v4, v6], network, 0), [v4, v6]);
}

/// Compare an encapsulated source to a single-destination association. Only
/// the relay sees the result of remote DNS. Do not repeat its lookup here.
pub(super) fn matches_source(target: &TargetAddr, source: &TargetAddr) -> bool {
    target.port() == source.port()
        && match (target, source) {
            (TargetAddr::Ip(a), TargetAddr::Ip(b)) => {
                a.ip().to_canonical() == b.ip().to_canonical()
            }
            (TargetAddr::Domain(a, _), TargetAddr::Domain(b, _)) => a.eq_ignore_ascii_case(b),
            (TargetAddr::Domain(..), TargetAddr::Ip(_)) => true,
            _ => false,
        }
}

pub(super) fn validate(target: &TargetAddr, size: usize) -> Result<()> {
    if size > target.udp_payload_limit() {
        return Err(Error::protocol("UDP datagram too large"));
    }
    if !target.valid_udp_destination() {
        return Err(Error::protocol("Invalid UDP destination"));
    }
    Ok(())
}

// Sockets opened before a TUN transition carry the previous route binding.
// A late reader must only unregister its own network's association.
type Association = (usize, u64);

pub(super) struct SessionSink {
    owner: std::sync::Weak<UdpReplySink>,
    pub(super) cancel: Option<crate::common::CancellationToken>,
    network: u64,
    lifetime: Option<Weak<()>>,
    idle_timeout: Duration,
}

impl SessionSink {
    #[cfg(any(test, feature = "quic", feature = "ip-tunnel"))]
    pub fn new(owner: &Arc<UdpReplySink>) -> Self {
        Self {
            owner: Arc::downgrade(owner),
            cancel: owner.cancel.clone(),
            // ShadowQUIC creates the recipient before dialing its first session.
            network: crate::common::socket::transport::begin_dial(),
            lifetime: None,
            idle_timeout: owner.tracker.udp_idle_timeout(),
        }
    }

    fn current(&self) -> bool {
        self.network == generation()
            && !self
                .cancel
                .as_ref()
                .is_some_and(crate::common::CancellationToken::is_cancelled)
            && self
                .lifetime
                .as_ref()
                .is_none_or(|owner| owner.strong_count() != 0)
    }

    pub fn active(&self) -> bool {
        self.current() && self.owner.strong_count() != 0
    }

    pub(super) fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn upgrade(&self) -> Option<Arc<UdpReplySink>> {
        if !self.current() {
            return None;
        }
        self.owner.upgrade()
    }
}

struct Table<T> {
    associations: HashMap<Association, HashMap<TargetAddr, Arc<T>>>,
    live: usize,
    lifetime: Option<Arc<()>>,
}

impl<T> Table<T> {
    fn lifetime(&mut self) -> Weak<()> {
        Arc::downgrade(self.lifetime.get_or_insert_with(|| Arc::new(())))
    }

    fn lookup(&self, id: Association, target: &TargetAddr) -> Result<Option<Arc<T>>> {
        if let Some(session) = self.associations.get(&id).and_then(|m| m.get(target)) {
            return Ok(Some(Arc::clone(session)));
        }
        if self.live >= MAX_SESSIONS {
            return Err(Error::network(format!(
                "UDP session limit reached ({MAX_SESSIONS})"
            )));
        }
        Ok(None)
    }
}

/// A single client and destination. The registry admits one reader and
/// releases its entry when that reader exits. Each submission sends once.
pub(super) trait UdpSession: Send + Sync + 'static {
    fn send(&self, data: &[u8]) -> Result<()>;
    fn read_replies(session: Arc<Self>);
}

pub(super) struct UdpSessions<T>(Arc<RwLock<Table<T>>>);

impl<T: UdpSession> UdpSessions<T> {
    pub fn submit(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
        data: &[u8],
        name: &'static str,
        open: impl FnOnce(SessionSink) -> Result<T>,
    ) -> Result<()> {
        validate(target, data.len())?;
        let session = self.get_or_open(sink, target, name, |sink| {
            Ok((open(sink)?, T::read_replies))
        })?;
        session.send(data)
    }
}

impl<T: Send + Sync + 'static> UdpSessions<T> {
    pub fn new() -> Self {
        Self(Arc::new(RwLock::new(Table {
            associations: HashMap::new(),
            live: 0,
            lifetime: None,
        })))
    }

    /// Invalidate previous readers and pending opens as one operation. A new
    /// submission may immediately reserve the same client and destination.
    pub(super) fn disconnect(&self) {
        let retired = {
            let mut table = self.0.write();
            table.lifetime = None;
            table.live = 0;
            std::mem::take(&mut table.associations)
        };
        drop(retired);
    }

    #[cfg(any(unix, windows))]
    pub(super) fn try_existing(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
    ) -> Option<Arc<T>> {
        let id = (Arc::as_ptr(sink) as usize, generation());
        // Concurrent readers must not divert each other's established flows
        // to the blocking setup queue. Publication still takes an exclusive lock.
        self.0
            .try_read()?
            .associations
            .get(&id)?
            .get(target)
            .cloned()
    }

    pub(super) fn lifetime(&self) -> Weak<()> {
        self.0.write().lifetime()
    }

    #[cfg(test)]
    pub(super) fn live(&self) -> usize {
        self.0.read().live
    }

    pub fn get_or_open<R>(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
        name: &'static str,
        open: impl FnOnce(SessionSink) -> Result<(T, R)>,
    ) -> Result<Arc<T>>
    where
        R: FnOnce(Arc<T>) + Send + 'static,
    {
        self.get_or_schedule(sink, target, open, |reader, read, register| {
            spawn_reader(name, reader, read, register)
        })
    }

    pub(super) fn get_or_schedule<R>(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
        open: impl FnOnce(SessionSink) -> Result<(T, R)>,
        schedule: impl FnOnce(Arc<T>, R, Register<T>) -> Result<()>,
    ) -> Result<Arc<T>> {
        let ensure_active = || -> Result<()> {
            if sink
                .cancel
                .as_ref()
                .is_some_and(crate::common::CancellationToken::is_cancelled)
            {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            Ok(())
        };
        ensure_active()?;
        let generation = crate::common::socket::transport::begin_dial();
        let id = (Arc::as_ptr(sink) as usize, generation);
        let lifetime = {
            let table = self.0.read();
            if let Some(session) = table.lookup(id, target)? {
                return Ok(session);
            }
            table.lifetime.as_ref().map(Arc::downgrade)
        }
        .unwrap_or_else(|| self.lifetime());
        // DNS and socket setup can block. Only publication and admission are
        // serialized, so concurrent first datagrams share a single reader.
        let (session, read) = open(SessionSink {
            idle_timeout: sink.tracker.udp_idle_timeout(),
            owner: Arc::downgrade(sink),
            cancel: sink.cancel.clone(),
            network: generation,
            lifetime: Some(lifetime.clone()),
        })?;
        let mut table = self.0.write();
        ensure_active()?;
        if lifetime.strong_count() == 0 {
            return Err(Error::network("UDP outbound disconnected during setup"));
        }
        if generation != courierust::courierust_net::outbound::generation() {
            return Err(Error::network("Network changed during UDP setup"));
        }
        if let Some(session) = table.lookup(id, target)? {
            return Ok(session);
        }
        let session = Arc::new(session);
        let reader = Arc::clone(&session);
        let sessions = Arc::downgrade(&self.0);
        let key = target.clone();
        let owner = Arc::downgrade(sink);
        // Construct the guard only once admission succeeds. On failure its
        // destructor would try to acquire the table lock held here.
        schedule(
            reader,
            read,
            Box::new(move || Registration {
                sessions,
                lifetime,
                owner,
                generation,
                target: key,
            }),
        )?;
        table
            .associations
            .entry(id)
            .or_default()
            .insert(target.clone(), Arc::clone(&session));
        table.live += 1;
        Ok(session)
    }
}

pub(super) type Register<T> = Box<dyn FnOnce() -> Registration<T> + Send>;

pub(super) fn spawn_reader<T: Send + Sync + 'static>(
    name: &'static str,
    session: Arc<T>,
    read: impl FnOnce(Arc<T>) + Send + 'static,
    register: Register<T>,
) -> Result<()> {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(crate::common::stream::RELAY_THREAD_STACK)
        .spawn(move || {
            let _registration = register();
            read(session);
        })
        .map_err(|e| Error::network(format!("Failed to spawn {name}: {e}")))?;
    Ok(())
}

pub(super) struct Registration<T> {
    sessions: Weak<RwLock<Table<T>>>,
    lifetime: Weak<()>,
    owner: std::sync::Weak<UdpReplySink>,
    generation: u64,
    target: TargetAddr,
}

impl<T> Drop for Registration<T> {
    fn drop(&mut self) {
        let id = (self.owner.as_ptr() as usize, self.generation);
        let Some(sessions) = self.sessions.upgrade() else {
            return;
        };
        let mut table = sessions.write();
        // An older reader can outlive a reconnect on the same network.
        if self.lifetime.strong_count() == 0 {
            return;
        }
        if let Some(entries) = table.associations.get_mut(&id)
            && let Some(retired) = entries.remove(&self.target)
        {
            if entries.is_empty() {
                table.associations.remove(&id);
            }
            table.live -= 1;
            drop(table);
            drop(retired);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::CancellationToken;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    #[test]
    fn source_checks_preserve_remote_dns_and_mapped_ipv4_limits() {
        let ip = |s: &str| TargetAddr::Ip(s.parse().unwrap());
        let v4 = ip("192.0.2.1:53");
        let mapped = ip("[::ffff:192.0.2.1]:53");
        let v6 = ip("[2001:db8::1]:53");
        let domain = TargetAddr::Domain("DNS.Example".into(), 53);
        for target in [&v4, &mapped, &v6] {
            assert!(matches_source(&domain, target));
            assert!(!matches_source(target, &domain));
            let max = if target == &v6 { 65_527 } else { 65_507 };
            assert!(validate(target, max).is_ok());
            assert!(validate(target, max + 1).is_err());
        }
        assert!(matches_source(&v4, &mapped));
        assert!(!matches_source(&v4, &ip("192.0.2.2:53")));
        assert!(!matches_source(&domain, &ip("192.0.2.1:54")));
        assert!(matches_source(
            &domain,
            &TargetAddr::Domain("dns.example".into(), 53)
        ));
        assert!(!matches_source(
            &domain,
            &TargetAddr::Domain("dot.example".into(), 53)
        ));
        assert!(validate(&ip("[::1]:0"), 0).is_err());
        assert!(validate(&TargetAddr::Domain("bad\0host".into(), 53), 1).is_err());
    }

    #[test]
    fn retired_network_cannot_deliver_late_replies_to_a_live_client() {
        let sink = UdpReplySink::new(|_, _| {});
        let mut session = SessionSink::new(&sink);
        session.network = generation().wrapping_sub(1);
        assert!(!session.active());
        assert!(session.upgrade().is_none());
    }

    #[test]
    fn old_network_reader_cannot_remove_a_replacement_association() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("[::1]:443".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let id = Arc::as_ptr(&sink) as usize;
        let old = Registration {
            sessions: Arc::downgrade(&sessions.0),
            lifetime: sessions.lifetime(),
            owner: Arc::downgrade(&sink),
            generation: 1,
            target: target.clone(),
        };
        for generation in [1, 2] {
            let mut table = sessions.0.write();
            table.associations.insert(
                (id, generation),
                [(target.clone(), Arc::new(generation))].into(),
            );
            table.live += 1;
        }
        drop(old);
        let table = sessions.0.read();
        assert!(table.lookup((id, 1), &target).unwrap().is_none());
        assert_eq!(*table.lookup((id, 2), &target).unwrap().unwrap(), 2);
        assert_eq!(table.live, 1);
    }

    #[test]
    fn reconnect_invalidates_late_replies_without_removing_the_new_mapping() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let register = || {
            let mut guard = None;
            let reply = sessions
                .get_or_schedule(
                    &sink,
                    &target,
                    |reply| Ok((reply, ())),
                    |_, _, register| {
                        guard = Some(register());
                        Ok(())
                    },
                )
                .unwrap();
            (reply, guard.unwrap())
        };
        let (old, old_guard) = register();
        assert!(old.active());
        sessions.disconnect();
        assert_eq!(sessions.live(), 0);
        let (new, new_guard) = register();
        assert!(old.upgrade().is_none());
        assert!(!old.active());
        drop(old_guard);
        assert_eq!(sessions.live(), 1);
        assert!(new.upgrade().is_some());
        drop(sessions);
        assert!(new.upgrade().is_none());
        drop(new_guard);
    }

    #[test]
    fn disconnect_during_open_prevents_registration() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let result = sessions.get_or_schedule(
            &sink,
            &target,
            |reply| {
                sessions.disconnect();
                assert!(!reply.active());
                Ok(((), ()))
            },
            |_, _, _| panic!("retired association scheduled"),
        );
        assert!(result.is_err());
        assert_eq!(sessions.live(), 0);
    }

    #[test]
    fn failed_admission_does_not_publish_or_charge_a_session() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("[::1]:443".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let result = sessions.get_or_schedule(
            &sink,
            &target,
            |_| Ok(((), ())),
            |_, _, _| Err(Error::network("worker unavailable")),
        );
        assert!(result.is_err());
        assert_eq!(sessions.live(), 0);
        assert!(sessions.0.read().associations.is_empty());
    }

    #[test]
    fn concurrent_opens_share_one_reader_only_within_the_same_association() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("127.0.0.1:443".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let start = Barrier::new(4);
        let done = CancellationToken::new();
        let open = |_: SessionSink| {
            let stop = done.clone();
            Ok(((), move |_: Arc<()>| {
                stop.wait(Duration::from_secs(5));
            }))
        };
        let first = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        sessions
                            .get_or_open(&sink, &target, "udp-test", |reply| {
                                start.wait();
                                open(reply)
                            })
                            .unwrap()
                    })
                })
                .collect();
            let opened: Vec<_> = handles.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(opened.iter().all(|item| Arc::ptr_eq(item, &opened[0])));
            Arc::clone(&opened[0])
        });
        let other = UdpReplySink::new(|_, _| {});
        let second = sessions
            .get_or_open(&other, &target, "udp-test", open)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        #[cfg(any(unix, windows))]
        {
            let reader = sessions.0.read();
            assert!(Arc::ptr_eq(
                &first,
                &sessions.try_existing(&sink, &target).unwrap()
            ));
            drop(reader);
            let _writer = sessions.0.write();
            assert!(sessions.try_existing(&sink, &target).is_none());
        }
        assert_eq!(sessions.0.read().live, 2);
        done.cancel();
        let started = Instant::now();
        while sessions.0.read().live > 0 && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(sessions.0.read().associations.is_empty());
    }
}
