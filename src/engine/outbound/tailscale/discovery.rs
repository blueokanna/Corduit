//! Socket adapter for private roster discovery. Direct path promotion needs a
//! matching ICE transaction. Roster changes always require local configuration.
#[cfg(test)]
#[path = "tests/discovery_tests.rs"]
mod tests;

use super::*;
use crate::engine::config::mesh_options::tailscale::PrivateMesh;
use crate::nat::{
    ice,
    stun::{self, Message, TransactionId},
};
use crate::protocol::tailscale::mesh::{
    self, Contact, Credentials, Directory, Kind, Lookup, Node, Signal, Upgrade,
};

struct Device {
    tx: Credentials,
    rx: Credentials,
    user: [u8; 33],
    pending: Option<(TransactionId, SocketAddr, Instant)>,
    retries: u8,
    seen: Option<Instant>,
    next: Instant,
    cursor: usize,
    sequence: u64,
    hint: Option<SocketAddr>,
    last_query: Option<Instant>,
    recent_checks: VecDeque<TransactionId>,
    next_check: Instant,
    next_hint: Instant,
    upgrade: Upgrade,
    // Last unanswered CONNECT only. Never install a discovery route as the
    // return path for WireGuard data or a published service.
    upgrade_region: i64,
}

struct Broadcast {
    source: Node,
    signal: Signal,
    contact: Contact,
    cursor: usize,
    expires: Instant,
}

pub(super) struct Discovery {
    devices: HashMap<Node, Device>,
    directory: Directory,
    stun: Vec<(SocketAddr, Option<TransactionId>)>,
    mapped: [Option<(SocketAddr, Instant)>; 2],
    order: Vec<Node>,
    // One outstanding transaction per device. Store a roster index rather
    // than another public key and discard the old ID at the next attempt.
    checks: HashMap<TransactionId, usize>,
    lookup: Option<Lookup>,
    target: usize,
    next_search: Instant,
    next_tick: Instant,
    next_probe: Instant,
    probe_cursor: usize,
    floods: VecDeque<Broadcast>,
    seen_floods: VecDeque<(Node, u64)>,
    next_stun: Instant,
    next_gossip: Instant,
    start: Instant,
    epoch: u64,
    round: usize,
    initial_gossip: bool,
}

fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

fn random_sequence() -> u64 {
    u64::from_be_bytes(crate::engine::random::bytes())
}

fn candidate(endpoint: SocketAddr) -> bool {
    let ip = endpoint.ip().to_canonical();
    usable_endpoint(&SocketAddr::new(ip, endpoint.port()))
        && !ip.is_loopback()
        && !matches!(ip,IpAddr::V4(v) if v.is_link_local())
        && !matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local())
}

// Preserve the sender's order, except when only one family has a fresh
// mapping at both ends. Third-party contacts cannot steer this exchange.
fn upgrade_targets(
    node: Node,
    contacts: &[Contact],
    mapped: &[Option<(SocketAddr, Instant)>; 2],
    ipv6: bool,
) -> Option<(SocketAddr, Option<SocketAddr>)> {
    let mut addresses = contacts.iter().filter_map(|c| {
        (c.node == node && (ipv6 || c.endpoint.is_ipv4()) && candidate(c.endpoint))
            .then_some(c.endpoint)
    });
    let first = addresses.next()?;
    let other = addresses.find(|a| a.is_ipv6() != first.is_ipv6());
    let fresh = |addr: SocketAddr| {
        mapped[usize::from(addr.is_ipv6())]
            .is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(45))
    };
    if let Some(second) = other
        && !fresh(first)
        && fresh(second)
    {
        return Some((second, Some(first)));
    }
    Some((first, other))
}

impl Discovery {
    /// Resolve once per network attachment, outside the packet loop. A missing
    /// public service must not prevent use of the configured peer endpoints.
    pub(super) fn cloudflare(&mut self, timeout: Duration) {
        use crate::common::socket::{DialContext, DnsRole};
        let result = DialContext::current()
            .for_role(DnsRole::ProxyServer)
            .resolve_host("stun.cloudflare.com", 3478, timeout);
        match result {
            Ok(addresses) => {
                for v6 in [false, true] {
                    if let Some(&addr) = addresses
                        .iter()
                        .find(|a| a.is_ipv6() == v6 && candidate(**a))
                        && !self.stun.iter().any(|(server, _)| *server == addr)
                    {
                        self.stun.push((addr, None));
                    }
                }
            }
            Err(e) => tracing::debug!(%e,"Cloudflare STUN unavailable"),
        }
    }

    pub(super) fn mapped_addresses(&self) -> Vec<String> {
        self.mapped
            .iter()
            .flatten()
            .filter(|(_, t)| t.elapsed() < Duration::from_secs(45))
            .map(|(address, _)| address.to_string())
            .collect()
    }

    pub(super) fn checked_age(&self, node: &Node) -> Option<u64> {
        self.devices
            .get(node)?
            .seen
            .map(|t| t.elapsed().as_millis() as u64)
    }

    pub(super) fn new(options: &PrivateMesh, private: &Node) -> Self {
        let local = key::public_from_private(private);
        let now = Instant::now();
        let mut devices = HashMap::with_capacity(options.map.peers.len());
        for peer in options.map.peers.values() {
            let secret = zeroize::Zeroizing::new(
                key::shared_secret(private, &peer.key).expect("validated mesh peer"),
            );
            devices.insert(
                peer.key,
                Device {
                    tx: Credentials::new(&secret, &local, &peer.key),
                    rx: Credentials::new(&secret, &peer.key, &local),
                    user: mesh::username(&local, &peer.key),
                    pending: None,
                    retries: 0,
                    seen: None,
                    next: now,
                    cursor: 0,
                    sequence: 0,
                    hint: None,
                    last_query: None,
                    recent_checks: VecDeque::new(),
                    next_check: now,
                    next_hint: now,
                    upgrade: Upgrade::default(),
                    upgrade_region: 0,
                },
            );
        }
        let mut order = devices.keys().copied().collect::<Vec<_>>();
        order.sort_unstable();
        Self {
            order,
            checks: HashMap::new(),
            devices,
            directory: Directory::new(local),
            stun: options.stun.iter().map(|s| (*s, None)).collect(),
            mapped: [None; 2],
            next_stun: now,
            next_gossip: now,
            start: now,
            epoch: timestamp(),
            round: 0,
            initial_gossip: true,
            lookup: None,
            target: 0,
            next_search: now,
            next_tick: now,
            next_probe: now,
            probe_cursor: 0,
            floods: VecDeque::new(),
            seen_floods: VecDeque::new(),
        }
    }

    fn send(
        &mut self,
        driver: &mut DataDriver,
        node: Node,
        signal: Signal,
        contacts: &[Contact],
        region: Option<i64>,
    ) {
        let Some(peer) = driver.peers.get(&node) else {
            return;
        };
        let via_derp = peer.use_derp && driver.derp.available();
        if region.is_none() && !via_derp && peer.direct.is_none() {
            return;
        }
        self.epoch = timestamp().max(self.epoch.saturating_add(1));
        let data = self.devices[&node].tx.seal(
            driver.keys.node_public,
            crate::engine::random::bytes(),
            self.epoch,
            signal,
            contacts,
        );
        if let Some(id) = region {
            driver.enqueue_in_region(id, &node, data, None);
        } else {
            driver.send_message(&node, via_derp, peer.direct, data);
        }
    }

    fn public_contacts(&self, local: Node) -> Vec<Contact> {
        self.mapped
            .iter()
            .flatten()
            .filter(|(_, at)| at.elapsed() < Duration::from_secs(45))
            .map(|&(endpoint, _)| Contact {
                node: local,
                endpoint,
            })
            .collect()
    }

    fn flood(&mut self, source: Node, signal: Signal, contact: Contact) {
        let key = (signal.target, signal.id);
        if self.floods.len() >= 16 || self.seen_floods.contains(&key) {
            return;
        }
        if self.seen_floods.len() == 128 {
            self.seen_floods.pop_front();
        }
        self.seen_floods.push_back(key);
        self.floods.push_back(Broadcast {
            source,
            signal,
            contact,
            cursor: 0,
            expires: Instant::now() + Duration::from_secs(3),
        });
    }

    fn propagate(&mut self, driver: &mut DataDriver, now: Instant) {
        // Spread startup changes across ticks. Each destination is visited once
        // per announcement and only a verified neighbour can forward another hop.
        for _ in 0..8 {
            let Some(event) = self.floods.front_mut() else {
                break;
            };
            if event.cursor >= self.order.len() || now >= event.expires {
                self.floods.pop_front();
                continue;
            }
            let node = self.order[event.cursor];
            event.cursor += 1;
            if node == event.source
                || node == event.contact.node
                || self.devices[&node].seen.is_none()
            {
                continue;
            }
            let (signal, contact) = (event.signal, event.contact);
            self.send(driver, node, signal, &[contact], None);
        }
    }

    fn search(&mut self, driver: &mut DataDriver, now: Instant) {
        if now < self.next_search {
            return;
        }
        self.next_search = now + Duration::from_millis(500);
        let elapsed = self.start.elapsed().as_millis() as u64;
        if self
            .lookup
            .as_ref()
            .is_some_and(|q| q.expired(elapsed) || self.devices[&q.target].seen.is_some())
        {
            self.lookup = None;
        }
        if self.lookup.is_none() {
            for _ in 0..self.order.len() {
                let target = self.order[self.target];
                self.target = (self.target + 1) % self.order.len();
                if self.devices[&target].seen.is_none() {
                    self.lookup = Some(Lookup::new(target, random_sequence(), elapsed));
                    break;
                }
            }
        }
        if let Some(q) = self.lookup.as_mut() {
            let signal = Signal::new(Kind::Find, q.target, q.id);
            for node in q.advance(&self.directory, elapsed) {
                self.send(driver, node, signal, &[], None);
            }
        }
    }

    fn tick(&mut self, driver: &mut DataDriver) {
        let now = Instant::now();
        if now < self.next_tick {
            return;
        }
        self.next_tick = now + Duration::from_millis(10);
        if now >= self.next_stun {
            self.next_stun = now + Duration::from_secs(20);
            for (endpoint, tx) in &mut self.stun {
                let id = TransactionId(crate::engine::random::bytes());
                *tx = Some(id);
                driver.send_discovery_packet(*endpoint, &Message::binding_request(id).encode(None));
            }
        }
        let local = driver.keys.node_public;
        if now >= self.next_probe {
            self.probe(driver, local, now);
        }
        self.propagate(driver, now);
        self.search(driver, now);
        if now >= self.next_gossip {
            self.gossip(driver, local, now);
        }
    }

    fn probe(&mut self, driver: &mut DataDriver, local: Node, now: Instant) {
        let elapsed = now.duration_since(self.start).as_millis() as u64;
        // No per-device scan between deadlines. Incoming hints and DCUtR
        // handshakes can move this wake-up forward at any time.
        self.next_probe = now + Duration::from_secs(8);
        let mut budget = 8;
        for _ in 0..self.order.len() {
            let index = self.probe_cursor;
            let node = &self.order[index];
            self.probe_cursor = (self.probe_cursor + 1) % self.order.len();
            let device = self.devices.get_mut(node).unwrap();
            if let Some(addr) = device.upgrade.due(elapsed)
                && device.seen.is_none()
            {
                device.next = now;
                device.hint = Some(addr);
            }
            if let Some(at) = device.upgrade.deadline_ms() {
                self.next_probe = self.next_probe.min(self.start + Duration::from_millis(at));
            }
            if now < device.next {
                self.next_probe = self.next_probe.min(device.next);
                continue;
            }
            let Some(peer) = driver.peers.get_mut(node) else {
                continue;
            };
            let valid_until = device
                .seen
                .map(|at| at + Duration::from_secs(25))
                .filter(|at| now < *at);
            if valid_until.is_none() && device.seen.take().is_some() {
                peer.use_derp = driver.derp.available();
                peer.direct = peer.info.endpoints.first().copied();
            }
            let entries = &peer.info.endpoints;
            let addr = if let Some(hint) = device.hint.take() {
                // A learned endpoint may be the only path through a pair of
                // filtering NATs. The first check can precede the other pinhole.
                // A new hint (including the other family) always takes priority.
                device.retries = if valid_until.is_none() { 2 } else { 0 };
                Some(hint)
            } else if device.retries > 0
                && let Some((_, addr, at)) = device.pending
                && now.saturating_duration_since(at) < Duration::from_secs(3)
            {
                device.retries -= 1;
                Some(addr)
            } else {
                device.retries = 0;
                valid_until
                    .and(peer.direct)
                    .or_else(|| entries.get(device.cursor % entries.len().max(1)).copied())
                    .or(peer.direct)
            };
            // Never postpone expiry until the next eight-second interval.
            device.next = match valid_until {
                Some(until) => until.min(now + Duration::from_secs(8)),
                None => now + Duration::from_millis(Upgrade::PROBE_INTERVAL_MS),
            };
            self.next_probe = self.next_probe.min(device.next);
            let Some(addr) = addr else {
                if let Some((id, _, at)) = device.pending
                    && now.saturating_duration_since(at) >= Duration::from_secs(3)
                {
                    device.pending = None;
                    self.checks.remove(&id);
                }
                continue;
            };
            device.cursor = device.cursor.wrapping_add(1);
            let tx = TransactionId(crate::engine::random::bytes());
            let tie = u64::from_be_bytes(local[..8].try_into().unwrap());
            let role = if local > *node {
                ice::Role::Controlling(tie)
            } else {
                ice::Role::Controlled(tie)
            };
            if let Some(request) = ice::request(
                tx,
                &device.user,
                &device.tx.ice,
                role,
                1_862_270_975,
                local > *node,
            ) {
                if let Some((old, _, _)) = device.pending.replace((tx, addr, now)) {
                    self.checks.remove(&old);
                }
                self.checks.insert(tx, index);
                driver.send_discovery_packet(addr, &request);
                budget -= 1;
                if budget == 0 {
                    self.next_probe = self.next_tick;
                    break;
                }
            }
        }
    }

    fn gossip(&mut self, driver: &mut DataDriver, local: Node, now: Instant) {
        let elapsed = now.duration_since(self.start).as_millis() as u64;
        self.next_gossip = now + Duration::from_secs(3);
        let count = self.devices.len();
        let fanout = if std::mem::take(&mut self.initial_gossip) {
            count.min(16)
        } else {
            count.min(3)
        };
        let own = self.public_contacts(local);
        for i in 0..fanout {
            let node = self.order[(self.round + i) % count];
            let Some(peer) = driver.peers.get(&node) else {
                continue;
            };
            let relayed = peer.use_derp && driver.derp.available();
            if !relayed && self.devices[&node].seen.is_none() {
                continue;
            }
            if relayed && !own.is_empty() && local > node {
                let id = random_sequence();
                let device = self.devices.get_mut(&node).unwrap();
                let alternate = driver.derp.next_private_region(device.upgrade_region);
                if device
                    .upgrade
                    .start_or_retry(elapsed, id, alternate.is_some())
                {
                    let region = alternate.unwrap_or_else(|| driver.derp.selected(peer));
                    device.upgrade_region = region;
                    self.send(
                        driver,
                        node,
                        Signal::new(Kind::Connect, node, id),
                        &own,
                        Some(region),
                    );
                    continue;
                }
            }
            let mut contacts = self
                .directory
                .nearest(&node, &node, self.start.elapsed().as_secs());
            contacts.truncate(6);
            if !relayed {
                contacts.extend_from_slice(&own);
            }
            if !contacts.is_empty() {
                self.send(
                    driver,
                    node,
                    Signal::new(Kind::Gossip, node, 0),
                    &contacts,
                    None,
                );
            }
        }
        self.round = (self.round + fanout) % count;
    }

    fn receive(
        &mut self,
        driver: &mut DataDriver,
        data: &[u8],
        src: Option<SocketAddr>,
        relay: Option<relay::Source>,
    ) {
        let now = Instant::now();
        if let Some(node) = mesh::sender(data) {
            if relay.is_some_and(|s| s.key != node) {
                return;
            }
            let Some(peer) = self.devices.get_mut(&node) else {
                return;
            };
            let verified = src.is_some()
                && peer.seen.is_some()
                && driver.peers.get(&node).is_some_and(|p| p.direct == src);
            if !verified && relay.is_none() {
                return;
            }
            let Some((seq, signal, contacts)) = peer.rx.open(data, peer.sequence) else {
                return;
            };
            if timestamp().abs_diff(seq) > 120_000_000 {
                return;
            }
            peer.sequence = seq;
            let local = driver.keys.node_public;
            let elapsed = self.start.elapsed().as_millis() as u64;
            match signal.kind {
                Kind::Find => {
                    if !contacts.is_empty()
                        || peer
                            .last_query
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
                    {
                        return;
                    }
                    peer.last_query = Some(now);
                    let known = self
                        .directory
                        .nearest(&signal.target, &node, elapsed / 1000);
                    self.send(
                        driver,
                        node,
                        Signal {
                            kind: Kind::Found,
                            ..signal
                        },
                        &known,
                        relay.map(|from| from.region),
                    );
                    return;
                }
                Kind::Found => {
                    if self
                        .lookup
                        .as_mut()
                        .is_none_or(|q| !q.accept(&node, signal, elapsed))
                    {
                        return;
                    }
                }
                Kind::Gossip => {
                    if signal.target != local {
                        return;
                    }
                }
                Kind::Flood => {
                    if !verified
                        || contacts.len() != 1
                        || !candidate(contacts[0].endpoint)
                        || !self.devices.contains_key(&contacts[0].node)
                        || !self.devices.contains_key(&signal.target)
                    {
                        return;
                    }
                    if signal.hops > 0 {
                        self.flood(
                            node,
                            Signal {
                                hops: signal.hops - 1,
                                ..signal
                            },
                            contacts[0],
                        );
                    }
                }
                Kind::Connect | Kind::Accept | Kind::Sync => {
                    let Some(from) = relay else { return };
                    if signal.target != local || peer.seen.is_some() {
                        return;
                    }
                    let Some((endpoint, alternate)) =
                        upgrade_targets(node, &contacts, &self.mapped, driver.udp_v6.is_some())
                    else {
                        return;
                    };
                    let reply = match signal.kind {
                        Kind::Connect
                            if node > local && peer.upgrade.accept(elapsed, signal.id) =>
                        {
                            Kind::Accept
                        }
                        Kind::Accept
                            if node < local
                                && peer
                                    .upgrade
                                    .sync_pair(elapsed, signal.id, true, endpoint, alternate) =>
                        {
                            peer.upgrade_region = 0;
                            self.next_probe = now;
                            Kind::Sync
                        }
                        Kind::Sync if node > local => {
                            if peer
                                .upgrade
                                .sync_pair(elapsed, signal.id, false, endpoint, alternate)
                            {
                                self.next_probe = now;
                            }
                            return;
                        }
                        _ => return,
                    };
                    let own = self.public_contacts(local);
                    if !own.is_empty() {
                        self.send(
                            driver,
                            node,
                            Signal::new(reply, node, signal.id),
                            &own,
                            Some(from.region),
                        );
                    }
                    return;
                }
            }
            for c in contacts {
                let Some(device) = self.devices.get_mut(&c.node) else {
                    continue;
                };
                if !candidate(c.endpoint) {
                    continue;
                }
                if device.seen.is_none() && device.hint.is_none() && now >= device.next_hint {
                    device.next_hint = now + Duration::from_millis(250);
                    device.hint = Some(c.endpoint);
                    device.next = now;
                    self.next_probe = now;
                }
            }
            return;
        }
        let Some(src) = src else { return };
        if data.len() < 20 || data.len() > 1500 {
            return;
        }
        let tx = TransactionId(data[8..20].try_into().unwrap());
        if let Some((_, pending)) = self
            .stun
            .iter_mut()
            .find(|(server, id)| *server == src && *id == Some(tx))
        {
            if self.next_stun.saturating_duration_since(now) > Duration::from_secs(15)
                && let Ok(m) = Message::decode(data)
                && m.class == stun::MessageClass::SuccessResponse
                && m.method == stun::Method::Binding
                && let Some(addr) = m.mapped_address()
                && candidate(addr)
                && addr.is_ipv4() == src.is_ipv4()
            {
                // The first tick usually precedes the STUN responses. Give
                // both families time to arrive, then use the startup fanout
                // without waiting for an entire periodic gossip interval.
                if self.mapped.iter().all(Option::is_none) && driver.derp.available() {
                    self.initial_gossip = true;
                    self.next_gossip = self.next_gossip.min(now + Duration::from_millis(500));
                }
                self.mapped[usize::from(addr.is_ipv6())] = Some((addr, now));
                *pending = None;
            }
            return;
        }
        let local = driver.keys.node_public;
        if let Some(user) = ice::username(data) {
            if user.len() != 33 || user[16] != b':' {
                return;
            }
            // The sender fragment is the hex prefix of the public key. Search
            // only that range, verifying full credentials even on collisions.
            let start = self
                .order
                .partition_point(|node| self.devices[node].user[..16] < user[17..]);
            let Some((node, check)) = self.order[start..]
                .iter()
                .take_while(|node| self.devices[*node].user[..16] == user[17..])
                .find_map(|node| {
                    let d = &self.devices[node];
                    if user[..16] != d.user[17..]
                        || now < d.next_check
                        || d.recent_checks.contains(&tx)
                    {
                        return None;
                    }
                    ice::Check::verify(data, user, &d.rx.ice).map(|check| (node, check))
                })
            else {
                return;
            };
            let d = self.devices.get_mut(node).unwrap();
            if matches!(check.role, ice::Role::Controlling(_)) != (*node > local) {
                return;
            }
            d.next_check = now + Duration::from_millis(50);
            if d.recent_checks.len() == 8 {
                d.recent_checks.pop_front();
            }
            d.recent_checks.push_back(tx);
            driver.send_discovery_packet(src, &check.reply(src, &d.rx.ice));
            // A NAT may change ports while the old pair is still fresh. A
            // verified request triggers a reciprocal check, never a switch
            // before the response returns from the advertised source.
            let moved = driver
                .peers
                .get(node)
                .is_some_and(|p| p.direct != Some(src));
            if (d.seen.is_none() || moved)
                && now >= d.next_hint
                && d.pending.is_none_or(|(_, addr, at)| {
                    addr != src || at.elapsed() > Duration::from_secs(1)
                })
            {
                d.next_hint = now + Duration::from_millis(250);
                d.hint = Some(src);
                d.next = now;
                self.next_probe = now;
            }
            return;
        }
        let Some(&index) = self.checks.get(&tx) else {
            return;
        };
        let node = &self.order[index];
        let d = self.devices.get_mut(node).unwrap();
        if !d.pending.is_some_and(|(id, addr, at)| {
            id == tx && addr == src && at.elapsed() < Duration::from_secs(3)
        }) || ice::response(data, tx, &d.tx.ice).is_none()
        {
            return;
        }
        self.checks.remove(&tx);
        d.pending = None;
        d.retries = 0;
        d.hint = None;
        d.upgrade_region = 0;
        let changed = d.seen.replace(now).is_none()
            || driver
                .peers
                .get(node)
                .is_some_and(|p| p.direct != Some(src));
        d.next = now + Duration::from_secs(8);
        let contact = Contact {
            node: *node,
            endpoint: src,
        };
        self.directory
            .verified(contact, self.start.elapsed().as_secs());
        if let Some(peer) = driver.peers.get_mut(node) {
            if peer.use_derp || peer.direct != Some(src) {
                peer.next_handshake = now;
            }
            peer.direct = Some(src);
            peer.use_derp = false;
            // ICE verifies this address. A restarted peer can pass that check
            // without holding our WireGuard session. Keep its reply deadline.
            peer.activity.expire(now);
        }
        if changed && candidate(src) {
            // Startup can consume the first round before any peer passes ICE.
            // Coalesce changes without postponing a round already scheduled.
            self.next_gossip = self.next_gossip.min(now + Duration::from_millis(250));
            self.flood(
                local,
                Signal {
                    kind: Kind::Flood,
                    target: local,
                    id: random_sequence(),
                    hops: 2,
                },
                contact,
            );
        }
    }
}

pub(super) struct Turn {
    pub(super) server: SocketAddr,
    allocation: crate::nat::turn::Allocation,
    start: Instant,
}

fn random_id() -> TransactionId {
    TransactionId(crate::engine::random::bytes())
}

impl Turn {
    pub(super) fn relayed(&self) -> Option<SocketAddr> {
        self.allocation.relayed(self.now())
    }
    pub(super) fn new(server: SocketAddr, allocation: crate::nat::turn::Allocation) -> Self {
        Self {
            server,
            allocation,
            start: Instant::now(),
        }
    }
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    pub(super) fn ready(&self) -> bool {
        self.allocation.ready(self.now())
    }
    pub(super) fn send(&self, to: SocketAddr, bytes: &[u8]) -> Option<Vec<u8>> {
        self.allocation.send(self.now(), random_id(), to, bytes)
    }
}

impl DataDriver {
    pub(super) fn allowed_turn_source(&self, key: &Node, addr: Option<SocketAddr>) -> bool {
        self.turn.is_none()
            || addr.is_some_and(|src| {
                self.peers
                    .get(key)
                    .is_some_and(|p| p.info.endpoints.contains(&src))
            })
    }
    pub(super) fn receive_udp(&mut self, packet: &[u8], src: SocketAddr) {
        if let Some(turn) = self.turn.as_mut() {
            if src == turn.server
                && let Some((from, data)) = turn.allocation.receive(turn.now(), packet)
            {
                self.handle_datagram(&data, Some(from), None);
            }
        } else {
            self.handle_datagram(packet, Some(src), None);
        }
    }
    pub(super) fn release_turn(&mut self) {
        if let Some(turn) = self.turn.as_mut()
            && let Some(wire) = turn.allocation.release(turn.now(), random_id())
        {
            let server = turn.server;
            self.send_udp(server, &wire);
        }
    }
    pub(super) fn discover(&mut self) {
        if let Some(turn) = self.turn.as_mut() {
            let server = turn.server;
            let now = turn.now();
            if let Some(wire) = turn.allocation.poll(now, random_id) {
                let socket = if server.is_ipv6() {
                    self.udp_v6.as_ref()
                } else {
                    Some(&self.udp)
                };
                if let Some(socket) = socket {
                    let _ = socket.send_to(wire, server);
                }
            }
        }
        if let Some(mut discovery) = self.discovery.take() {
            discovery.tick(self);
            self.discovery = Some(discovery);
        }
    }
    pub(super) fn discovery_packet(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        relay: Option<relay::Source>,
    ) -> bool {
        if mesh::sender(data).is_none()
            && !(data.first().is_some_and(|b| *b < 2)
                && data.get(4..8) == Some(&stun::MAGIC_COOKIE.to_be_bytes()))
        {
            return false;
        }
        if let Some(mut discovery) = self.discovery.take() {
            discovery.receive(self, data, src, relay);
            self.discovery = Some(discovery);
        }
        true
    }
}
