use super::stack::inbound::Inbound;
use super::*;
use std::collections::HashSet;

const MAX_SERVICES: usize = 64;
const MESH_OPTION: &str = "mesh-inbound";

pub(super) fn services(config: &OutboundConfig) -> Result<Vec<Service>> {
    let Some(value) = config.options.get(MESH_OPTION) else {
        return Ok(vec![]);
    };
    let invalid = |why: &str| Error::config(format!("{}.mesh-inbound: {why}", config.tag));
    if [
        "peer-public-key",
        "peerPublicKey",
        "public-key",
        "publicKey",
        "static-peer",
        "endpoint",
        "local-address",
        "localAddress",
        "ip",
        "ipv6",
    ]
    .iter()
    .any(|key| config.options.contains_key(*key))
    {
        return Err(invalid(
            "requires Tailscale control mode without static peer options",
        ));
    }
    if ControlOutbound::endpoint(config)?.scheme == "http"
        && !option(
            config,
            &[
                "control-key",
                "controlKey",
                "server-public-key",
                "serverPublicKey",
            ],
        )
        .and_then(|text| key::parse_public_key(text).ok())
        .is_some_and(|key| key != [0; 32])
    {
        return Err(invalid("HTTP control requires a pinned control-key"));
    }
    let rules = value
        .as_array()
        .filter(|rules| (1..=MAX_SERVICES).contains(&rules.len()))
        .ok_or_else(|| invalid("expected 1 to 64 port mappings"))?;
    let mut seen = HashSet::new();
    rules
        .iter()
        .map(|rule| {
            if !rule.as_object().is_some_and(|obj| obj.len() == 3) {
                return Err(invalid("expected exactly network, port and target"));
            }
            let protocol = match rule.get("network").and_then(Value::as_str) {
                Some("tcp") => 6,
                Some("udp") => 17,
                _ => return Err(invalid("network must be tcp or udp")),
            };
            let port = rule
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid("port must be an integer in 1..=65535"))?;
            if !seen.insert((protocol, port)) {
                return Err(invalid("duplicate network and port"));
            }
            let target = rule
                .get("target")
                .and_then(Value::as_str)
                .filter(|text| !text.contains('%'))
                .and_then(|text| text.parse::<SocketAddr>().ok())
                .filter(|target| target.port() != 0 && target.ip().is_loopback())
                .ok_or_else(|| {
                    invalid("target must be a numeric loopback socket address with nonzero port")
                })?;
            Ok(Service {
                protocol,
                port,
                target,
            })
        })
        .collect()
}

pub(super) struct Supervisor {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl ControlOutbound {
    pub(super) fn start_inbound(
        self: &Arc<Self>,
        dial: crate::common::socket::DialContext,
        ready: Arc<AtomicBool>,
    ) -> Result<()> {
        if self.services.is_empty() {
            return Ok(());
        }
        let mut supervisor = self.supervisor.lock();
        if supervisor.is_some() {
            return Ok(());
        }
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let control = self.clone();
        let handle = std::thread::Builder::new()
            .name("corduit-tailnet-mesh".into())
            .spawn(move || {
                while !ready.load(Ordering::Acquire) {
                    if stop.wait(Duration::from_millis(10)) {
                        return;
                    }
                }
                // Serialize activation with shutdown. A concurrent shutdown
                // holds this mutex while cancelling and joining the worker.
                while !stop.is_cancelled() {
                    if let Some(_guard) = control.supervisor.try_lock_for(Duration::from_millis(10)) {
                        control.serving.store(true, Ordering::Release);
                        break;
                    }
                }
                let mut retry = Duration::from_secs(1);
                while !stop.is_cancelled() {
                    // Snapshot the live profile only after activation and again
                    // on each network change or control-stream reconnect.
                    let result = dial.scope(|| control.connected(Instant::now() + SETUP, &stop));
                    match result {
                        Ok(link) => {
                            let started = Instant::now();
                            while link.reusable() && !stop.wait(Duration::from_millis(250)) {}
                            if started.elapsed() > Duration::from_secs(30) {
                                retry = Duration::from_secs(1);
                            }
                        }
                        Err(_) if stop.is_cancelled() => break,
                        Err(err) => tracing::warn!(%err, tag = %control.tag, "Tailscale mesh connection failed"),
                    }
                    if stop.wait(retry) {
                        break;
                    }
                    retry = (retry * 2).min(Duration::from_secs(30));
                }
                control.serving.store(false, Ordering::Release);
            })?;
        *supervisor = Some(Supervisor { cancel, handle });
        Ok(())
    }

    pub(super) fn stop_inbound(&self) {
        let mut supervisor = self.supervisor.lock();
        if let Some(worker) = supervisor.take() {
            self.serving.store(false, Ordering::Release);
            worker.cancel.cancel();
            let _ = worker.handle.join();
        }
        if let Some(link) = self.link.lock().take() {
            link.stop();
        }
    }
}

struct Family {
    address: IpAddr,
    inbound: Option<Inbound>,
    pending: Vec<Vec<u8>>,
    bytes: usize,
}

impl Family {
    fn new(link: &IpLink, services: &[Service]) -> Self {
        Self {
            address: link.reserve_services(services),
            inbound: None,
            pending: Vec::new(),
            bytes: 0,
        }
    }
}

pub(super) struct Forwarder {
    services: Arc<[Service]>,
    mtu: usize,
    families: Vec<Family>,
    revision: Option<u64>,
}

impl Forwarder {
    pub(super) fn new(
        keys: &DriverKeys,
        v4: &Option<Arc<IpLink>>,
        v6: &Option<Arc<IpLink>>,
    ) -> Self {
        Self {
            services: keys.services.clone(),
            mtu: keys.mtu,
            families: v4
                .iter()
                .chain(v6)
                .map(|link| Family::new(link, &keys.services))
                .collect(),
            revision: None,
        }
    }

    fn refresh(&mut self, policy: &mut Policy) -> bool {
        let revision = policy.revision();
        if self.revision != revision {
            // Retire every old tuple, including in-flight SYNs, queued replies
            // and UDP associations, before using a new ownership/filter set.
            for family in &mut self.families {
                family.inbound = None;
                family.pending.clear();
                family.bytes = 0;
            }
            self.revision = revision;
        }
        revision.is_some()
    }

    // Only direct IP transport headers can reach service sockets. Optional
    // IPv6 headers and IP fragments never enter this separate socket set.
    fn intercept(
        &mut self,
        policy: &mut Policy,
        key: [u8; 32],
        source: IpAddr,
        packet: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let (protocol, header) = match packet[0] >> 4 {
            4 if packet.len() >= 24
                && packet[0] == 0x45
                && packet[6] & 0x3f == 0
                && packet[7] == 0 =>
            {
                (packet[9], 20)
            }
            6 if packet.len() >= 44 => (packet[6], 40),
            _ => return Some(packet),
        };
        let port = u16::from_be_bytes([packet[header + 2], packet[header + 3]]);
        if !self
            .services
            .iter()
            .any(|s| s.port == port && s.protocol == protocol)
        {
            return Some(packet);
        }
        let destination = destination_ip(&packet)?;
        if !self.refresh(policy) || !policy.permits(key, source, destination, protocol, port) {
            return None;
        }
        let family = self
            .families
            .iter_mut()
            .find(|f| f.address == destination)?;
        if family.pending.len() < MAX_INCOMING_PACKETS
            && family.bytes + packet.len() <= MAX_INCOMING_BYTES
        {
            family.bytes += packet.len();
            family.pending.push(packet);
        }
        None
    }

    fn poll(&mut self, policy: &mut Policy) -> Vec<Vec<u8>> {
        let mut outgoing = vec![];
        if !self.refresh(policy) {
            return outgoing;
        }
        for family in &mut self.families {
            if family.inbound.is_none() && family.pending.is_empty() {
                continue;
            }
            let stack = family
                .inbound
                .get_or_insert_with(|| Inbound::new(family.address, self.mtu, &self.services));
            family.bytes = 0;
            outgoing.extend(stack.poll(std::mem::take(&mut family.pending)));
        }
        outgoing
    }
}

impl DataDriver {
    // Return only traffic for the ordinary outbound socket set.
    pub(super) fn intercept(&mut self, key: [u8; 32], packet: Vec<u8>) -> Option<Vec<u8>> {
        let Some(policy) = &self.runtime.policy else {
            return Some(packet);
        };
        // Check the reverse route as well as the exact host address in the
        // control map. A subnet route is never an inbound peer identity.
        let source = match packet[0] >> 4 {
            4 if packet.len() >= 20 => IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap()),
            6 if packet.len() >= 40 => IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()),
            _ => return None,
        };
        if self.route_for(source) != Some(key) {
            return None;
        }
        self.forwarder
            .as_mut()?
            .intercept(&mut policy.lock(), key, source, packet)
    }

    pub(super) fn poll_mesh(&mut self) {
        let Some(mesh) = &mut self.forwarder else {
            return;
        };
        let runtime = self.runtime.clone();
        let policy = runtime.policy.as_ref().unwrap();
        let (packets, revision) = {
            let mut policy = policy.lock();
            if !runtime.active()
                || self.seen_generation != Some(runtime.generation.load(Ordering::Acquire))
            {
                return;
            }
            (mesh.poll(&mut policy), mesh.revision)
        };
        for mut packet in packets {
            let Some(destination) = destination_ip(&packet) else {
                continue;
            };
            let Some(key) = self.route_for(destination) else {
                continue;
            };
            let Some(peer) = self.peers.get(&key) else {
                continue;
            };
            // Never put service bytes into the outbound handshake backlog,
            // where they could outlive a grant or an address reassignment.
            if packet.len() <= self.keys.mtu
                && let Some(session) = &peer.tunnel.session
                && !session.is_expired()
                && session.encrypt_packet_in_place(&mut packet).is_ok()
            {
                {
                    let mut policy = policy.lock();
                    if !runtime.active()
                        || self.seen_generation != Some(runtime.generation.load(Ordering::Acquire))
                        || policy.revision() != revision
                    {
                        break;
                    }
                    if policy.owner(destination) != Some(key) {
                        continue;
                    }
                }
                self.send_message(&key, peer.use_derp, peer.direct, &packet);
            }
        }
    }
}
