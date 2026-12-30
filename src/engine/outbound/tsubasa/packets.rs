//! Declarations and reassembly belong to the authenticated IP session.
use super::fec::{self, Fec};
use super::paths::{self, Paths};
use super::wire::Wire;
use super::{Error, IpAddr, Options, Result, Session, transient};
use crate::protocol::tsubasa::{OVERHEAD, field};
use std::time::{Duration, Instant};

const WIRE: usize = 1200;
const DATA: usize = 7;
const FRAG: usize = 13;
const MAX_ASSEMBLIES: usize = 16;
const FRAGMENT_LIFE: Duration = Duration::from_secs(3);
const KEEPALIVE: Duration = Duration::from_secs(20);
const PROBES_PER_SECOND: u8 = 32;
const DECLARATION_KINDS: usize = 10;
const MAX_REPLY: usize = 2 + 3 * DECLARATION_KINDS + 2 + 37;
const MAX_DECLARATIONS: usize = 5 + 10 + 9 + 21 + 9; // carry, sizes, addresses and repairs

struct Sizes {
    limit: usize,
    avoid: std::ops::RangeInclusive<usize>,
}

impl Sizes {
    fn new(low: usize, high: usize, largest: usize) -> Result<Self> {
        let mut limit = if largest == 0 {
            WIRE
        } else {
            largest.min(WIRE)
        };
        if low > high || (low == 0 && high != 0) {
            return Err(Error::protocol("Invalid Tsubasa path size range"));
        }
        if (low..=high).contains(&limit) {
            limit = low.saturating_sub(1);
        }
        if limit < 128 {
            return Err(Error::protocol("Unsupported Tsubasa path size"));
        }
        Ok(Self {
            limit,
            avoid: low..=high,
        })
    }

    fn padding(&self, size: usize) -> usize {
        if self.avoid.contains(&size) {
            self.avoid.end() + 1 - size
        } else {
            0
        }
    }
}

struct Assembly {
    identity: [u8; 6],
    expires: Instant,
    data: Vec<u8>,
    received: [u64; 24],
    count: usize,
}

fn number(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn fragment(pending: &mut Vec<Assembly>, packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let (header, rest) = packet.split_first_chunk::<FRAG>()?;
    let identity = header[1..7].try_into().ok()?;
    let offset = number(&header[7..]);
    let total = number(&header[9..]);
    let len = number(&header[11..]);
    if total > mtu.min(1500) || len == 0 || offset + len > total || len > rest.len() {
        return None;
    }
    let now = Instant::now();
    pending.retain(|a| now < a.expires);
    let index = match pending.iter().position(|a| a.identity == identity) {
        Some(index) => index,
        None => {
            if pending.len() == MAX_ASSEMBLIES {
                pending.remove(0);
            }
            pending.push(Assembly {
                identity,
                expires: now + FRAGMENT_LIFE,
                data: vec![0; total],
                received: [0; 24],
                count: 0,
            });
            pending.len() - 1
        }
    };
    let a = &mut pending[index];
    if a.data.len() != total
        || (offset..offset + len).any(|n| a.received[n / 64] & (1 << (n % 64)) != 0)
    {
        return None;
    }
    a.data[offset..offset + len].copy_from_slice(&rest[..len]);
    for n in offset..offset + len {
        a.received[n / 64] |= 1 << (n % 64);
    }
    a.count += len;
    (a.count == total).then(|| pending.remove(index).data)
}

fn decode(mut body: &[u8], pending: &mut Vec<Assembly>, mtu: usize) -> Option<Vec<u8>> {
    if body.first()? & 0x3f == fec::SOURCE {
        body = body.get(fec::SOURCE_HEADER..)?;
    }
    match body.first()? & 0x3f {
        1 => {
            let (header, data) = body.split_first_chunk::<DATA>()?;
            let len = number(&header[1..]);
            if len == 0 || len > mtu {
                return None;
            }
            Some(data.get(..len)?.to_vec())
        }
        2 => fragment(pending, body, mtu),
        _ => None,
    }
}

pub(super) struct Driver {
    pub(super) paths: Paths,
    pub(super) mtu: usize,
    session: Session,
    wire: Wire,
    fec: Option<Box<Fec>>,
    output: Vec<u8>,
    sequence: u32,
    pending: Vec<Assembly>,
    declarations: Vec<u8>,
    retry: Instant,
    interval: Duration,
    started: Instant,
    sent: Instant,
    probed: Instant,
    probe_reset: Instant,
    probe_budget: u8,
    heard: Instant,
    report_interval: Duration,
    sizes: Sizes,
    versions: [u16; DECLARATION_KINDS],
}

impl Driver {
    pub(super) fn new(mut session: Session, wire: Wire, paths: Paths, options: &Options) -> Self {
        let now = Instant::now();
        session.add_paths(paths.len());
        let mut declarations = Vec::with_capacity(MAX_DECLARATIONS);
        declarations.extend_from_slice(&[
            0x12,
            3,
            0,
            1,
            paths.len() as u8,
            0x11,
            8,
            0,
            1,
            0,
            0,
            0,
            0,
        ]);
        declarations.extend_from_slice(&(WIRE as u16).to_be_bytes());
        for addr in std::iter::once(options.local).chain(options.secondary.map(IpAddr::V6)) {
            match addr {
                IpAddr::V4(ip) => {
                    declarations.extend_from_slice(&[0x14, 7, 0, 1]);
                    declarations.extend_from_slice(&ip.octets());
                    declarations.push(32);
                }
                IpAddr::V6(ip) => {
                    declarations.extend_from_slice(&[0x15, 19, 0, 1]);
                    declarations.extend_from_slice(&ip.octets());
                    declarations.push(128);
                }
            }
        }
        let fec = options.fec.then(|| {
            declarations.extend_from_slice(&[0x10, 7, 0, 1, 0, 1, 0, 0, 0]);
            Box::new(Fec::default())
        });
        Self {
            paths,
            mtu: options.mtu,
            session,
            wire,
            fec,
            output: Vec::with_capacity(WIRE),
            sequence: 0,
            pending: Vec::new(),
            declarations,
            retry: now,
            interval: Duration::from_millis(250),
            started: now,
            heard: now,
            sent: now,
            probed: now,
            probe_reset: now,
            probe_budget: PROBES_PER_SECOND,
            report_interval: Duration::ZERO,
            sizes: Sizes {
                limit: WIRE,
                avoid: 0..=0,
            },
            versions: [0; DECLARATION_KINDS],
        }
    }

    fn overhead(&self) -> usize {
        OVERHEAD + self.wire.overhead()
    }

    fn send(&mut self, path: usize, parts: &[&[u8]], fields: &[u8]) -> Result<bool> {
        let overhead = self.overhead();
        let size = overhead + parts.iter().map(|s| s.len()).sum::<usize>();
        let mut combined = [0; MAX_REPLY + MAX_DECLARATIONS];
        let mut fields = fields;
        if !self.declarations.is_empty() {
            let mut used = fields.len();
            combined[..used].copy_from_slice(fields);
            let mut pending = &self.declarations[..];
            while let Some((tag, value)) = field(&mut pending) {
                let end = used + 2 + value.len();
                let wire = size + end + 2;
                // Standalone declarations can always be padded. On a DATA or
                // FRAG frame defer an extension that would hit the loss range.
                if wire > self.sizes.limit
                    || (size > overhead + 1 && self.sizes.avoid.contains(&wire))
                {
                    continue;
                }
                combined[used..used + 2].copy_from_slice(&[tag, value.len() as u8]);
                combined[used + 2..end].copy_from_slice(value);
                used = end;
            }
            fields = &combined[..used];
        }
        let size = size
            + if fields.is_empty() {
                0
            } else {
                2 + fields.len()
            };
        if size > self.sizes.limit {
            return Err(Error::protocol("Tsubasa packet exceeds path size"));
        }
        self.emit(path, parts, self.sizes.padding(size), fields)
    }

    fn emit(
        &mut self,
        path: usize,
        parts: &[&[u8]],
        padding: usize,
        fields: &[u8],
    ) -> Result<bool> {
        let datagram = self
            .session
            .seal(path, &mut self.output, parts, padding, fields)
            .ok_or_else(|| Error::protocol("Tsubasa key exhausted"))?;
        match self.wire.send(&self.paths[path].socket, datagram) {
            Ok(()) => {
                let now = Instant::now();
                self.sent = now;
                if parts[0][0] == 0x43 {
                    self.paths[path].probe_sent(datagram, now);
                }
                Ok(true)
            }
            Err(e) if self.paths.len() > 1 && paths::unreachable(&e) => {
                self.paths[path].heard = None;
                Ok(false)
            }
            Err(e) if self.paths.len() > 1 && transient(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn probe_request(&mut self, path: usize, body: &[u8], now: Instant) -> Result<()> {
        let Some((request, rest)) = body.split_first_chunk::<6>() else {
            return Ok(());
        };
        let Some(entries) = rest.get(..usize::from(request[5]) * 3) else {
            return Ok(());
        };
        // Only authenticated requests get here. Bound the total response
        // work even when a peer requests 255 copies of every size.
        if now >= self.probe_reset {
            self.probe_reset = now + Duration::from_secs(1);
            self.probe_budget = PROBES_PER_SECOND;
        }
        let overhead = self.overhead();
        for entry in entries.as_chunks::<3>().0 {
            let size = number(entry);
            if !(overhead + 7..=self.sizes.limit).contains(&size)
                || self.sizes.avoid.contains(&size)
            {
                continue;
            }
            for _ in 0..entry[2].min(self.probe_budget) {
                self.probe_budget -= 1;
                self.emit(
                    path,
                    &[&[5], &request[1..5], &entry[..2]],
                    size - overhead - 7,
                    &[],
                )?;
            }
            if self.probe_budget == 0 {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn maintain(&mut self) -> Result<()> {
        let now = Instant::now();
        if now.duration_since(self.heard) >= Duration::from_secs(90) {
            return Err(Error::network("Tsubasa session expired"));
        }
        self.pending.retain(|a| now < a.expires);
        if let Some(fec) = &mut self.fec {
            fec.decoder.expire(now);
            self.send_repair(now)?;
        }
        if !self.declarations.is_empty() && now >= self.retry {
            let path = self.paths.select(now).unwrap_or(0);
            self.send(path, &[&[0x43]], &[])?;
            self.probed = now;
            self.retry = now + self.interval;
            self.interval = (self.interval * 2).min(Duration::from_secs(8));
        }
        if self.paths.len() > 1 {
            for path in 0..self.paths.len() {
                if now >= self.paths[path].probe_due {
                    self.paths[path].probe_due = now + paths::PROBE_INTERVAL;
                    self.send(path, &[&[0x43]], &[])?;
                }
            }
        } else if now.duration_since(self.sent) >= KEEPALIVE
            || (now.duration_since(self.heard) >= KEEPALIVE
                && now.duration_since(self.probed) >= KEEPALIVE)
        {
            self.send(0, &[&[0x43]], &[])?;
            self.probed = now;
        }
        Ok(())
    }

    pub(super) fn close(&mut self) -> Result<()> {
        self.declarations.clear();
        let mut result = Ok(());
        for path in 0..self.paths.len() {
            if let Err(error) = self.send(path, &[&[3, 2, 0]], &[]) {
                result = Err(error);
            }
        }
        result
    }

    pub(super) fn next_poll(&self) -> Duration {
        let now = Instant::now();
        let mut next = now + Duration::from_secs(1);
        if !self.declarations.is_empty() {
            next = next.min(self.retry);
        }
        if self.paths.len() > 1 {
            for path in self.paths.iter() {
                next = next.min(path.probe_due);
            }
        }
        if let Some(deadline) = self.fec.as_ref().and_then(|fec| fec.encoder.deadline()) {
            next = next.min(deadline);
        }
        next.saturating_duration_since(now)
    }

    fn send_data(&mut self, path: &mut usize, parts: &[&[u8]]) -> Result<()> {
        if self.send(*path, parts, &[])? {
            return Ok(());
        }
        if let Some(next) = self
            .paths
            .select(Instant::now())
            .filter(|next| *next != *path)
        {
            *path = next;
            self.send(next, parts, &[])?;
        }
        Ok(())
    }

    fn send_repair(&mut self, now: Instant) -> Result<()> {
        if let Some((header, coded)) = self.fec.as_mut().and_then(|fec| fec.encoder.repair(now))
            && header.len() + coded.len() + self.overhead() <= self.sizes.limit
            && let Some(mut path) = self.paths.select(now)
        {
            self.send_data(&mut path, &[&header, &coded])?;
        }
        Ok(())
    }

    fn send_ip_frame(&mut self, path: &mut usize, parts: &[&[u8]]) -> Result<()> {
        let overhead = self.overhead();
        let Some(fec) = &mut self.fec else {
            return self.send_data(path, parts);
        };
        let size = parts.iter().map(|part| part.len()).sum::<usize>();
        let padding = self.sizes.padding(overhead + fec::SOURCE_HEADER + size);
        if overhead + fec::REPAIR_OVERHEAD + size + padding > self.sizes.limit {
            return self.send_data(path, parts);
        }
        // Include loss-window padding in the symbol, since peers see it as
        // part of the frame inside FECDATA. Fields remain outside the symbol.
        static PADDING: [u8; WIRE] = [0; WIRE];
        let end = parts.len() + 1;
        let mut carried = [&[][..]; 9];
        carried[1..end].copy_from_slice(parts);
        carried[end] = &PADDING[..padding];
        let now = Instant::now();
        let header = fec.encoder.source(&carried[1..=end], now);
        carried[0] = &header;
        self.send_data(path, &carried[..=end])?;
        self.send_repair(now)
    }

    pub(super) fn transmit(&mut self, ip: &[u8]) -> Result<()> {
        if ip.is_empty() || ip.len() > self.mtu {
            return Err(Error::protocol("Invalid Tsubasa IP datagram size"));
        }
        let Some(mut path) = self.paths.select(Instant::now()) else {
            return Ok(());
        };
        let seq = self.sequence.to_be_bytes();
        self.sequence = self.sequence.wrapping_add(1);
        let length = (ip.len() as u16).to_be_bytes();
        // The repair must fit the path budget even when its longest source
        // needs a full FRAG frame.
        let overhead = self.overhead() + usize::from(self.fec.is_some()) * fec::REPAIR_OVERHEAD;
        if ip.len() + overhead + DATA <= self.sizes.limit {
            return self.send_ip_frame(&mut path, &[&[1], &length, &seq, ip]);
        }
        let chunk = self.sizes.limit - overhead - FRAG;
        for (n, bytes) in ip.chunks(chunk).enumerate() {
            self.send_ip_frame(
                &mut path,
                &[
                    &[2],
                    &seq[2..],
                    &seq,
                    &((n * chunk) as u16).to_be_bytes(),
                    &length,
                    &(bytes.len() as u16).to_be_bytes(),
                    bytes,
                ],
            )?;
        }
        Ok(())
    }

    fn acknowledge(&mut self, tag: u8, version: &[u8]) {
        let mut at = 0;
        while at < self.declarations.len() {
            let next = at + 2 + usize::from(self.declarations[at + 1]);
            if self.declarations[at] == tag && &self.declarations[at + 2..at + 4] == version {
                self.declarations.drain(at..next);
                return;
            }
            at = next;
        }
    }

    pub(super) fn receive(
        &mut self,
        path: usize,
        packet: &mut [u8],
        incoming: &mut Vec<Vec<u8>>,
    ) -> Result<()> {
        let Some(packet) = self.wire.decode(packet) else {
            return Ok(());
        };
        let size = packet.len();
        let Some(frame) = self.session.open(path, packet) else {
            return Ok(());
        };
        let now = Instant::now();
        self.heard = now;
        self.paths[path].record(frame.counter, size, now);
        let kind = frame.body[0] & 0x3f;
        if kind == 3 && frame.body.get(1) == Some(&2) && frame.body.len() >= 3 {
            return Err(Error::network("Tsubasa peer closed session"));
        }
        let mut fields = frame.fields;
        let mut reply = [0u8; MAX_REPLY];
        let mut used = 2;
        let mut seen = 0u16;
        while let Some((tag, value)) = field(&mut fields) {
            if tag == 1 && value.len() == 37 {
                if let Some(reported) = self.paths.get_mut(usize::from(value[0])) {
                    reported.report(value, now);
                }
            } else if tag == 2 {
                let (acks, remainder) = value.as_chunks::<3>();
                if !remainder.is_empty() {
                    continue;
                }
                for ack in acks {
                    self.acknowledge(ack[0], &ack[1..]);
                }
            } else if (0x10..=0x19).contains(&tag) && value.len() >= 2 {
                if (tag == 0x11 && value.len() != 8) || (tag == 0x17 && value.len() != 6) {
                    continue;
                }
                let index = usize::from(tag - 0x10);
                if seen & (1 << index) != 0 {
                    continue;
                }
                seen |= 1 << index;
                let version = number(value) as u16;
                let previous = self.versions[index];
                if version.wrapping_sub(previous) as i16 > 0 {
                    self.versions[index] = version;
                    match tag {
                        0x11 => {
                            self.sizes = Sizes::new(
                                number(&value[2..]),
                                number(&value[4..]),
                                number(&value[6..]),
                            )?;
                        }
                        0x17 => {
                            self.report_interval = Duration::from_micros(u32::from_be_bytes(
                                value[2..].try_into().unwrap(),
                            )
                                as u64);
                        }
                        _ => (),
                    }
                }
                reply[used] = tag;
                reply[used + 1..used + 3].copy_from_slice(&self.versions[index].to_be_bytes());
                used += 3;
            }
        }
        if used > 2 {
            reply[0] = 2;
            reply[1] = (used - 2) as u8;
        } else {
            used = 0;
        }
        let state = &mut self.paths[path];
        if frame.report
            || (kind != 0
                && !self.report_interval.is_zero()
                && now.duration_since(state.reported) >= self.report_interval)
        {
            reply[used..used + 3].copy_from_slice(&[1, 37, path as u8]);
            used += 3;
            for n in [
                state.highest,
                state.packets,
                state.bytes,
                state
                    .arrival
                    .saturating_duration_since(self.started)
                    .as_micros() as u64,
            ] {
                reply[used..used + 8].copy_from_slice(&n.to_be_bytes());
                used += 8;
            }
            let held = now
                .duration_since(state.arrival)
                .as_micros()
                .min(u32::MAX as u128) as u32;
            reply[used..used + 4].copy_from_slice(&held.to_be_bytes());
            used += 4;
            state.reported = now;
        }
        if used != 0 {
            self.send(path, &[&[0]], &reply[..used])?;
        }
        if kind == 4 {
            self.probe_request(path, frame.body, now)?;
        }
        let mut deliver = |body: &[u8]| {
            if let Some(ip) = decode(body, &mut self.pending, self.mtu) {
                incoming.push(ip);
            }
        };
        if let Some(fec) = &mut self.fec {
            fec.decoder.receive(frame.body, now, deliver);
        } else {
            deliver(frame.body);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn pair() -> (Driver, UdpSocket, Session) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let opts = Options::parse(&nextjson::from_str(r#"{"type":"tsubasa","tag":"vpn","server":"127.0.0.1","port":12345,"ip":"10.9.1.2","ipv6":"fd09::2","password":"test"}"#).unwrap()).unwrap();
        let (client, server) = Session::test_pair();
        let paths = Paths::open(a, b.local_addr().unwrap(), 1).unwrap();
        (
            Driver::new(client, Wire::default(), paths, &opts),
            b,
            server,
        )
    }

    #[test]
    fn tsubasa_fec_preserves_source_length_when_padding_around_a_loss_range() {
        let (mut client, socket, mut peer) = pair();
        client.fec = Some(Box::new(Fec::default()));
        client.declarations.clear();
        client.sizes = Sizes::new(70, 115, 512).unwrap();
        client.transmit(&[7; 64]).unwrap();
        client
            .send_repair(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut buf = [0; WIRE];
        let source_size = socket.recv(&mut buf).unwrap();
        assert_eq!(source_size, 116);
        let frame = peer.open(0, &mut buf[..source_size]).unwrap();
        assert_eq!(frame.body[0], fec::SOURCE);
        let inner_len = frame.body.len() - fec::SOURCE_HEADER;
        let repair_size = socket.recv(&mut buf).unwrap();
        let frame = peer.open(0, &mut buf[..repair_size]).unwrap();
        assert_eq!(frame.body[0], 8);
        assert_eq!(number(&frame.body[7..]), inner_len + 2);

        client.sizes = Sizes::new(100, 127, 128).unwrap();
        client.transmit(&[7; 64]).unwrap();
        let size = socket.recv(&mut buf).unwrap();
        let frame = peer.open(0, &mut buf[..size]).unwrap();
        assert_eq!(frame.body[0], 1);
    }

    #[test]
    fn tsubasa_full_ack_and_report_share_the_peer_limit_with_pending_declarations() {
        let (mut client, socket, mut peer) = pair();
        let mut fields = Vec::new();
        for tag in 0x10..=0x19 {
            let value: &[u8] = match tag {
                0x11 => &[0, 1, 0, 0, 0, 0, 0, 128],
                0x17 => &[0, 1, 0, 0, 0, 0],
                _ => &[0, 1],
            };
            fields.extend_from_slice(&[tag, value.len() as u8]);
            fields.extend_from_slice(value);
        }
        let mut buf = [0; WIRE];
        let mut request = Vec::new();
        for limit in [128, WIRE] {
            fields[7] += 1;
            fields[12..14].copy_from_slice(&(limit as u16).to_be_bytes());
            peer.seal(0, &mut request, &[&[0x43]], 0, &fields).unwrap();
            let mut incoming = Vec::new();
            client.receive(0, &mut request, &mut incoming).unwrap();
            assert!(incoming.is_empty());
            let n = socket.recv(&mut buf).unwrap();
            assert!(n <= limit);
            let mut reply = peer.open(0, &mut buf[..n]).unwrap().fields;
            let (tag, seen) = field(&mut reply).unwrap();
            assert_eq!((tag, seen.len()), (2, 3 * DECLARATION_KINDS));
            let (tag, report) = field(&mut reply).unwrap();
            assert_eq!((tag, report.len()), (1, 37));
            let expected = if limit == WIRE {
                client.declarations.len()
            } else {
                5 + 10 + 9
            };
            assert_eq!(reply, &client.declarations[..expected]);
            assert_eq!(n, OVERHEAD + 1 + 2 + MAX_REPLY + expected);
        }
    }

    #[test]
    fn tsubasa_probes_obey_wire_sizes_and_session_budget() {
        let (mut client, socket, mut peer) = pair();
        client.sizes = Sizes::new(80, 99, 512).unwrap();
        let mut data = Vec::new();
        let mut out = [0; 1200];
        let requests = [
            4, 1, 2, 3, 4, 5, 0, 12, 1, 0, 80, 3, 2, 1, 1, 0, 100, 2, 2, 0, 1,
        ];
        for body in [&requests[..20], &requests[..]] {
            peer.seal(0, &mut data, &[body], 0, &[]).unwrap();
            let mut incoming = Vec::new();
            client.receive(0, &mut data, &mut incoming).unwrap();
            assert!(incoming.is_empty());
        }
        for expected in [100, 100, 512] {
            let n = socket.recv(&mut out).unwrap();
            assert_eq!(n, expected);
            let frame = peer.open(0, &mut out[..n]).unwrap();
            assert_eq!(&frame.body[..5], &[5, 1, 2, 3, 4]);
            assert_eq!(number(&frame.body[5..]), n);
            assert!(frame.body[7..].iter().all(|&b| b == 0));
            assert!(frame.fields.is_empty());
        }
        assert_eq!(client.probe_budget, PROBES_PER_SECOND - 3);
        client.probe_budget = 1;
        client.probe_reset = Instant::now() + Duration::from_secs(1);
        peer.seal(0, &mut data, &[&requests], 0, &[]).unwrap();
        client.receive(0, &mut data, &mut Vec::new()).unwrap();
        assert_eq!(socket.recv(&mut out).unwrap(), 100);
        assert_eq!(client.probe_budget, 0);
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv(&mut out).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        // With only room for the carry declaration it still rides on DATA.
        client.transmit(&[7; 470]).unwrap();
        socket.set_nonblocking(false).unwrap();
        let n = socket.recv(&mut out).unwrap();
        assert_eq!(n, 512);
        assert_eq!(
            peer.open(0, &mut out[..n]).unwrap().fields,
            [0x12, 3, 0, 1, 1]
        );
    }

    #[test]
    fn tsubasa_declarations_reports_and_size_limits_follow_the_authenticated_session() {
        let (mut client, socket, mut peer) = pair();
        let mut buf = [0; 2048];
        client.maintain().unwrap();
        let n = socket.recv(&mut buf).unwrap();
        let frame = peer.open(0, &mut buf[..n]).unwrap();
        assert_eq!(frame.body, [0xc3]);
        let mut fields = frame.fields;
        assert_eq!(field(&mut fields).unwrap(), (0x12, &[0, 1, 1][..]));
        assert_eq!(
            field(&mut fields).unwrap(),
            (0x11, &[0, 1, 0, 0, 0, 0, 4, 176][..])
        );
        assert_eq!(
            field(&mut fields).unwrap(),
            (0x14, &[0, 1, 10, 9, 1, 2, 32][..])
        );
        let (tag, v6) = field(&mut fields).unwrap();
        assert_eq!(tag, 0x15);
        assert_eq!(
            &v6[2..18],
            &"fd09::2".parse::<std::net::Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(v6[18], 128);
        assert!(fields.is_empty());

        let mut packet = vec![];
        let values = [
            2, 12, 0x12, 0, 1, 0x11, 0, 1, 0x14, 0, 1, 0x15, 0, 1, 0x11, 8, 0, 2, 0, 70, 0, 150, 2,
            0, 0x17, 6, 0, 1, 0, 3, 208, 144,
        ];
        peer.seal(0, &mut packet, &[&[0x43]], 0, &values).unwrap();
        let mut duplicate = packet.clone();
        let mut incoming = Vec::new();
        client.receive(0, &mut packet, &mut incoming).unwrap();
        client.receive(0, &mut duplicate, &mut incoming).unwrap();
        assert!(incoming.is_empty());
        assert!(client.declarations.is_empty());
        assert_eq!(client.report_interval, Duration::from_millis(250));
        assert_eq!(client.sizes.limit, 512);
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(n, 151);
        let mut fields = peer.open(0, &mut buf[..n]).unwrap().fields;
        assert_eq!(
            field(&mut fields).unwrap(),
            (2, &[0x11, 0, 2, 0x17, 0, 1][..])
        );
        let (tag, report) = field(&mut fields).unwrap();
        assert_eq!((tag, report.len(), report[0]), (1, 37, 0));
        assert_eq!(&report[1..9], &0u64.to_be_bytes());
        assert_eq!(&report[9..17], &1u64.to_be_bytes());
        assert_eq!(&report[17..25], &(packet.len() as u64).to_be_bytes());
        assert!(fields.is_empty());

        peer.seal(
            0,
            &mut packet,
            &[&[0]],
            0,
            &[0x11, 8, 0, 1, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
        client.receive(0, &mut packet, &mut Vec::new()).unwrap();
        assert_eq!(client.sizes.limit, 512);
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(
            peer.open(0, &mut buf[..n]).unwrap().fields,
            &[2, 3, 0x11, 0, 2]
        );
        client.transmit(&[7; 1280]).unwrap();
        let mut pending = Vec::new();
        for i in 0..3 {
            let n = socket.recv(&mut buf).unwrap();
            assert!(n <= 512 && !(70..=150).contains(&n));
            let frame = peer.open(0, &mut buf[..n]).unwrap();
            let datagram = decode(frame.body, &mut pending, 1280);
            assert_eq!(datagram, (i == 2).then(|| vec![7; 1280]));
        }
        assert!(pending.is_empty());
        assert!(client.transmit(&[0; 1281]).is_err());
        assert!(Sizes::new(80, 512, 512).is_err());
        assert_eq!(Sizes::new(401, 700, 512).unwrap().limit, 400);
    }

    #[test]
    fn tsubasa_closes_only_on_the_current_network_and_expires_silent_peers() {
        let (mut client, socket, mut peer) = pair();
        let mut packet = Vec::new();
        peer.seal(0, &mut packet, &[&[3]], 0, &[2, 255]).unwrap();
        let mut incoming = Vec::new();
        client.receive(0, &mut packet, &mut incoming).unwrap();
        assert!(incoming.is_empty());
        assert_eq!(client.paths[0].packets, 0);
        peer.seal(0, &mut packet, &[&[3, 2, 1]], 0, &[]).unwrap();
        assert!(client.receive(0, &mut packet, &mut incoming).is_err());
        client.heard -= Duration::from_secs(90);
        assert!(client.maintain().is_err());
        let network = crate::common::socket::transport::begin_dial();
        let link =
            super::super::IpLink::new("10.9.1.2".parse().unwrap(), 1280, network.wrapping_sub(1));
        super::super::drive(&link, client).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut buf = [0; 128];
        assert_eq!(
            socket.recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let (client, socket, mut peer) = pair();
        let link = super::super::IpLink::new("10.9.1.2".parse().unwrap(), 1280, network);
        link.stop();
        super::super::drive(&link, client).unwrap();
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(peer.open(0, &mut buf[..n]).unwrap().body, [3, 2, 0]);
    }

    #[test]
    fn fragments_require_complete_disjoint_ranges_with_matching_identity() {
        let mut pending = Vec::new();
        let mut part = [2, 0, 1, 0, 0, 0, 1, 0, 2, 0, 4, 0, 2, 3, 4];
        assert!(decode(&part, &mut pending, 4).is_none());
        assert!(decode(&part, &mut pending, 4).is_none());
        part[8] = 1;
        assert!(decode(&part, &mut pending, 4).is_none());
        part[8] = 0;
        part[13..].copy_from_slice(&[1, 2]);
        assert_eq!(decode(&part, &mut pending, 4).unwrap(), [1, 2, 3, 4]);
        for n in 0..part.len() {
            assert!(decode(&part[..n], &mut pending, 4).is_none());
        }
        for id in 0..=255 {
            part[2] = id;
            assert!(decode(&part, &mut pending, 4).is_none());
        }
        assert_eq!(pending.len(), MAX_ASSEMBLIES);
    }
}
