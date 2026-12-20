//! RFC 9484 §4.7. Parse the entire replacement before publishing it.
use super::{Error, IpAddr, Result, unicast};
use courierust::courierust_quic::varint;
use std::collections::HashSet;

const REQUEST: u64 = 1;
const MAX_PEER_REQUESTS: usize = 1024;
const MAX_ROUTES: usize = 4096;

pub(super) struct Control {
    v6: bool,
    peer_ids: HashSet<u64>,
    pub(super) local: Option<IpAddr>,
    pub(super) routes: Option<Routes>,
}

fn invalid() -> Error {
    Error::protocol("Malformed CONNECT-IP control capsule")
}

fn integer(input: &mut &[u8]) -> Result<u64> {
    let (id, n) = varint::decode(input).map_err(|_| invalid())?;
    *input = &input[n..];
    Ok(id)
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = input.split_first_chunk::<N>().ok_or_else(invalid)?;
    *input = rest;
    Ok(*field)
}

fn address(input: &mut &[u8], version: u8) -> Result<IpAddr> {
    match version {
        4 => Ok(take::<4>(input)?.into()),
        6 => Ok(take::<16>(input)?.into()),
        _ => Err(invalid()),
    }
}

fn prefix(input: &mut &[u8]) -> Result<(u64, ipnet::IpNet)> {
    let id = integer(input)?;
    let [version] = take(input)?;
    let ip = address(input, version)?;
    let [len] = take(input)?;
    let network = ipnet::IpNet::new(ip, len).map_err(|_| invalid())?;
    if ip != network.network() {
        return Err(invalid());
    }
    Ok((id, network))
}

fn unspecified(out: &mut Vec<u8>, id: u64, v6: bool) {
    out.extend(varint::encode(id));
    out.push(if v6 { 6 } else { 4 });
    out.resize(out.len() + if v6 { 16 } else { 4 }, 0);
    out.push(if v6 { 128 } else { 32 });
}

pub(super) fn datagram(mut body: &[u8]) -> Result<Option<&[u8]>> {
    Ok((integer(&mut body)? == 0).then_some(body))
}

impl Control {
    pub(super) fn new(v6: bool) -> Self {
        Self {
            v6,
            peer_ids: HashSet::new(),
            local: None,
            routes: None,
        }
    }

    pub(super) fn request(&self) -> Vec<u8> {
        let mut bytes = vec![2, if self.v6 { 19 } else { 7 }];
        unspecified(&mut bytes, REQUEST, self.v6);
        bytes
    }

    pub(super) fn update(&mut self, kind: u64, mut body: &[u8]) -> Result<Option<Vec<u8>>> {
        match kind {
            1 => {
                let mut selected = None;
                let mut denied = false;
                while !body.is_empty() {
                    let (id, network) = prefix(&mut body)?;
                    let ip = network.addr();
                    if id != 0 && (id != REQUEST || ip.is_ipv6() != self.v6) {
                        return Err(invalid());
                    }
                    if ip.is_ipv6() != self.v6 {
                        continue;
                    }
                    if ip.is_unspecified() && network.prefix_len() == network.max_prefix_len() {
                        denied |= id == REQUEST;
                        continue;
                    }
                    if let Some(local) = self.local.filter(|ip| network.contains(ip)) {
                        selected = Some(local);
                    } else if selected.is_none() {
                        // Use one host within a delegated prefix. Never extend
                        // this assignment to other devices or the host OS.
                        let candidate = if network.prefix_len() == network.max_prefix_len() {
                            ip
                        } else {
                            match ip {
                                IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) + 1).into()),
                                IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) + 1).into()),
                            }
                        };
                        if unicast(candidate) {
                            selected = Some(candidate);
                        }
                    }
                }
                if denied && selected.is_none() {
                    return Err(Error::network("CONNECT-IP address request denied"));
                }
                self.local = selected;
            }
            2 => {
                // A client does not delegate its own networks to the peer.
                // Every request still needs an explicit negative assignment.
                if body.is_empty() {
                    return Err(invalid());
                }
                let mut reply = Vec::with_capacity(body.len());
                while !body.is_empty() {
                    let (id, net) = prefix(&mut body)?;
                    if id == 0
                        || self.peer_ids.len() == MAX_PEER_REQUESTS
                        || !self.peer_ids.insert(id)
                    {
                        return Err(invalid());
                    }
                    unspecified(&mut reply, id, net.addr().is_ipv6());
                }
                let mut bytes = vec![1];
                bytes.extend(varint::encode(reply.len() as u64));
                bytes.extend(reply);
                return Ok(Some(bytes));
            }
            3 => self.routes = Some(Routes::parse(body)?),
            _ => (),
        }
        Ok(None)
    }
}

struct Range {
    first: IpAddr,
    last: IpAddr,
    protocol: u8,
}
pub(super) struct Routes(Vec<Range>);

impl Routes {
    fn parse(mut input: &[u8]) -> Result<Self> {
        let mut ranges: Vec<Range> = Vec::new();
        let mut unrestricted = 0..0;
        while !input.is_empty() {
            let [version] = take(&mut input)?;
            let first = address(&mut input, version)?;
            let last = address(&mut input, version)?;
            let [protocol] = take(&mut input)?;
            if last < first
                || ranges.len() == MAX_ROUTES
                || ranges.last().is_some_and(|prev| {
                    (prev.last.is_ipv6(), prev.protocol, prev.last)
                        >= (first.is_ipv6(), protocol, first)
                })
            {
                return Err(invalid());
            }
            // The protocol-zero group precedes the other groups of this
            // family. Its intervals must be disjoint from every one of them.
            if ranges
                .last()
                .is_none_or(|r| r.first.is_ipv6() != first.is_ipv6())
            {
                unrestricted = ranges.len()..ranges.len();
            }
            if protocol == 0 {
                unrestricted.end += 1;
            } else {
                let any = &ranges[unrestricted.clone()];
                let i = any.partition_point(|r| r.last < first);
                if any.get(i).is_some_and(|r| r.first <= last) {
                    return Err(invalid());
                }
            }
            ranges.push(Range {
                first,
                last,
                protocol,
            });
        }
        Ok(Self(ranges))
    }

    pub(super) fn has_family(&self, v6: bool) -> bool {
        self.0
            .iter()
            .any(|r| r.first.is_ipv6() == v6 && matches!(r.protocol, 0 | super::TCP | super::UDP))
    }

    pub(super) fn allows(&self, remote: IpAddr, protocol: u8) -> bool {
        [0, protocol].into_iter().any(|p| {
            let key = (remote.is_ipv6(), p, remote);
            let i = self
                .0
                .partition_point(|r| (r.last.is_ipv6(), r.protocol, r.last) < key);
            self.0
                .get(i)
                .is_some_and(|r| r.protocol == p && r.first <= remote && remote <= r.last)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_requests_have_unique_ids_and_withdrawals_replace_assignments() {
        let mut ctrl = Control::new(false);
        assert_eq!(ctrl.request(), [2, 7, 1, 4, 0, 0, 0, 0, 32]);
        let mut request = vec![2, 19, 1, 6];
        request.extend([0; 16]);
        request.push(128);
        assert_eq!(Control::new(true).request(), request);
        let addr = [1, 4, 10, 0, 0, 2, 32];
        ctrl.update(1, &addr).unwrap();
        assert_eq!(ctrl.local, Some([10, 0, 0, 2].into()));
        ctrl.update(1, &[0, 4, 10, 0, 0, 0, 24]).unwrap();
        assert_eq!(ctrl.local, Some([10, 0, 0, 2].into()));
        for len in 1..addr.len() {
            assert!(ctrl.update(1, &addr[..len]).is_err());
        }
        for invalid in [
            [1, 4, 10, 0, 0, 1, 24],
            [0, 4, 10, 0, 0, 0, 33],
            [2, 4, 10, 0, 0, 2, 32],
            [1, 5, 10, 0, 0, 2, 32],
        ] {
            assert!(ctrl.update(1, &invalid).is_err());
        }
        assert_eq!(ctrl.local, Some([10, 0, 0, 2].into()));
        ctrl.update(1, &[]).unwrap();
        assert!(ctrl.local.is_none());
        assert!(ctrl.update(1, &[1, 4, 0, 0, 0, 0, 32]).is_err());
        assert!(ctrl.update(2, &[]).is_err());
        assert!(ctrl.update(2, &[0, 4, 0, 0, 0, 0, 32]).is_err());
        let request = [0x40, 65, 4, 10, 0, 0, 0, 24];
        assert_eq!(
            ctrl.update(2, &request).unwrap().unwrap(),
            [1, 8, 0x40, 65, 4, 0, 0, 0, 0, 32]
        );
        assert!(ctrl.update(2, &request).is_err());
        assert!(ctrl.update(0x40, b"ignored").unwrap().is_none());
        assert!(datagram(&[1, 9]).unwrap().is_none());
        assert!(datagram(&[0x80]).is_err());
    }

    #[test]
    fn advertised_ranges_are_ordered_inclusive_and_replaced_atomically() {
        let mut ctrl = Control::new(false);
        let udp = [4, 10, 0, 0, 1, 10, 0, 0, 3, 17];
        let later_udp = [4, 10, 0, 0, 6, 10, 0, 0, 9, 17];
        let any = [4, 10, 0, 0, 4, 10, 0, 0, 5, 0];
        let tcp = [4, 10, 0, 0, 8, 10, 0, 0, 8, 6];
        let mut both = [any, tcp, udp, later_udp].concat();
        both.push(6);
        both.extend([0; 16]);
        both.extend([255; 16]);
        both.push(6);
        ctrl.update(3, &both).unwrap();
        let routes = ctrl.routes.as_ref().unwrap();
        for i in 0..=10 {
            let ip = [10, 0, 0, i].into();
            assert_eq!(routes.allows(ip, 17), (1..=9).contains(&i));
            assert_eq!(routes.allows(ip, 6), matches!(i, 4 | 5 | 8));
        }
        let v6 = "2001:db8::1".parse().unwrap();
        assert!(routes.allows(v6, 6));
        assert!(!routes.allows(v6, 17));
        for invalid in [
            [any, [4, 10, 0, 0, 1, 10, 0, 0, 4, 17]].concat(),
            [any, [4, 10, 0, 0, 5, 10, 0, 0, 8, 6]].concat(),
            [any, [4, 10, 0, 0, 1, 10, 0, 0, 9, 6]].concat(),
            [udp, udp].concat(),
            [udp, tcp].concat(),
            [4, 10, 0, 0, 7, 10, 0, 0, 6, 6].to_vec(),
            both[..both.len() - 1].to_vec(),
            [both.as_slice(), &udp].concat(),
        ] {
            assert!(ctrl.update(3, &invalid).is_err());
            assert!(ctrl.routes.as_ref().unwrap().allows(v6, 6));
        }
        ctrl.update(3, &[]).unwrap();
        assert!(!ctrl.routes.as_ref().unwrap().allows(v6, 6));
        assert!(ctrl.update(3, &vec![0; 65536]).is_err());
    }
}
