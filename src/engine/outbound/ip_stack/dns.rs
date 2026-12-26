//! DNS through an authenticated IP link. Never resolve these names on the host.
use super::{CancellationToken, Error, Instant, IpAddr, IpLink, Result, SocketAddr, remaining};
use crate::engine::config::chain_options::compatible_peer;
use recurse_x::{Message, Name, RData, Rcode, RrClass, RrType, query::response_matches_query};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

const MAX_ALIASES: usize = 8;

pub(in crate::engine::outbound) fn resolve(
    servers: &[SocketAddr],
    link: &Arc<IpLink>,
    host: &str,
    deadline: Instant,
    token: &CancellationToken,
    allowed: impl Fn(IpAddr) -> bool,
) -> Result<IpAddr> {
    let name = Name::from_ascii(host).map_err(|_| Error::config("Invalid tunnel DNS hostname"))?;
    let (primary, secondary) = {
        let stack = link.stack.lock();
        (stack.local, stack.ipv6.map(IpAddr::V6))
    };
    let mut attempts = servers.len() * (1 + usize::from(secondary.is_some()));
    let mut failure = Error::network("Tunnel DNS returned no compatible address");
    for local in std::iter::once(primary).chain(secondary) {
        let kind = if local.is_ipv4() {
            RrType::A
        } else {
            RrType::AAAA
        };
        for &server in servers {
            if token.is_cancelled() {
                return Err(Error::network("Tunnel DNS cancelled"));
            }
            let budget = (remaining(deadline)? / (attempts as u32 + 1)).min(Duration::from_secs(3));
            attempts -= 1;
            let end = deadline.min(Instant::now() + budget);
            let reply = match query(link, server, &name, kind, end, token) {
                Ok(reply) => reply,
                Err(_) if token.is_cancelled() => {
                    return Err(Error::network("Tunnel DNS cancelled"));
                }
                Err(error) => {
                    failure = error;
                    continue;
                }
            };
            match reply.flags.rcode {
                Rcode::NOERROR => {
                    if let Some(ip) = address(&reply, &name, local, &allowed) {
                        return Ok(ip);
                    }
                    break;
                }
                Rcode::NXDOMAIN => return Err(Error::network("Tunnel DNS name does not exist")),
                _ => failure = Error::network("Tunnel DNS server rejected query"),
            }
        }
    }
    Err(failure)
}

fn address(
    reply: &Message,
    name: &Name,
    local: IpAddr,
    allowed: &impl Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    let mut owner = name;
    for _ in 0..=MAX_ALIASES {
        let mut alias = None;
        for record in &reply.answers {
            if record.class != RrClass::IN || &record.name != owner {
                continue;
            }
            let ip = match &record.rdata {
                RData::Cname(target) => {
                    alias = Some(target);
                    continue;
                }
                RData::A(ip) => IpAddr::V4(*ip),
                RData::Aaaa(ip) => IpAddr::V6(*ip),
                _ => continue,
            };
            if compatible_peer(local, ip) && allowed(ip) {
                return Some(ip);
            }
        }
        owner = alias?;
    }
    None
}

fn query(
    link: &Arc<IpLink>,
    server: SocketAddr,
    name: &Name,
    kind: RrType,
    end: Instant,
    token: &CancellationToken,
) -> Result<Message> {
    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(|_| Error::network("Tunnel DNS random ID unavailable"))?;
    let request = Message::query(u16::from_be_bytes(id), name.clone(), kind, true);
    let bytes = request
        .to_bytes()
        .map_err(|_| Error::protocol("Invalid tunnel DNS query"))?;
    let parse = |input: &[u8]| {
        Message::parse(input)
            .ok()
            .filter(|reply| response_matches_query(&request, reply))
            .ok_or_else(|| Error::protocol("Invalid tunnel DNS response"))
    };
    let udp = link.exchange_until(server, &bytes, end, Some(token))?;
    let reply = parse(&udp)?;
    if !reply.flags.tc {
        return Ok(reply);
    }

    // Truncated responses must stay in the tunnel and within the original budget.
    let mut tcp = link.tcp(server, end, token, Some(end))?;
    tcp.cancel_on(token);
    tcp.write_all(&(bytes.len() as u16).to_be_bytes())?;
    tcp.write_all(&bytes)?;
    let mut len = [0; 2];
    tcp.read_exact(&mut len)?;
    let mut wire = vec![0; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut wire)?;
    let reply = parse(&wire)?;
    if reply.flags.tc {
        return Err(Error::protocol("Truncated tunnel DNS TCP response"));
    }
    Ok(reply)
}
