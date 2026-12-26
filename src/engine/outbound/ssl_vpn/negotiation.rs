//! HTTPS CONNECT is the authentication boundary. The response can end in the
//! middle of a CSTP record, so the caller retains the unread prefix.
use super::{Error, IpAddr, Options, Result, SocketAddr, connect_ip_unicast};
use crate::common::stream::SyncStream;
use crate::common::stream::handshake::Handshake;
use crate::engine::outbound::http::read_head;
use ipnet::IpNet;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Default, Debug)]
pub(super) enum Framing {
    #[default]
    Cstp,
    Gpst,
}

#[derive(Default, Debug)]
pub(super) struct Assignment {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub mtu: usize,
    pub dns: Vec<SocketAddr>,
    pub dpd: Option<Duration>,
    pub keepalive: Option<Duration>,
    pub lifetime: Option<Duration>,
    pub framing: Framing,
    pub routes: super::routes::Routes,
}

fn invalid() -> Error {
    Error::protocol("Invalid AnyConnect tunnel settings")
}

fn seconds(value: &str, timer: &mut Option<Duration>) -> Result<()> {
    if value.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    let seconds = value.parse::<u32>().map_err(|_| invalid())?;
    if seconds != 0 {
        let interval = Duration::from_secs(u64::from(seconds));
        *timer = Some(timer.map_or(interval, |old| old.min(interval)));
    }
    Ok(())
}

fn set<T: PartialEq>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.as_ref().is_some_and(|old| *old != value) {
        return Err(invalid());
    }
    *slot = Some(value);
    Ok(())
}

impl Assignment {
    pub fn accepts(&self, ip: IpAddr) -> bool {
        connect_ip_unicast(ip)
            && self.routes.allows(ip)
            && match ip {
                IpAddr::V4(addr) => self.ipv4.is_some_and(|local| local != addr),
                IpAddr::V6(addr) => self.ipv6.is_some_and(|local| local != addr),
            }
    }

    pub fn finalize(&mut self) -> bool {
        if self.ipv4.is_none() && self.ipv6.is_none()
            || self.mtu < if self.ipv6.is_some() { 1280 } else { 576 }
        {
            return false;
        }
        self.routes.compile();
        let mut servers = std::mem::take(&mut self.dns);
        servers.retain(|s| self.accepts(s.ip()));
        self.dns = servers;
        true
    }

    fn parse(head: &str, requested: usize) -> Result<Self> {
        let mut assigned = Self::default();
        let mut mtu = None;
        for line in head
            .split("\r\n")
            .skip(1)
            .take_while(|line| !line.is_empty())
        {
            let (name, raw) = line.split_once(':').ok_or_else(invalid)?;
            if name.is_empty()
                || name.bytes().any(|b| !b.is_ascii_graphic())
                || raw.bytes().any(|b| b.is_ascii_control() && b != b'\t')
            {
                return Err(invalid());
            }
            let value = raw.trim_matches([' ', '\t']);
            let name = name.to_ascii_lowercase();
            match name.as_str() {
                "x-cstp-version" if value != "1" => return Err(invalid()),
                "transfer-encoding" | "content-encoding" | "x-cstp-content-encoding" => {
                    return Err(invalid());
                }
                "content-length" if value != "0" => return Err(invalid()),
                "x-cstp-address" | "x-cstp-address-ip6" => {
                    let (ip, bits) = value
                        .split_once('/')
                        .map_or((value, None), |(ip, bits)| (ip, Some(bits)));
                    let ip = ip.parse::<IpAddr>().map_err(|_| invalid())?;
                    if !connect_ip_unicast(ip)
                        || (ip.is_ipv4() && name.ends_with("-ip6"))
                        || bits.is_some_and(|s| {
                            !s.parse::<u8>()
                                .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
                        })
                    {
                        return Err(invalid());
                    }
                    match ip {
                        IpAddr::V4(ip) => set(&mut assigned.ipv4, ip)?,
                        IpAddr::V6(ip) => set(&mut assigned.ipv6, ip)?,
                    }
                }
                "x-cstp-mtu" => set(&mut mtu, value.parse::<u16>().map_err(|_| invalid())?)?,
                "x-cstp-split-include"
                | "x-cstp-split-include-ip6"
                | "x-cstp-split-exclude"
                | "x-cstp-split-exclude-ip6" => {
                    let net = if let Ok(net) = value.parse::<IpNet>() {
                        net
                    } else {
                        // Older gateways send an IPv4 netmask in dotted decimal.
                        let (ip, mask) = value.split_once('/').ok_or_else(invalid)?;
                        IpNet::with_netmask(
                            ip.parse().map_err(|_| invalid())?,
                            mask.parse().map_err(|_| invalid())?,
                        )
                        .map_err(|_| invalid())?
                    };
                    if name.ends_with("-ip6") && net.addr().is_ipv4() {
                        return Err(invalid());
                    }
                    assigned
                        .routes
                        .insert(net, name.starts_with("x-cstp-split-exclude"))
                        .ok_or_else(invalid)?;
                }
                "x-cstp-keepalive" => seconds(value, &mut assigned.keepalive)?,
                "x-cstp-dpd" => seconds(value, &mut assigned.dpd)?,
                "x-cstp-lease-duration"
                | "x-cstp-session-timeout"
                | "x-cstp-session-timeout-remaining"
                | "x-cstp-rekey-time" => seconds(value, &mut assigned.lifetime)?,
                "x-cstp-dns" | "x-cstp-dns-ip6" => {
                    let server = SocketAddr::new(value.parse().map_err(|_| invalid())?, 53);
                    if assigned.dns.len() < 8 && !assigned.dns.contains(&server) {
                        assigned.dns.push(server);
                    }
                }
                _ => (),
            }
        }
        assigned.mtu = requested.min(usize::from(mtu.ok_or_else(invalid)?));
        assigned.finalize().then_some(assigned).ok_or_else(invalid)
    }
}

pub(super) fn connect(
    stream: &mut dyn SyncStream,
    options: &Options,
    cookie: &str,
    end: Instant,
) -> Result<(Assignment, Vec<u8>)> {
    let host = options.authority();
    let mut io = Handshake { io: stream, end };
    let request = Zeroizing::new(format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {host}\r\n\
         User-Agent: AnyConnect compatible Corduit/{}\r\nCookie: webvpn={}\r\n\
         X-CSTP-Version: 1\r\nX-CSTP-Hostname: corduit\r\n\
         X-CSTP-MTU: {}\r\nX-CSTP-Address-Type: IPv6,IPv4\r\n\
         X-CSTP-Full-IPv6-Capability: true\r\n\r\n",
        env!("CARGO_PKG_VERSION"),
        cookie,
        options.mtu
    ));
    io.write_all(request.as_bytes())?;
    io.flush()?;
    drop(request);
    let mut settings = None;
    let prefix = read_head(&mut io, end, |status, head| {
        if matches!(status, 401 | 403) {
            return Err(Error::auth("AnyConnect session refused"));
        }
        if status != 200 {
            return Err(Error::protocol(format!(
                "AnyConnect CONNECT failed ({status})"
            )));
        }
        settings = Some(Assignment::parse(head, options.mtu)?);
        Ok(())
    })?;
    Ok((settings.ok_or_else(invalid)?, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honors_families_dns_mtu_and_earliest_deadline() {
        let parse = |extra: &str| {
            Assignment::parse(
                &format!("HTTP/1.1 200 OK\r\nx-cstp-mtu: 1500\r\n{extra}\r\n\r\n"),
                1400,
            )
        };
        let result = parse("X-CSTP-DNS: 10.0.0.1\r\nX-CSTP-DNS-IP6: fd00::1\r\nX-CSTP-Address-IP6: fd00::2/64\r\nX-CSTP-Session-Timeout: 7200\r\nX-CSTP-Rekey-Time: 0\r\nX-CSTP-Session-Timeout-Remaining: 90").unwrap();
        assert_eq!(result.mtu, 1400);
        assert_eq!(result.dns, ["[fd00::1]:53".parse::<SocketAddr>().unwrap()]);
        assert_eq!(result.lifetime, Some(Duration::from_secs(90)));
        for line in [
            "X-CSTP-Address: 10.0.0.3",
            "X-CSTP-MTU: 1280",
            "X-CSTP-Address-IP6: ::1",
            "X-CSTP-DPD: -1",
            "X-CSTP-Content-Encoding: deflate",
            "Transfer-Encoding: chunked",
            "X-CSTP-Address-IP6: fd00::1/129",
            "X-CSTP-Split-Exclude: 10.0.0.0/255.0.255.0",
            "X-CSTP-Split-Include-IP6: 10.0.0.0/8",
            "X-CSTP-Split-Exclude-IP6: fd00::1/129",
        ] {
            assert!(parse(&format!("X-CSTP-Address: 10.0.0.2\r\n{line}")).is_err());
        }
        assert!(parse("X-CSTP-Address: 127.0.0.1").is_err());
        assert!(parse("X-CSTP-DNS: 10.1.1.1").is_err());
    }
}
