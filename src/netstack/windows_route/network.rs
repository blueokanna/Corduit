//! Read the active default routes and their resolvers before Wintun takes over.
use super::native::Route;
use ipnet::Ipv4Net;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::{IpHelper as ip, Ndis};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
};
use windows::core::PCWSTR;

pub(super) fn interface_luid(name: &str) -> Result<Ndis::NET_LUID_LH, String> {
    let alias: Vec<_> = name.encode_utf16().chain([0]).collect();
    let mut luid = Ndis::NET_LUID_LH::default();
    // SAFETY: the terminated alias and output value live throughout the call.
    unsafe {
        ip::ConvertInterfaceAliasToLuid(PCWSTR(alias.as_ptr()), &mut luid)
            .ok()
            .map_err(|e| format!("Cannot find adapter {name}: {e}"))?;
    }
    Ok(luid)
}

pub(crate) fn interface_index(name: &str) -> Result<u32, String> {
    let luid = interface_luid(name)?;
    // SAFETY: the alias lookup initializes the entire LUID.
    super::native::index(unsafe { luid.Value })
}

struct Adapter {
    indices: [u32; 2],
    metrics: [u32; 2],
    virtual_tunnel: bool,
    dns: Vec<SocketAddr>,
}

#[derive(Debug)]
pub(crate) struct Network {
    pub(super) v4: Option<(u32, Ipv4Addr)>,
    pub(super) v6: Option<u32>,
    pub(super) gateway6: Ipv6Addr,
    pub(super) multicast: Option<Route>,
    pub(crate) dns: Vec<SocketAddr>,
}

impl Network {
    pub(crate) fn has_ipv6(&self) -> bool {
        self.v6.is_some()
    }

    pub(crate) fn dual_stack(&self) -> bool {
        self.v4.is_some() && self.v6.is_some()
    }

    pub(crate) fn supports(&self, address: IpAddr) -> bool {
        !address.is_unspecified()
            && !address.is_multicast()
            && (address.is_loopback()
                || match address {
                    IpAddr::V4(_) => self.v4.is_some(),
                    IpAddr::V6(_) => self.v6.is_some(),
                })
    }

    pub(crate) fn snapshot(tun: &str) -> Result<Self, String> {
        Self::snapshot_for(tun, None)
    }

    pub(crate) fn snapshot_for(tun: &str, egress: Option<&str>) -> Result<Self, String> {
        let egress = egress.map(str::to_owned);
        static BUSY: AtomicBool = AtomicBool::new(false);
        let name = tun.to_owned();
        Self::discover(&BUSY, Duration::from_secs(3), move || {
            read_network(&name, egress.as_deref())
        })
    }

    fn discover(
        busy: &'static AtomicBool,
        timeout: Duration,
        query: impl FnOnce() -> Result<Self, String> + Send + 'static,
    ) -> Result<Self, String> {
        struct Reservation(&'static AtomicBool);
        impl Drop for Reservation {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        if busy.swap(true, Ordering::Acquire) {
            return Err("Windows network discovery is still running".into());
        }
        // A stalled system call must neither hold the lifecycle lock indefinitely
        // nor accumulate detached threads across repeated startup attempts.
        let reservation = Reservation(busy);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("tun-network-snapshot".into())
            .spawn(move || {
                let result = query();
                drop(reservation);
                let _ = tx.send(result);
            })
            .map_err(|error| error.to_string())?;
        rx.recv_timeout(timeout)
            .map_err(|e| format!("Windows network discovery failed: {e}"))?
    }
}

// SAFETY: the caller supplies a live address from GetAdaptersAddresses.
unsafe fn dns_server(address: SOCKET_ADDRESS, index: u32) -> Option<SocketAddr> {
    let ptr = address.lpSockaddr;
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if ptr.is_null() || len < size_of::<SOCKADDR_IN>() {
        return None;
    }
    let server = match unsafe { ptr.read_unaligned().sa_family } {
        AF_INET => {
            let raw = unsafe {
                ptr.cast::<SOCKADDR_IN>()
                    .read_unaligned()
                    .sin_addr
                    .S_un
                    .S_addr
            };
            SocketAddr::from((raw.to_ne_bytes(), 53))
        }
        AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
            let value = unsafe { ptr.cast::<SOCKADDR_IN6>().read_unaligned() };
            let addr = Ipv6Addr::from(unsafe { value.sin6_addr.u.Byte });
            let scope = unsafe { value.Anonymous.sin6_scope_id };
            let scope = if addr.is_unicast_link_local() && scope == 0 {
                index
            } else {
                scope
            };
            SocketAddr::V6(SocketAddrV6::new(addr, 53, 0, scope))
        }
        _ => return None,
    };
    let ip = server.ip().to_canonical();
    (!ip.is_unspecified()
        && !ip.is_multicast()
        && ip != Ipv4Addr::BROADCAST
        && ip != Ipv4Addr::new(198, 18, 0, 2))
    .then_some(server)
}

fn adapters(tun: &str) -> Result<Vec<Adapter>, String> {
    type Address = ip::IP_ADAPTER_ADDRESSES_LH;
    type DnsServer = ip::IP_ADAPTER_DNS_SERVER_ADDRESS_XP;
    let flags = ip::GAA_FLAG_SKIP_UNICAST | ip::GAA_FLAG_SKIP_MULTICAST | ip::GAA_FLAG_SKIP_ANYCAST;
    let mut bytes = 15 * 1024u32;
    for _ in 0..3 {
        let capacity = bytes as usize;
        if !(size_of::<Address>()..=4 * 1024 * 1024).contains(&capacity) {
            return Err("Unexpected Windows adapter buffer size".into());
        }
        let mut storage =
            vec![MaybeUninit::<Address>::uninit(); capacity.div_ceil(size_of::<Address>())];
        let mut ptr = storage.as_mut_ptr().cast::<Address>();
        let start = ptr.addr();
        // SAFETY: storage has the alignment of Address and at least capacity bytes.
        let code = unsafe {
            ptr.cast::<u8>().write_bytes(0, capacity);
            ip::GetAdaptersAddresses(AF_UNSPEC.0.into(), flags, None, Some(ptr), &mut bytes)
        };
        if code == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if code != ERROR_SUCCESS.0 {
            return Err(format!("GetAdaptersAddresses failed with code {code}"));
        }
        let len = bytes as usize;
        if len > capacity {
            return Err("Windows adapter data exceeds its buffer".into());
        }
        let offset = |addr: usize, size: usize| {
            let offset = addr.checked_sub(start)?;
            (size <= len.checked_sub(offset)?).then_some(offset)
        };
        let mut budget = len / size_of::<DnsServer>();
        let mut result = Vec::new();
        // SAFETY: IP Helper specifies the structures in the initialized buffer.
        // Check each pointer and bound traversal before reading a foreign record.
        unsafe {
            while !ptr.is_null() {
                if budget == 0
                    || !ptr.is_aligned()
                    || offset(ptr.addr(), size_of::<Address>()).is_none()
                {
                    return Err("Invalid Windows adapter record".into());
                }
                budget -= 1;
                let adapter = &*ptr;
                let header = adapter.Anonymous1.Anonymous;
                if (header.Length as usize) < size_of::<Address>() {
                    return Err("Incomplete Windows adapter record".into());
                }
                ptr = adapter.Next;
                if adapter.OperStatus != Ndis::IfOperStatusUp
                    || adapter.IfType == ip::IF_TYPE_SOFTWARE_LOOPBACK
                {
                    continue;
                }
                let name = adapter.FriendlyName.0;
                if !name.is_null() {
                    let at = offset(name.addr(), size_of::<u16>())
                        .filter(|_| name.is_aligned())
                        .ok_or("Invalid Windows adapter name")?;
                    let end = (0..(len - at) / size_of::<u16>())
                        .find(|&index| name.add(index).read() == 0)
                        .ok_or("Unterminated Windows adapter name")?;
                    let units = std::slice::from_raw_parts(name, end);
                    if String::from_utf16(units).is_ok_and(|name| name.eq_ignore_ascii_case(tun)) {
                        continue;
                    }
                }
                let mut dns = Vec::new();
                let mut entry = adapter.FirstDnsServerAddress;
                while !entry.is_null() {
                    if budget == 0
                        || !entry.is_aligned()
                        || offset(entry.addr(), size_of::<DnsServer>()).is_none()
                    {
                        return Err("Invalid Windows DNS record".into());
                    }
                    budget -= 1;
                    let server = &*entry;
                    if (server.Anonymous.Anonymous.Length as usize) < size_of::<DnsServer>() {
                        return Err("Incomplete Windows DNS record".into());
                    }
                    let socket = server.Address.lpSockaddr;
                    if usize::try_from(server.Address.iSockaddrLength)
                        .is_ok_and(|size| offset(socket.addr(), size).is_some())
                        && let Some(addr) = dns_server(server.Address, adapter.Ipv6IfIndex)
                    {
                        dns.push(addr);
                    }
                    entry = server.Next;
                }
                result.push(Adapter {
                    indices: [header.IfIndex, adapter.Ipv6IfIndex],
                    metrics: [adapter.Ipv4Metric, adapter.Ipv6Metric],
                    virtual_tunnel: matches!(
                        adapter.IfType,
                        ip::IF_TYPE_PROP_VIRTUAL | ip::IF_TYPE_TUNNEL
                    ),
                    dns,
                });
            }
        }
        return Ok(result);
    }
    Err("Windows adapter list changed repeatedly during startup".into())
}

fn read_network(tun: &str, egress: Option<&str>) -> Result<Network, String> {
    let adapters = adapters(tun)?;
    let requested = egress.map(interface_index).transpose()?;
    struct Table(*mut ip::MIB_IPFORWARD_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: the successful query transferred ownership of one table.
            unsafe { ip::FreeMibTable(self.0.cast()) };
        }
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: raw is an out parameter, used only after the query succeeds.
    unsafe { ip::GetIpForwardTable2(AF_UNSPEC, &mut raw) }
        .ok()
        .map_err(|e| e.to_string())?;
    if raw.is_null() {
        return Err("Missing Windows route table".into());
    }
    let table = Table(raw);
    let count = unsafe { (*table.0).NumEntries } as usize;
    if count > isize::MAX as usize / size_of::<ip::MIB_IPFORWARD_ROW2>() {
        return Err("Windows route table exceeds addressable memory".into());
    }
    // SAFETY: Table is a variable-length array with NumEntries initialized rows.
    let rows = unsafe {
        let first = std::ptr::addr_of!((*table.0).Table).cast::<ip::MIB_IPFORWARD_ROW2>();
        std::slice::from_raw_parts(first, count)
    };
    select(&adapters, rows, requested)
}

const MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 0);

fn ipv4(addr: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    // SAFETY: The family field is common to all initialized variants.
    (unsafe { addr.si_family } == AF_INET)
        .then(|| Ipv4Addr::from(unsafe { addr.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes()))
}

fn multicast_route(adapters: &[Adapter], rows: &[ip::MIB_IPFORWARD_ROW2]) -> Option<Route> {
    // A second Wintun adapter often has a lower metric than Ethernet or Wi-Fi.
    // Prefer a LAN interface for discovery, retaining virtual-only hosts as a
    // fallback. Host routes are managed separately and are never candidates.
    let (_, row) = rows
        .iter()
        .filter_map(|row| {
            if row.Loopback != 0
                || row.ValidLifetime == 0
                || row.DestinationPrefix.PrefixLength != 4
            {
                return None;
            }
            let adapter = adapters
                .iter()
                .find(|a| a.indices[0] != 0 && a.indices[0] == row.InterfaceIndex)?;
            let dst = ipv4(&row.DestinationPrefix.Prefix)?;
            Ipv4Net::new(dst, 4).ok()?.contains(&MULTICAST).then_some((
                (
                    adapter.virtual_tunnel,
                    u64::from(row.Metric) + u64::from(adapter.metrics[0]),
                ),
                row,
            ))
        })
        .min_by_key(|(cost, _)| *cost)?;
    Some(Route {
        prefix: Ipv4Net::new(MULTICAST, 4).ok()?.into(),
        // SAFETY: IP Helper fills the entire LUID on each returned row.
        interface: unsafe { row.InterfaceLuid.Value },
        via: ipv4(&row.NextHop)?.into(),
    })
}

fn select(
    adapters: &[Adapter],
    rows: &[ip::MIB_IPFORWARD_ROW2],
    requested: Option<u32>,
) -> Result<Network, String> {
    let mut costs = [u64::MAX; 2];
    let mut selected = [None; 2];
    let mut gateway = Ipv4Addr::UNSPECIFIED;
    let mut gateway6 = Ipv6Addr::UNSPECIFIED;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0
            || row.Loopback != 0
            || row.ValidLifetime == 0
            || row.InterfaceIndex == 0
        {
            continue;
        }
        // SAFETY: si_family is the common discriminant of SOCKADDR_INET.
        let family = match unsafe { row.DestinationPrefix.Prefix.si_family } {
            AF_INET => 0,
            AF_INET6 => 1,
            _ => continue,
        };
        let Some(adapter) = adapters.iter().find(|a| {
            a.indices[family] == row.InterfaceIndex
                && requested.is_none_or(|index| a.indices.contains(&index))
        }) else {
            continue;
        };
        let cost = u64::from(row.Metric) + u64::from(adapter.metrics[family]);
        if cost >= costs[family] {
            continue;
        }
        if family == 0 {
            let Some(next_hop) = ipv4(&row.NextHop) else {
                continue;
            };
            gateway = next_hop;
        } else {
            // SAFETY: check the address family before reading the next-hop union.
            if unsafe { row.NextHop.si_family } != AF_INET6 {
                continue;
            }
            gateway6 = Ipv6Addr::from(unsafe { row.NextHop.Ipv6.sin6_addr.u.Byte });
        }
        costs[family] = cost;
        selected[family] = Some(adapter);
    }
    if selected.iter().all(Option::is_none) {
        return Err("No active physical default route for Windows TUN".into());
    }
    let mut network = Network {
        v4: selected[0].map(|a| (a.indices[0], gateway)),
        v6: selected[1].map(|a| a.indices[1]),
        gateway6,
        multicast: multicast_route(adapters, rows),
        dns: Vec::new(),
    };
    for (family, adapter) in selected.into_iter().enumerate() {
        if let Some(adapter) = adapter {
            for &addr in &adapter.dns {
                if let SocketAddr::V6(v6) = addr
                    && v6.scope_id() != 0
                    && Some(v6.scope_id()) != network.v6
                {
                    continue;
                }
                if usize::from(addr.is_ipv6()) == family && !network.dns.contains(&addr) {
                    network.dns.push(addr);
                }
            }
        }
    }
    Ok(network)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(index: u32, metric: u32, ipv6: bool) -> ip::MIB_IPFORWARD_ROW2 {
        let mut row = ip::MIB_IPFORWARD_ROW2 {
            InterfaceIndex: index,
            Metric: metric,
            ValidLifetime: u32::MAX,
            ..Default::default()
        };
        row.DestinationPrefix.Prefix.si_family = if ipv6 { AF_INET6 } else { AF_INET };
        let mut gateway = SOCKADDR_IN {
            sin_family: AF_INET,
            ..Default::default()
        };
        gateway.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
        if ipv6 {
            let mut hop = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            hop.sin6_addr.u.Byte = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
            row.NextHop.Ipv6 = hop;
        } else {
            row.NextHop.Ipv4 = gateway;
        }
        row
    }

    #[test]
    fn family_metrics_choose_independent_routes_and_resolvers() {
        let v4 = "192.0.2.53:53".parse().unwrap();
        let v6 = "[2001:db8::53]:53".parse().unwrap();
        let adapters = [
            Adapter {
                indices: [7, 9],
                metrics: [1, 30],
                virtual_tunnel: false,
                dns: vec![v4, v4],
            },
            Adapter {
                indices: [8, 10],
                metrics: [30, 1],
                virtual_tunnel: false,
                dns: vec![
                    v6,
                    "[fe80::1%9]:53".parse().unwrap(),
                    "[fe80::1%10]:53".parse().unwrap(),
                ],
            },
        ];
        let mut expired = route(9, 0, true);
        expired.ValidLifetime = 0;
        let mut tunnel = route(8, 0, false);
        tunnel.DestinationPrefix.PrefixLength = 1;
        let rows = [
            route(7, 10, false),
            route(8, 1, false),
            route(9, 1, true),
            route(10, 10, true),
            expired,
            tunnel,
        ];
        let network = select(&adapters, &rows, None).unwrap();
        assert_eq!(network.v4, Some((7, Ipv4Addr::new(192, 0, 2, 1))));
        assert_eq!(network.v6, Some(10));
        assert_eq!(network.gateway6, "fe80::1".parse::<Ipv6Addr>().unwrap());
        let scoped = "[fe80::1%10]:53".parse().unwrap();
        assert_eq!(network.dns, [v4, v6, scoped]);
        let only_v6 = select(&adapters, &rows[3..], None).unwrap();
        assert_eq!(only_v6.dns, [v6, scoped]);
        assert!(!only_v6.supports(v4.ip()));
        assert!(only_v6.supports(v6.ip()));
        assert!(select(&adapters, &rows[4..], None).is_err());
    }

    #[test]
    fn localsend_follows_the_original_multicast_egress() {
        let mut adapters = [
            Adapter {
                indices: [7, 0],
                metrics: [30, 0],
                virtual_tunnel: false,
                dns: Vec::new(),
            },
            Adapter {
                indices: [8, 0],
                metrics: [10, 0],
                virtual_tunnel: false,
                dns: Vec::new(),
            },
        ];
        let multicast = |index| {
            let mut row = route(index, 256, false);
            row.InterfaceLuid.Value = u64::from(index);
            row.DestinationPrefix.PrefixLength = 4;
            let mut dst = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            dst.sin_addr.S_un.S_addr = u32::from_ne_bytes([224, 0, 0, 0]);
            row.DestinationPrefix.Prefix.Ipv4 = dst;
            row.NextHop.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            row
        };
        let mut rows = [route(7, 1, false), multicast(7), multicast(8)];
        let selected = select(&adapters, &rows, Some(7)).unwrap();
        assert_eq!(selected.v4.unwrap().0, 7);
        assert_eq!(
            selected.multicast,
            Some(Route {
                interface: 8,
                prefix: "224.0.0.0/4".parse().unwrap(),
                via: Ipv4Addr::UNSPECIFIED.into(),
            })
        );
        adapters[1].virtual_tunnel = true;
        assert_eq!(multicast_route(&adapters, &rows).unwrap().interface, 7);
        assert_eq!(multicast_route(&adapters, &rows[2..]).unwrap().interface, 8);
        adapters[1].virtual_tunnel = false;
        rows[2].DestinationPrefix.PrefixLength = 32;
        assert_eq!(multicast_route(&adapters, &rows).unwrap().interface, 7);
    }

    #[test]
    fn dns_excludes_the_tunnel_and_preserves_link_local_scope() {
        let mut v4 = SOCKADDR_IN {
            sin_family: AF_INET,
            ..Default::default()
        };
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes([198, 18, 0, 2]);
        let mut v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            ..Default::default()
        };
        v6.sin6_addr.u.Byte = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        let tunnel = SOCKET_ADDRESS {
            lpSockaddr: (&raw mut v4).cast(),
            iSockaddrLength: size_of::<SOCKADDR_IN>() as i32,
        };
        let mut scoped = SOCKET_ADDRESS {
            lpSockaddr: (&raw mut v6).cast(),
            iSockaddrLength: size_of::<SOCKADDR_IN6>() as i32,
        };
        // SAFETY: both addresses point to live stack values of the declared family.
        unsafe {
            assert!(dns_server(tunnel, 5).is_none());
            assert_eq!(
                dns_server(scoped, 9),
                Some("[fe80::1%9]:53".parse().unwrap())
            );
            scoped.iSockaddrLength -= 1;
            assert!(dns_server(scoped, 9).is_none());
        }
    }

    #[test]
    fn stalled_discovery_expires_without_spawning_more_workers() {
        static BUSY: AtomicBool = AtomicBool::new(false);
        let (resume, gate) = std::sync::mpsc::channel();
        let result = Network::discover(&BUSY, Duration::from_millis(20), move || {
            let _ = gate.recv();
            Err("released".into())
        });
        assert!(result.unwrap_err().contains("discovery failed"));
        assert!(
            Network::discover(&BUSY, Duration::from_secs(1), || panic!())
                .unwrap_err()
                .contains("still running")
        );
        resume.send(()).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(2);
        while BUSY.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn native_snapshot_reads_local_tables_without_changing_them() {
        match Network::snapshot("Corduit") {
            Ok(network) => {
                assert!(network.v4.is_some() || network.v6.is_some());
                assert!(
                    network
                        .dns
                        .iter()
                        .all(|s| network.supports(s.ip()) && s.port() == 53)
                );
            }
            Err(error) => assert!(
                error.contains("No active physical default route")
                    || error == "GetAdaptersAddresses failed with code 232",
                "{error}"
            ),
        }
    }
}
