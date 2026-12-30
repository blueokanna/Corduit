//! IP Helper route keys include the interface LUID, destination and next hop.
//! An adapter index may be reused, so never resolve it again during cleanup.
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::{IpHelper as ip, Ndis::NET_LUID_LH};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual,
    MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};

pub(in crate::netstack) fn luid(index: u32) -> Result<u64, String> {
    let mut id = NET_LUID_LH::default();
    // SAFETY: the API initializes the entire union on success.
    unsafe {
        ip::ConvertInterfaceIndexToLuid(index, &mut id)
            .ok()
            .map_err(|e| format!("Unknown interface {index}: {e}"))?;
        Ok(id.Value)
    }
}

pub(super) fn index(interface: u64) -> Result<u32, String> {
    let luid = NET_LUID_LH { Value: interface };
    let mut index = 0;
    // SAFETY: the initialized LUID and writable index live throughout the call.
    unsafe { ip::ConvertInterfaceLuidToIndex(&luid, &mut index) }
        .ok()
        .map_err(|e| format!("Cannot get Windows adapter index: {e}"))?;
    Ok(index)
}

pub(in crate::netstack) fn alias(index: u32) -> Result<String, String> {
    let id = NET_LUID_LH {
        Value: luid(index)?,
    };
    let mut name = [0; 257];
    // SAFETY: IP Helper receives the buffer length in UTF-16 code units.
    unsafe { ip::ConvertInterfaceLuidToAlias(&id, &mut name) }
        .ok()
        .map_err(|e| e.to_string())?;
    let len = name
        .iter()
        .position(|&c| c == 0)
        .ok_or("Unterminated interface alias")?;
    String::from_utf16(&name[..len]).map_err(|e| e.to_string())
}

pub(super) fn multicast_uses_adapter(
    destination: Ipv4Addr,
    interface: u64,
) -> Result<bool, String> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|error| error.to_string())?;
    // UDP connect selects a source using the real multicast path without sending data.
    socket
        .connect((destination, 53317))
        .map_err(|error| error.to_string())?;
    let source = socket.local_addr().map_err(|error| error.to_string())?.ip();
    let mut row = unicast(interface, source);
    // SAFETY: the row supplies a valid LUID and source address for the synchronous lookup.
    match unsafe { ip::GetUnicastIpAddressEntry(&mut row) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_NOT_FOUND => Ok(false),
        error => Err(format!(
            "Cannot query Windows multicast source ({})",
            error.0
        )),
    }
}

pub(super) fn best_ipv4_interface(destination: Ipv4Addr) -> Result<Option<u32>, String> {
    let mut index = 0;
    let address = u32::from_ne_bytes(destination.octets());
    // SAFETY: GetBestInterface takes an IPv4 address in network byte order and a writable index.
    WIN32_ERROR(unsafe { ip::GetBestInterface(address, &mut index) })
        .ok()
        .map_err(|e| format!("Cannot find Windows route to {destination}: {e}"))?;
    Ok((index != 0).then_some(index))
}

fn address(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(v4) => {
            let mut addr = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            SOCKADDR_INET { Ipv4: addr }
        }
        IpAddr::V6(v6) => {
            let mut addr = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            addr.sin6_addr.u.Byte = v6.octets();
            SOCKADDR_INET { Ipv6: addr }
        }
    }
}

fn removed(status: WIN32_ERROR) -> Result<(), String> {
    match status {
        ERROR_NOT_FOUND | ERROR_SUCCESS => Ok(()),
        error => Err(format!("IP Helper deletion failed ({})", error.0)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Route {
    pub prefix: IpNet,
    pub interface: u64,
    pub via: IpAddr,
}

impl Route {
    fn row(self) -> Result<ip::MIB_IPFORWARD_ROW2, String> {
        if self.interface == 0
            || self.prefix.addr().is_ipv4() != self.via.is_ipv4()
            || self.prefix != self.prefix.trunc()
        {
            return Err(format!("Invalid Windows route {self:?}"));
        }
        let mut row = ip::MIB_IPFORWARD_ROW2::default();
        // SAFETY: the output row is valid and exclusively borrowed.
        unsafe { ip::InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid.Value = self.interface;
        row.DestinationPrefix.Prefix = address(self.prefix.addr());
        row.DestinationPrefix.PrefixLength = self.prefix.prefix_len();
        row.NextHop = address(self.via);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = 1;
        Ok(row)
    }

    pub fn install(self, allow_existing: bool) -> Result<bool, String> {
        let row = self.row()?;
        // SAFETY: row contains fully initialized, same-family addresses. This
        // call fails on duplicates. No existing route is adopted or replaced.
        let status = unsafe { ip::CreateIpForwardEntry2(&row) };
        if allow_existing && matches!(status, ERROR_OBJECT_ALREADY_EXISTS | ERROR_ALREADY_EXISTS) {
            return Ok(false);
        }
        status
            .ok()
            .map_err(|e| format!("Cannot install {self:?}: {e}"))?;
        Ok(true)
    }

    pub fn remove(self) -> Result<(), String> {
        let mut row = self.row()?;
        // SAFETY: the row contains the original full key. IP Helper fills
        // current attributes on success and retains no pointer to the row.
        let result = unsafe { ip::GetIpForwardEntry2(&mut row) };
        if result == ERROR_NOT_FOUND {
            return Ok(());
        }
        result
            .ok()
            .map_err(|e| format!("Cannot inspect {self:?}: {e}"))?;
        if row.Metric != 1 || row.Protocol != MIB_IPPROTO_NETMGMT {
            tracing::warn!(?self, "Leaving externally modified Windows route intact");
            return Ok(());
        }
        // SAFETY: row is the initialized result of the matching lookup.
        removed(unsafe { ip::DeleteIpForwardEntry2(&row) }).map_err(|e| format!("{self:?}: {e}"))
    }
}

/// The Wintun gateway is normally its own local IPv4 address. Windows
/// represents that route as on-link. Preserve real next hops for other hosts.
pub(super) fn gateway(interface: u64, gateway: Ipv4Addr) -> Result<Ipv4Addr, String> {
    if gateway.is_unspecified() {
        return Ok(gateway);
    }
    let mut row = unicast(interface, gateway.into());
    // SAFETY: the LUID and address identify a single unicast entry.
    match unsafe { ip::GetUnicastIpAddressEntry(&mut row) } {
        ERROR_SUCCESS => Ok(Ipv4Addr::UNSPECIFIED),
        ERROR_NOT_FOUND => Ok(gateway),
        error => Err(format!("Cannot check TUN gateway ({})", error.0)),
    }
}

fn unicast(interface: u64, addr: IpAddr) -> ip::MIB_UNICASTIPADDRESS_ROW {
    let mut row = ip::MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: initialize the defaults before setting the unicast key.
    unsafe { ip::InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid.Value = interface;
    row.Address = address(addr);
    row
}

pub(in crate::netstack) struct OwnedAddress {
    row: ip::MIB_UNICASTIPADDRESS_ROW,
}

impl OwnedAddress {
    /// Reuse an existing compatible address without taking ownership of it.
    pub fn install(
        interface: u64,
        address: IpAddr,
        prefix: u8,
        owned: &mut Option<Self>,
    ) -> Result<(), String> {
        if owned.is_some() {
            return Err("Address cleanup still pending".into());
        }
        let mut row = unicast(interface, address);
        row.OnLinkPrefixLength = prefix;
        row.PrefixOrigin = IpPrefixOriginManual;
        row.SuffixOrigin = IpSuffixOriginManual;
        row.DadState = IpDadStatePreferred;
        // SAFETY: this row names a unicast address on a specific adapter.
        let status = unsafe { ip::CreateUnicastIpAddressEntry(&row) };
        match status {
            ERROR_SUCCESS => *owned = Some(Self { row }),
            ERROR_OBJECT_ALREADY_EXISTS | ERROR_ALREADY_EXISTS => (),
            error => {
                return Err(format!(
                    "Cannot add TUN address {address}/{prefix} ({})",
                    error.0
                ));
            }
        }
        // SAFETY: the lookup uses the same address and LUID. Record the
        // creation timestamp so that later recreation is distinguishable.
        unsafe { ip::GetUnicastIpAddressEntry(&mut row) }
            .ok()
            .map_err(|e| format!("Cannot inspect TUN address: {e}"))?;
        if row.OnLinkPrefixLength != prefix || row.SkipAsSource != 0 {
            return Err(format!("Incompatible TUN address {address}/{prefix}"));
        }
        if let Some(entry) = owned {
            entry.row = row;
        }
        Ok(())
    }

    pub fn remove(&self) -> Result<(), String> {
        let mut current = self.row;
        // SAFETY: the stored row is a copy, with no borrowed storage.
        let status = unsafe { ip::GetUnicastIpAddressEntry(&mut current) };
        if status == ERROR_NOT_FOUND {
            return Ok(());
        }
        status
            .ok()
            .map_err(|e| format!("Cannot inspect TUN address: {e}"))?;
        if !self.matches(&current) {
            tracing::warn!("Leaving externally changed TUN address intact");
            return Ok(());
        }
        // SAFETY: only the original LUID and address are submitted for deletion.
        removed(unsafe { ip::DeleteUnicastIpAddressEntry(&current) })
    }

    fn matches(&self, current: &ip::MIB_UNICASTIPADDRESS_ROW) -> bool {
        current.OnLinkPrefixLength == self.row.OnLinkPrefixLength
            && current.PrefixOrigin == self.row.PrefixOrigin
            && current.SuffixOrigin == self.row.SuffixOrigin
            && current.SkipAsSource == self.row.SkipAsSource
            && (self.row.CreationTimeStamp == 0
                || current.CreationTimeStamp == self.row.CreationTimeStamp)
    }
}

// Match native utun/Linux addressing, outside Tailscale's fd7a:115c:a1e0::/48.
pub(super) const TUN6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_keys_match_loopback_without_mutating_the_interface() {
        let id = luid(1).unwrap();
        assert_ne!(id, 0);
        assert_eq!(
            super::super::interface_index(&alias(1).unwrap()).unwrap(),
            1
        );
        assert_eq!(
            gateway(id, Ipv4Addr::LOCALHOST).unwrap(),
            Ipv4Addr::UNSPECIFIED
        );
        let other = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(gateway(id, other).unwrap(), other);
        let route = Route {
            interface: id,
            prefix: "192.0.2.0/24".parse().unwrap(),
            via: other.into(),
        };
        let v4 = route.row().unwrap();
        let v6 = Route {
            interface: id,
            prefix: "2001:db8::/32".parse().unwrap(),
            via: TUN6.into(),
        }
        .row()
        .unwrap();
        // SAFETY: the builder initializes these union variants from typed addresses.
        unsafe {
            assert_eq!(v4.InterfaceLuid.Value, id);
            assert_eq!(v4.InterfaceIndex, 0);
            assert_eq!(v4.DestinationPrefix.PrefixLength, 24);
            assert_eq!(
                v4.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
                [192, 0, 2, 0]
            );
            assert_eq!(
                v4.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                other.octets()
            );
            assert_eq!(v6.DestinationPrefix.PrefixLength, 32);
            assert_eq!(v6.NextHop.Ipv6.sin6_addr.u.Byte, TUN6.octets());
        }
        assert!(
            Route {
                via: TUN6.into(),
                ..route
            }
            .row()
            .is_err()
        );
        assert!(
            Route {
                prefix: "192.0.2.3/24".parse().unwrap(),
                ..route
            }
            .row()
            .is_err()
        );
    }

    #[test]
    fn recreated_or_modified_addresses_are_left_alone() {
        let mut row = unicast(1, TUN6.into());
        row.CreationTimeStamp = 12;
        row.OnLinkPrefixLength = 126;
        let owned = OwnedAddress { row };
        assert!(owned.matches(&row));
        row.CreationTimeStamp += 1;
        assert!(!owned.matches(&row));
        row.CreationTimeStamp -= 1;
        row.OnLinkPrefixLength = 64;
        assert!(!owned.matches(&row));
        assert!(removed(ERROR_NOT_FOUND).is_ok());
        assert!(removed(windows::Win32::Foundation::ERROR_ACCESS_DENIED).is_err());
    }
}
