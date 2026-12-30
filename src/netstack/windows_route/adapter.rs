//! Journal only successful adapter changes. Read back the live row at cleanup
//! so restoring one field never reverts independent changes to another.
use super::{OwnedAddress, dns::Dns};
use std::net::Ipv4Addr;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper as ip;
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};

type Row = ip::MIB_IPINTERFACE_ROW;

fn read(id: u64, family: ADDRESS_FAMILY) -> Result<Option<Row>, String> {
    let mut row = Row {
        Family: family,
        ..Default::default()
    };
    row.InterfaceLuid.Value = id;
    // SAFETY: IP Helper reads the key and fills the rest of the row on success.
    match unsafe { ip::GetIpInterfaceEntry(&mut row) } {
        ERROR_SUCCESS => Ok(Some(row)),
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(format!("Cannot read TUN interface {family:?} ({})", e.0)),
    }
}

fn write(row: &mut Row) -> Result<(), String> {
    if row.Family == AF_INET {
        row.SitePrefixLength = 0;
    }
    // SAFETY: this is an initialized GetIpInterfaceEntry row. IPv4 requires
    // a zero SitePrefixLength even when Get returned a nonzero value.
    unsafe { ip::SetIpInterfaceEntry(row) }
        .ok()
        .map_err(|e| format!("Cannot set TUN interface {:?}: {e}", row.Family))
}

struct Change<T> {
    before: T,
    installed: T,
}

impl<T: PartialEq> Change<T> {
    fn new(before: T, installed: T) -> Option<Self> {
        (before != installed).then_some(Self { before, installed })
    }

    fn original(&self, live: &T) -> Option<&T> {
        (live == &self.installed).then_some(&self.before)
    }
}

pub(super) struct InterfaceChange {
    family: ADDRESS_FAMILY,
    mtu: Option<Change<u32>>,
    metric: Option<Change<(u8, u32)>>,
}

impl InterfaceChange {
    fn prepare(row: &mut Row, mtu: Option<u16>) -> Option<Self> {
        Self::settings(row, mtu, 1)
    }

    fn settings(row: &mut Row, mtu: Option<u16>, metric: u32) -> Option<Self> {
        let mtu = mtu.and_then(|mtu| Change::new(row.NlMtu, u32::from(mtu)));
        let change = Change::new((row.UseAutomaticMetric, row.Metric), (0, metric));
        if mtu.is_none() && change.is_none() {
            return None;
        }
        if let Some(change) = &mtu {
            row.NlMtu = change.installed;
        }
        row.UseAutomaticMetric = 0;
        row.Metric = metric;
        Some(Self {
            family: row.Family,
            mtu,
            metric: change,
        })
    }

    fn revert(&self, live: &mut Row) -> bool {
        let mtu = self.mtu.as_ref().and_then(|m| m.original(&live.NlMtu));
        let metric = self
            .metric
            .as_ref()
            .and_then(|m| m.original(&(live.UseAutomaticMetric, live.Metric)));
        if let Some(&mtu) = mtu {
            live.NlMtu = mtu;
        }
        if let Some(&(auto, value)) = metric {
            live.UseAutomaticMetric = auto;
            live.Metric = value;
        }
        mtu.is_some() || metric.is_some()
    }

    fn installed(&self, live: &Row) -> bool {
        self.mtu.as_ref().is_none_or(|m| m.installed == live.NlMtu)
            && self
                .metric
                .as_ref()
                .is_none_or(|m| m.installed == (live.UseAutomaticMetric, live.Metric))
    }

    pub(super) fn restore(&self, id: u64) -> Result<(), String> {
        if let Some(mut row) = read(id, self.family)?
            && self.revert(&mut row)
        {
            write(&mut row)?;
            // Windows can recompute automatic metrics during restoration.
            if let Some(mut live) = read(id, self.family)?
                && self.revert(&mut live)
            {
                return Err(format!(
                    "TUN interface override still active for {:?}",
                    self.family
                ));
            }
        }
        Ok(())
    }
}

// A locally joined multicast address can bypass a more specific physical
// route. Only adjust the manual IPv4 metric installed by this adapter.
pub(super) fn prefer_multicast_interface(
    tun: u64,
    physical: u64,
    journal: &mut Option<InterfaceChange>,
) -> Result<(), String> {
    let Some(lan) = read(physical, AF_INET)? else {
        return Err("Multicast interface disappeared".into());
    };
    let mut row = read(tun, AF_INET)?.ok_or("TUN IPv4 interface is missing")?;
    if journal.is_some() || row.UseAutomaticMetric != 0 || row.Metric != 1 {
        return Ok(());
    }
    if let Some(change) = InterfaceChange::settings(&mut row, None, lan.Metric.saturating_add(1)) {
        write(&mut row)?;
        *journal = Some(change);
    }
    Ok(())
}

pub(in crate::netstack) struct AdapterSettings {
    pub id: u64,
    address: Option<OwnedAddress>,
    interfaces: Vec<InterfaceChange>,
    dns: Option<(Dns, Change<Vec<Ipv4Addr>>)>,
}

impl AdapterSettings {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            address: None,
            interfaces: Vec::new(),
            dns: None,
        }
    }

    pub fn configure(&mut self, config: &crate::netstack::TunConfig) -> Result<(), String> {
        OwnedAddress::install(
            self.id,
            config.address.into(),
            config.prefix_len(),
            &mut self.address,
        )?;
        self.apply(Some(config.mtu), &config.dns)
    }

    pub(super) fn apply(&mut self, mtu: Option<u16>, servers: &[Ipv4Addr]) -> Result<(), String> {
        self.interfaces
            .try_reserve(2)
            .map_err(|error| error.to_string())?;
        for family in [AF_INET, AF_INET6] {
            if family == AF_INET6 && mtu.is_some_and(|n| n < 1280) {
                continue;
            }
            let Some(mut row) = read(self.id, family)? else {
                if family == AF_INET6 {
                    continue;
                }
                return Err("TUN IPv4 interface is missing".into());
            };
            if let Some(change) = InterfaceChange::prepare(&mut row, mtu) {
                write(&mut row)?;
                // Record success before the fallible read. If the OS applied
                // only one property, rollback can still restore that property.
                self.interfaces.push(change);
                let live =
                    read(self.id, family)?.ok_or("TUN interface vanished after configuration")?;
                if !self.interfaces.last().unwrap().installed(&live) {
                    return Err(format!(
                        "TUN MTU or metric did not take effect for {family:?}"
                    ));
                }
            }
        }
        if servers.is_empty() && mtu.is_none() {
            return Ok(());
        }
        let dns = Dns::open(self.id)?;
        let before = dns.read()?;
        let requested = if servers.is_empty() {
            // An adapter reopened after an unclean shutdown may still name
            // the virtual resolver even though interception is now disabled.
            before
                .iter()
                .copied()
                .filter(|&ip| ip != Ipv4Addr::new(198, 18, 0, 2))
                .collect()
        } else {
            servers.to_vec()
        };
        if let Some(change) = Change::new(before, requested) {
            dns.write(&change.installed)?;
            let (dns, change) = self.dns.insert((dns, change));
            if dns.read()? != change.installed {
                return Err("TUN DNS settings did not take effect".into());
            }
        }
        Ok(())
    }

    pub fn restore(&mut self) -> Result<(), String> {
        if let Some((dns, change)) = &self.dns {
            if let Some(before) = change.original(&dns.read()?) {
                dns.write(before)?;
                if dns.read()? == change.installed {
                    return Err("TUN DNS override still active after restoration".into());
                }
            }
            self.dns = None;
        }
        while let Some(change) = self.interfaces.last() {
            change.restore(self.id)?;
            self.interfaces.pop();
        }
        if let Some(address) = &self.address {
            address.remove()?;
            self.address = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod integration;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoration_is_per_property_and_preserves_external_edits() {
        let mut row = Row {
            Family: AF_INET6,
            NlMtu: 1500,
            UseAutomaticMetric: 1,
            Metric: 35,
            ..Default::default()
        };
        let change = InterfaceChange::prepare(&mut row, Some(1400)).unwrap();
        assert!(change.installed(&row));
        assert_eq!(
            (row.NlMtu, row.UseAutomaticMetric, row.Metric),
            (1400, 0, 1)
        );
        assert!(InterfaceChange::prepare(&mut row, Some(1400)).is_none());
        let mut other = row;
        row.NlMtu = 1280;
        row.ForwardingEnabled = 1;
        assert!(!change.installed(&row));
        assert!(change.revert(&mut row));
        assert_eq!(
            (
                row.NlMtu,
                row.UseAutomaticMetric,
                row.Metric,
                row.ForwardingEnabled
            ),
            (1280, 1, 35, 1)
        );
        assert!(!change.revert(&mut row));
        other.Metric = 25;
        assert!(!change.installed(&other));
        assert!(change.revert(&mut other));
        assert_eq!(
            (other.NlMtu, other.UseAutomaticMetric, other.Metric),
            (1500, 0, 25)
        );
        let dns = Change::new(Vec::new(), vec![Ipv4Addr::new(198, 18, 0, 2)]).unwrap();
        assert!(dns.original(&dns.installed).unwrap().is_empty());
        assert!(dns.original(&vec![Ipv4Addr::LOCALHOST]).is_none());
    }

    #[test]
    fn multicast_metric_restores_only_its_own_ipv4_override() {
        let mut row = Row {
            Family: AF_INET,
            NlMtu: 1380,
            Metric: 1,
            ..Default::default()
        };
        let change = InterfaceChange::settings(&mut row, None, 26).unwrap();
        assert_eq!(row.Metric, 26);
        let mut other = row;
        row.NlMtu = 1450;
        assert!(change.revert(&mut row));
        assert_eq!((row.Metric, row.NlMtu), (1, 1450));
        other.UseAutomaticMetric = 1;
        assert!(!change.revert(&mut other));
        other.UseAutomaticMetric = 0;
        other.Metric = 5;
        assert!(!change.revert(&mut other));
    }

    #[test]
    fn partial_interface_writes_are_detected_and_rollback_can_be_retried() {
        let original = Row {
            Family: AF_INET,
            NlMtu: 1500,
            UseAutomaticMetric: 1,
            Metric: 25,
            ..Default::default()
        };
        let mut requested = original;
        let change = InterfaceChange::prepare(&mut requested, Some(1400)).unwrap();
        for mut partial in [
            Row {
                NlMtu: 1400,
                ..original
            },
            Row {
                NlMtu: 1500,
                ..requested
            },
        ] {
            assert!(!change.installed(&partial));
            assert!(change.revert(&mut partial));
            assert_eq!(partial.NlMtu, original.NlMtu);
            assert_eq!(partial.UseAutomaticMetric, 1);
            partial.Metric = 40;
            assert!(!change.revert(&mut partial));
        }
    }

    #[test]
    fn read_only_loopback_row_is_identified_by_luid() {
        let id = super::super::luid(1).unwrap();
        let row = read(id, AF_INET).unwrap().unwrap();
        assert_eq!(row.InterfaceIndex, 1);
        assert!(row.NlMtu > 0);
        let _ = Dns::open(id).unwrap();
    }
}
