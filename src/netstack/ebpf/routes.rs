//! Policy routing for an already configured dual-stack TUN. Route and rule
//! creation is exclusive. The cgroup hook is attached last and detached first.
mod netlink;

use super::{SocketMarkLink, UidSelection, native::SocketMarkProgram};
use ipnet::IpNet;
use netlink::{DELROUTE, DELRULE, GETROUTE, GETRULE, NEWROUTE, NEWRULE, Netlink, Request};
use std::ffi::CString;
use std::fs::File;
use std::io;

const V4: u8 = libc::AF_INET as u8;
const V6: u8 = libc::AF_INET6 as u8;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_PROTOCOL: u16 = 21;
const STATIC: u8 = 4;
const THROW: u8 = 9;

#[derive(Clone, Copy, Debug)]
enum Entry {
    Bypass(IpNet),
    Default(u8),
    Rule(u8),
}

impl Entry {
    fn family(self) -> u8 {
        match self {
            Self::Bypass(IpNet::V4(_)) => V4,
            Self::Bypass(IpNet::V6(_)) => V6,
            Self::Default(family) | Self::Rule(family) => family,
        }
    }
}

/// A private IPv4 and IPv6 routing table, masked rules and socket marker.
///
/// Reserve the table number, rule priority and mark bit across all network
/// managers first. Configure both address families on the TUN and disable
/// automatic split defaults. Only use this in the initial user namespace.
/// The cgroup may span network namespaces. Include only the intended clients.
///
/// Call [`Self::stop`] before closing the TUN. Dropping this object attempts
/// cleanup. Kernel routes and rules can survive abnormal process termination.
#[must_use = "dropping the guard detaches the marker and removes managed routes"]
#[derive(Debug)]
pub struct SocketMarkRoutes {
    socket: Netlink,
    link: Option<SocketMarkLink>,
    table: u32,
    priority: u32,
    bit: u32,
    index: u32,
    installed: Vec<Entry>,
}

impl SocketMarkRoutes {
    /// Create exclusive routes and rules, verify marked route lookups, then
    /// enable socket marking. Never replaces an existing rule or route.
    pub fn attach(
        cgroup: &File,
        tun: &str,
        table: u32,
        priority: u32,
        bit: u32,
        users: UidSelection<'_>,
    ) -> io::Result<Self> {
        if matches!(table, 0 | 253..=255)
            || !(1..32766).contains(&priority)
            || !bit.is_power_of_two()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a private table, priority 1..32765 and one mark bit",
            ));
        }
        let name = CString::new(tun)?;
        // SAFETY: name is a NUL-terminated interface name valid for the call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let marker = SocketMarkProgram::load(cgroup, bit, users)?;
        let bypass = crate::tun_config::system_bypass();
        let mut guard = Self {
            socket: Netlink::open()?,
            link: None,
            table,
            priority,
            bit,
            index,
            installed: Vec::with_capacity(bypass.len() + 4),
        };
        for family in [V4, V6] {
            guard.socket.dump(GETRULE, family, |msg| {
                if msg.kind != NEWRULE || msg.header[0] != family {
                    return Err(io::Error::other("Unexpected policy rule"));
                }
                let id = msg.attr(FRA_TABLE)?.unwrap_or(u32::from(msg.header[4]));
                // A zero-valued selector still depends on the bit when its mask
                // covers it. A nonzero mark without a mask compares all bits.
                let mark = msg.attr(FRA_FWMARK)?.unwrap_or_default();
                let mask = msg
                    .attr(FRA_FWMASK)?
                    .unwrap_or(if mark == 0 { 0 } else { u32::MAX });
                if id == table
                    || msg.attr(FRA_PRIORITY)? == Some(priority)
                    || (mark | mask) & bit != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "Existing policy rule uses the requested table, priority or mark",
                    ));
                }
                Ok(())
            })?;
            guard.socket.dump(GETROUTE, family, |msg| {
                if msg.kind != NEWROUTE || msg.header[0] != family {
                    return Err(io::Error::other("Unexpected route"));
                }
                if msg.attr(RTA_TABLE)?.unwrap_or(u32::from(msg.header[4])) == table {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "The requested routing table is not empty",
                    ));
                }
                Ok(())
            })?;
        }
        let install = (|| {
            let entries = bypass.iter().copied().map(Entry::Bypass).chain([
                Entry::Default(V4),
                Entry::Default(V6),
                Entry::Rule(V4),
                Entry::Rule(V6),
            ]);
            for entry in entries {
                guard.change(entry, true)?;
                guard.installed.push(entry);
            }
            guard.verify(V4, &[203, 0, 113, 17])?;
            guard.verify(
                V6,
                &std::net::Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x17).octets(),
            )?;
            guard.link = Some(marker.attach()?);
            Ok(())
        })();
        if let Err(error) = install {
            if let Err(rollback) = guard.stop() {
                return Err(io::Error::other(format!(
                    "{error}, policy rollback failed: {rollback}"
                )));
            }
            return Err(error);
        }
        Ok(guard)
    }

    fn verify(&mut self, family: u8, destination: &[u8]) -> io::Result<()> {
        // RTM_GETROUTE asks the FIB only. No probe packet leaves the device.
        let mut query = Request::new(GETROUTE, family);
        query.header()[1] = (destination.len() * 8) as u8;
        query.attr(RTA_DST, destination);
        query.number(RTA_MARK, self.bit);
        let mut matched = false;
        self.socket.run(query, |msg| {
            matched = msg.kind == NEWROUTE
                && msg.header[0] == family
                && msg.header[7] == 1
                && msg.attr(RTA_OIF)? == Some(self.index);
            Ok(())
        })?;
        if !matched {
            return Err(io::Error::other("Marked route lookup did not select TUN"));
        }
        Ok(())
    }

    fn change(&mut self, entry: Entry, add: bool) -> io::Result<()> {
        let family = entry.family();
        let kind = match (entry, add) {
            (Entry::Rule(_), true) => NEWRULE,
            (Entry::Rule(_), false) => DELRULE,
            (_, true) => NEWROUTE,
            (_, false) => DELROUTE,
        };
        let mut request = Request::new(kind, family);
        let header = request.header();
        header[4] = u8::try_from(self.table).unwrap_or(0);
        header[7] = 1; // RTN_UNICAST or FR_ACT_TO_TBL
        match entry {
            Entry::Default(_) => {
                header[5] = STATIC;
                header[6] = if family == V4 { 253 } else { 0 }; // link / universe
                request.number(RTA_TABLE, self.table);
                request.number(RTA_OIF, self.index);
                request.number(RTA_PRIORITY, self.priority);
            }
            Entry::Bypass(prefix) => {
                // Let later rules and the ordinary OS routes handle this destination.
                header[1] = prefix.prefix_len();
                header[5] = STATIC;
                header[7] = THROW;
                match prefix {
                    IpNet::V4(net) => request.attr(RTA_DST, &net.addr().octets()),
                    IpNet::V6(net) => request.attr(RTA_DST, &net.addr().octets()),
                }
                request.number(RTA_TABLE, self.table);
                request.number(RTA_PRIORITY, self.priority);
            }
            Entry::Rule(_) => {
                request.number(FRA_TABLE, self.table);
                request.number(FRA_PRIORITY, self.priority);
                request.number(FRA_FWMARK, self.bit);
                request.number(FRA_FWMASK, self.bit);
                request.attr(FRA_PROTOCOL, &[STATIC]);
            }
        }
        self.socket.run(request, |_| {
            Err(io::Error::other("Expected a netlink acknowledgement"))
        })
    }

    /// Stop marking new sockets while keeping the routes for existing flows.
    pub fn detach(&mut self) {
        self.link.take();
    }

    /// Remove only acknowledged additions, in reverse order. A failed removal
    /// retains its position for a later retry on the same network namespace.
    pub fn stop(&mut self) -> io::Result<()> {
        self.detach();
        while let Some(&entry) = self.installed.last() {
            if let Err(error) = self.change(entry, false)
                && !matches!(
                    error.raw_os_error(),
                    Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                )
            {
                return Err(error);
            }
            self.installed.pop();
        }
        Ok(())
    }
}

impl Drop for SocketMarkRoutes {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            tracing::warn!(%error, table = self.table, priority = self.priority, "Cannot remove marked TUN policy");
        }
    }
}
