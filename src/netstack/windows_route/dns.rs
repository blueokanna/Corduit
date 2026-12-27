//! Only static IPv4 name servers belong to this transaction. DHCP, profile
//! servers, DNS suffixes and registration settings stay under host control.
use std::net::Ipv4Addr;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::{IpHelper as ip, Ndis::NET_LUID_LH};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{GUID, PWSTR, s, w};

type Settings = ip::DNS_INTERFACE_SETTINGS;
type Get = unsafe extern "system" fn(GUID, *mut Settings) -> WIN32_ERROR;
type Free = unsafe extern "system" fn(*mut Settings);
type Set = unsafe extern "system" fn(GUID, *const Settings) -> WIN32_ERROR;

pub(super) struct Dns {
    id: GUID,
    get: Get,
    free: Free,
    set: Set,
}

fn parse(servers: &str) -> Result<Vec<Ipv4Addr>, String> {
    servers
        .split([',', ' '])
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse()
                .map_err(|_| "Unexpected IPv4 DNS settings, leaving them intact".to_owned())
        })
        .collect()
}

impl Dns {
    pub(super) fn open(interface: u64) -> Result<Self, String> {
        let mut id = GUID::default();
        let luid = NET_LUID_LH { Value: interface };
        const UNSUPPORTED: &str = "Windows IP Helper does not support interface DNS settings";
        // SAFETY: iphlpapi.dll is a static import (including LUID conversion),
        // so it stays loaded. Resolve the newer exports at runtime so older
        // systems can still load Corduit. Signatures match netioapi.h.
        unsafe {
            ip::ConvertInterfaceLuidToGuid(&luid, &mut id)
                .ok()
                .map_err(|e| e.to_string())?;
            let module = GetModuleHandleW(w!("iphlpapi.dll")).map_err(|e| e.to_string())?;
            let get = GetProcAddress(module, s!("GetInterfaceDnsSettings")).ok_or(UNSUPPORTED)?;
            let free = GetProcAddress(module, s!("FreeInterfaceDnsSettings")).ok_or(UNSUPPORTED)?;
            let set = GetProcAddress(module, s!("SetInterfaceDnsSettings")).ok_or(UNSUPPORTED)?;
            Ok(Self {
                id,
                get: std::mem::transmute::<unsafe extern "system" fn() -> isize, Get>(get),
                free: std::mem::transmute::<unsafe extern "system" fn() -> isize, Free>(free),
                set: std::mem::transmute::<unsafe extern "system" fn() -> isize, Set>(set),
            })
        }
    }

    pub(super) fn read(&self) -> Result<Vec<Ipv4Addr>, String> {
        struct OwnedSettings(Settings, Free);
        impl Drop for OwnedSettings {
            fn drop(&mut self) {
                // SAFETY: A successful query transferred ownership of the strings.
                unsafe { (self.1)(&mut self.0) };
            }
        }
        let mut settings = Settings {
            Version: ip::DNS_INTERFACE_SETTINGS_VERSION1,
            ..Default::default()
        };
        // SAFETY: settings is a versioned, writable output structure.
        unsafe { (self.get)(self.id, &mut settings) }
            .ok()
            .map_err(|e| format!("Cannot read TUN DNS: {e}"))?;
        let settings = OwnedSettings(settings, self.free);
        if settings.0.NameServer.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: the query supplies a terminated UTF-16 string owned by the guard.
        let servers = unsafe { settings.0.NameServer.to_string() }.map_err(|e| e.to_string())?;
        parse(&servers)
    }

    pub(super) fn write(&self, servers: &[Ipv4Addr]) -> Result<(), String> {
        let text = servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut wide: Vec<_> = text.encode_utf16().chain([0]).collect();
        let settings = Settings {
            Version: ip::DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(ip::DNS_SETTING_NAMESERVER),
            NameServer: PWSTR(wide.as_mut_ptr()),
            ..Default::default()
        };
        // SAFETY: the NUL-terminated name server list lives through Set. An
        // empty string clears the static override and restores automatic DNS.
        unsafe { (self.set)(self.id, &settings) }
            .ok()
            .map_err(|e| format!("Cannot update TUN DNS: {e}"))
    }
}

#[cfg(test)]
#[test]
fn windows_dns_uses_ordered_ipv4_lists_and_preserves_automatic_mode() {
    assert_eq!(
        parse(" 192.0.2.1, 192.0.2.2  192.0.2.3").unwrap(),
        [1, 2, 3].map(|n| Ipv4Addr::new(192, 0, 2, n))
    );
    assert!(parse("").unwrap().is_empty());
    assert!(parse("192.0.2.1,::1").is_err());
    assert!(parse("invalid").is_err());
}
