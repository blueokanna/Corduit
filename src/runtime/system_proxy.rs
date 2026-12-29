//! Opt-in capture for the current user's default WinINet connection. Merge
//! LAN exceptions for the lease. Leave PAC URLs, VPN and WinHTTP untouched.
use super::{Config, CorduitError, Result};
use crate::engine::config::InboundType;
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use windows::{
    Win32::{
        Foundation::{GlobalFree, HGLOBAL},
        Networking::WinInet::*,
    },
    core::PWSTR,
};

static LEASE: Mutex<Option<Lease>> = Mutex::new(None);

#[derive(Clone, PartialEq, Eq)]
struct Settings {
    flags: u32,
    server: Vec<u16>,
    bypass: Vec<u16>,
}

impl Settings {
    fn same_listener(&self, other: &Self) -> bool {
        self.flags == other.flags && self.server == other.server
    }

    fn with_saved_bypass(mut self, saved: &Self) -> Self {
        if saved.flags & PROXY_TYPE_PROXY != 0 && !saved.bypass.is_empty() {
            let mut merged = saved.bypass.clone();
            if merged.last() != Some(&u16::from(b';')) {
                merged.push(u16::from(b';'));
            }
            merged.extend_from_slice(&self.bypass);
            self.bypass = merged;
        }
        self
    }
}

struct Lease {
    port: u16,
    saved: Settings,
    applied: Settings,
}

fn failure(e: windows::core::Error) -> CorduitError {
    CorduitError::Io(format!("WinINet system proxy: {e}"))
}

fn list(options: &mut [INTERNET_PER_CONN_OPTIONW; 3]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: options.len() as u32,
        pOptions: options.as_mut_ptr(),
        ..Default::default()
    }
}

fn query() -> Result<Settings> {
    // FLAGS_UI preserves the user's auto-detect selection even when WinINet
    // found no configuration on the currently attached network.
    let mut options = [
        INTERNET_PER_CONN(INTERNET_PER_CONN_FLAGS_UI),
        INTERNET_PER_CONN_PROXY_SERVER,
        INTERNET_PER_CONN_PROXY_BYPASS,
    ]
    .map(|option| INTERNET_PER_CONN_OPTIONW {
        dwOption: option,
        ..Default::default()
    });
    let mut list = list(&mut options);
    let mut len = list.dwSize;
    // SAFETY: all option records remain live. Each string output is either
    // null or an independent GlobalAlloc allocation owned by the caller.
    unsafe {
        InternetQueryOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            Some((&raw mut list).cast()),
            &mut len,
        )
        .map_err(failure)?;
        let take = |ptr: PWSTR| {
            if ptr.is_null() {
                return Vec::new();
            }
            let data = ptr.as_wide().to_vec();
            let _ = GlobalFree(Some(HGLOBAL(ptr.0.cast())));
            data
        };
        Ok(Settings {
            flags: options[0].Value.dwValue,
            server: take(options[1].Value.pszValue),
            bypass: take(options[2].Value.pszValue),
        })
    }
}

fn apply(settings: &Settings) -> Result<()> {
    let mut wide = settings.server.clone();
    wide.push(0);
    let mut bypass = settings.bypass.clone();
    bypass.push(0);
    let mut options = [
        INTERNET_PER_CONN_FLAGS,
        INTERNET_PER_CONN_PROXY_SERVER,
        INTERNET_PER_CONN_PROXY_BYPASS,
    ]
    .map(|option| INTERNET_PER_CONN_OPTIONW {
        dwOption: option,
        ..Default::default()
    });
    options[0].Value.dwValue = settings.flags;
    options[1].Value.pszValue = PWSTR(wide.as_mut_ptr());
    options[2].Value.pszValue = PWSTR(bypass.as_mut_ptr());
    let list = list(&mut options);
    // SAFETY: the option records and both terminated UTF-16 buffers remain
    // live until the synchronous call returns. Notifications take no data.
    unsafe {
        InternetSetOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            Some((&raw const list).cast()),
            list.dwSize,
        )
        .map_err(failure)?;
        InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0).map_err(failure)?;
        InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0).map_err(failure)
    }
}

fn listener(config: &Config, port: u16) -> Result<Settings> {
    let address = config
        .inbounds
        .iter()
        .filter(|entry| {
            port != 0
                && entry.port == port
                && matches!(entry.inbound_type, InboundType::Mixed | InboundType::Http)
        })
        .filter_map(|entry| entry.listen.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .find(IpAddr::is_loopback)
        .ok_or_else(|| {
            CorduitError::Config(
                "System proxy requires a loopback HTTP or mixed listener on this port".into(),
            )
        })?;
    let endpoint = SocketAddr::new(address, port);
    Ok(Settings {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
        server: format!("http={endpoint};https={endpoint}")
            .encode_utf16()
            .collect(),
        // WinINet treats a bare colon as a port separator and rejects ::1.
        // IPv6 overrides must be bracketed. Only '*' is a wildcard here.
        bypass: concat!(
            "<local>;localhost;*.localhost;*.local;*.lan;*.home.arpa;127.*;10.*;169.254.*;192.168.*;",
            "172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;",
            "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;",
            "[::1];[fc*];[fd*];[fe8*];[fe9*];[fea*];[feb*];[ff*]"
        ).encode_utf16().collect(),
    })
}

pub(super) fn validate_reload(config: &Config) -> Result<()> {
    if let Some(lease) = LEASE.lock().as_ref()
        && !listener(config, lease.port)?.same_listener(&lease.applied)
    {
        return Err(CorduitError::Config(
            "Disable system proxy before changing its listener".into(),
        ));
    }
    Ok(())
}

pub(super) fn active() -> Result<bool> {
    let lease = LEASE.lock();
    match lease.as_ref() {
        Some(l) => Ok(query()? == l.applied),
        None => Ok(false),
    }
}

// A failed notification can follow a successful settings write. Retain the
// snapshot until the original selection is restored or another owner takes over.
fn release(
    slot: &mut Option<Lease>,
    current: &Settings,
    write: impl FnOnce(&Settings) -> Result<()>,
) -> Result<()> {
    if let Some(lease) = slot.as_ref()
        && current == &lease.applied
    {
        write(&lease.saved)?;
    }
    *slot = None;
    Ok(())
}

pub(super) fn restore() -> Result<()> {
    let mut lease = LEASE.lock();
    if lease.is_some() {
        release(&mut lease, &query()?, apply)?;
    }
    Ok(())
}

pub(super) fn enable(config: &Config, port: u16) -> Result<()> {
    let applied = listener(config, port)?;
    acquire(&mut LEASE.lock(), applied, port, query, apply)
}

fn acquire(
    slot: &mut Option<Lease>,
    applied: Settings,
    port: u16,
    read: impl Fn() -> Result<Settings>,
    write: impl Fn(&Settings) -> Result<()>,
) -> Result<()> {
    let saved = read()?;
    if let Some(lease) = slot.as_ref() {
        return if lease.applied.same_listener(&applied) && saved == lease.applied {
            Ok(())
        } else {
            Err(CorduitError::Config(
                "Release the existing system proxy selection first".into(),
            ))
        };
    }
    if saved.same_listener(&applied) {
        return Err(CorduitError::Config(
            "The listener is already selected outside Corduit".into(),
        ));
    }
    let applied = applied.with_saved_bypass(&saved);
    *slot = Some(Lease {
        port,
        saved,
        applied: applied.clone(),
    });
    let result = write(&applied).and_then(|()| {
        if read()? == applied {
            Ok(())
        } else {
            Err(CorduitError::Routing(
                "WinINet did not retain the requested proxy settings".into(),
            ))
        }
    });
    if result.is_err() {
        release(slot, &read()?, write)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_proxy_merges_and_restores_original_exceptions_once() {
        let config = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']")
            .unwrap()
            .config;
        let original = Settings {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: "intranet:8080".encode_utf16().collect(),
            bypass: "*.intranet;例子.test;".encode_utf16().collect(),
        };
        let current = std::cell::RefCell::new(original.clone());
        let read = || Ok(current.borrow().clone());
        let write = |s: &Settings| {
            current.replace(s.clone());
            Ok(())
        };
        let mut slot = None;
        for _ in 0..2 {
            acquire(
                &mut slot,
                listener(&config, 17890).unwrap(),
                17890,
                read,
                write,
            )
            .unwrap();
        }
        let text = String::from_utf16(&read().unwrap().bypass).unwrap();
        assert!(text.starts_with("*.intranet;例子.test;<local>;"));
        for expected in [
            "*.local",
            "169.254.*",
            "172.16.*",
            "172.31.*",
            "192.168.*",
            "[fd*]",
            "[fe8*]",
        ] {
            assert_eq!(
                text.split(';').filter(|entry| *entry == expected).count(),
                1
            );
        }
        assert!(!text.contains("172.*"));
        assert!(!text.contains('?'));
        assert!(
            !text
                .split(';')
                .any(|entry| entry.contains(':') && !entry.starts_with('['))
        );
        release(&mut slot, &read().unwrap(), write).unwrap();
        assert!(read().unwrap() == original);
        let mut dormant = original;
        dormant.flags = PROXY_TYPE_DIRECT;
        let selected = listener(&config, 17890).unwrap();
        assert!(selected.clone().with_saved_bypass(&dormant) == selected);
    }

    #[test]
    fn system_proxy_failed_notifications_restore_only_our_own_write() {
        use std::cell::{Cell, RefCell};

        let config = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']")
            .unwrap()
            .config;
        let applied = listener(&config, 17890).unwrap();
        let original = Settings {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT,
            server: "saved:3128".encode_utf16().collect(),
            bypass: vec![],
        };
        let external = Settings {
            flags: PROXY_TYPE_PROXY,
            server: "new:8080".encode_utf16().collect(),
            bypass: vec![],
        };
        let mut slot = None;
        let current = RefCell::new(original.clone());
        let read = || Ok(current.borrow().clone());
        let writes = Cell::new(0);
        let failed_notification = |settings: &Settings| {
            writes.set(writes.get() + 1);
            current.replace(settings.clone());
            if settings == &applied {
                return Err(CorduitError::Io("refresh failed".into()));
            }
            Ok(())
        };
        assert!(acquire(&mut slot, applied.clone(), 17890, read, failed_notification).is_err());
        assert!(slot.is_none() && read().unwrap() == original);
        assert_eq!(writes.get(), 2);

        // An external change between the write and verification must survive
        // both a failed acquisition and any later shutdown attempt.
        let changed = |settings: &Settings| {
            assert!(settings == &applied);
            current.replace(external.clone());
            Ok(())
        };
        assert!(acquire(&mut slot, applied.clone(), 17890, read, changed).is_err());
        assert!(slot.is_none() && read().unwrap() == external);
        let write = |s: &Settings| {
            current.replace(s.clone());
            Ok(())
        };
        acquire(&mut slot, applied.clone(), 17890, read, write).unwrap();
        acquire(&mut slot, applied.clone(), 17890, read, |_| {
            panic!("duplicate write")
        })
        .unwrap();
        release(&mut slot, &read().unwrap(), write).unwrap();
        assert!(slot.is_none() && read().unwrap() == external);
        current.replace(applied.clone());
        assert!(
            acquire(&mut slot, applied, 17890, read, |_| panic!(
                "external owner"
            ))
            .is_err()
        );
        assert!(slot.is_none());
    }

    #[test]
    fn system_proxy_restores_only_owned_settings_and_keeps_failed_restore_retryable() {
        let mut config = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']")
            .unwrap()
            .config;
        let applied = listener(&config, 17890).unwrap();
        assert!(listener(&config, 17891).is_err());
        config.inbounds[0].listen = "0.0.0.0".into();
        assert!(listener(&config, 17890).is_err());
        let saved = Settings {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT,
            server: Vec::new(),
            bypass: vec![],
        };
        let lease = || {
            Some(Lease {
                port: 17890,
                saved: saved.clone(),
                applied: applied.clone(),
            })
        };
        let mut slot = lease();
        assert!(
            release(&mut slot, &applied, |_| Err(CorduitError::Io(
                "write denied".into()
            )))
            .is_err()
        );
        assert!(slot.is_some());
        release(&mut slot, &applied, |original| {
            assert!(original == &saved);
            Ok(())
        })
        .unwrap();
        assert!(slot.is_none());
        let mut slot = lease();
        release(&mut slot, &saved, |_| panic!("must preserve user changes")).unwrap();
        assert!(slot.is_none());
        let mut slot = lease();
        let mut edited = applied.clone();
        edited.bypass = "*.office".encode_utf16().collect();
        release(&mut slot, &edited, |_| panic!("external exception edit")).unwrap();
        assert!(slot.is_none());
    }

    #[test]
    #[ignore = "requires a Windows desktop with WinINet available, read-only"]
    fn system_proxy_reads_current_user_without_writing_settings() {
        let current = query().unwrap();
        assert!(!current.server.contains(&0));
    }

    #[test]
    #[ignore = "changes WinINet settings, requires a disposable Windows user and CORDUIT_ISOLATED_WININET=1"]
    fn wininet_isolated_listener_lease_lifecycle() {
        use crate::api;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::{Duration, Instant};
        use windows::core::{PCWSTR, w};

        assert_eq!(
            std::env::var("CORDUIT_ISOLATED_WININET").as_deref(),
            Ok("1")
        );
        let saved = query().unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let profile = format!(
            "mixed-port: {port}\nmode: rule\nrules: ['URL-REGEX,^http://corduit[.]invalid/probe$,REJECT-TINYGIF','MATCH,REJECT']"
        );
        let selected = listener(&Config::import_yaml(&profile).unwrap().config, port)
            .unwrap()
            .with_saved_bypass(&saved);
        api::start_proxy_from_yaml(profile.clone()).unwrap();
        struct Stop;
        impl Drop for Stop {
            fn drop(&mut self) {
                let _ = api::stop_proxy();
            }
        }
        let _stop = Stop;
        assert!(api::enable_system_proxy(0).is_err());
        assert!(query().unwrap() == saved);
        api::enable_system_proxy(port).unwrap();
        api::enable_system_proxy(port).unwrap();
        assert!(query().unwrap() == selected && api::is_system_proxy_enabled().unwrap());
        assert!(api::reload_config_from_yaml(profile.replace("mixed-port", "socks-port")).is_err());

        // The .invalid name has no reachable origin. Only the selected mixed
        // listener can serve this rule response to a default WinINet client.
        struct Internet(*mut core::ffi::c_void);
        impl Drop for Internet {
            fn drop(&mut self) {
                // SAFETY: Each handle comes from one successful synchronous open.
                unsafe {
                    let _ = InternetCloseHandle(self.0);
                }
            }
        }
        // SAFETY: The agent is a static UTF-16 literal, the handles outlive
        // all child operations, and the URL is terminated before the call.
        unsafe {
            let session = InternetOpenW(
                w!("Corduit verification"),
                INTERNET_OPEN_TYPE_PRECONFIG.0,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            );
            assert!(!session.is_null(), "{}", std::io::Error::last_os_error());
            let session = Internet(session);
            let read = |url: &str| {
                let url: Vec<u16> = url.encode_utf16().chain([0]).collect();
                let file = InternetOpenUrlW(
                    session.0,
                    PCWSTR(url.as_ptr()),
                    None,
                    INTERNET_FLAG_RELOAD
                        | INTERNET_FLAG_NO_CACHE_WRITE
                        | INTERNET_FLAG_NO_AUTO_REDIRECT,
                    None,
                );
                assert!(!file.is_null(), "{}", std::io::Error::last_os_error());
                let file = Internet(file);
                let mut body = Vec::new();
                loop {
                    let mut buf = [0u8; 128];
                    let mut count = 0;
                    InternetReadFile(
                        file.0,
                        buf.as_mut_ptr().cast(),
                        buf.len() as u32,
                        &mut count,
                    )
                    .unwrap();
                    if count == 0 {
                        break;
                    }
                    body.extend_from_slice(&buf[..count as usize]);
                    assert!(body.len() <= crate::engine::http_module::TINY_GIF.len());
                }
                body
            };
            assert_eq!(
                read("http://corduit.invalid/probe"),
                crate::engine::http_module::TINY_GIF
            );
            // These optional addresses belong to the disposable guest NIC.
            // The catch-all rule rejects every request that reaches the proxy.
            for name in ["CORDUIT_WININET_LAN_V4", "CORDUIT_WININET_LAN_V6"] {
                let Ok(ip) = std::env::var(name) else {
                    continue;
                };
                let ip: IpAddr = ip.parse().unwrap();
                assert!(match ip {
                    IpAddr::V4(v) => v.is_private(),
                    IpAddr::V6(v) => v.is_unique_local(),
                });
                let server = TcpListener::bind((ip, 0)).unwrap();
                let url = format!("http://{}/local", server.local_addr().unwrap());
                server.set_nonblocking(true).unwrap();
                let worker = std::thread::spawn(move || {
                    let limit = Instant::now() + Duration::from_secs(8);
                    let mut socket = loop {
                        match server.accept() {
                            Ok((s, _)) => break s,
                            Err(e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    && Instant::now() < limit =>
                            {
                                std::thread::sleep(Duration::from_millis(5))
                            }
                            Err(e) => panic!("LAN request missing: {e}"),
                        }
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        assert!(request.len() < 16384);
                        let mut buf = [0; 1024];
                        let count = socket.read(&mut buf).unwrap();
                        assert!(count > 0);
                        request.extend_from_slice(&buf[..count]);
                    }
                    assert!(request.starts_with(b"GET /local HTTP/"));
                    socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nlan",
                        )
                        .unwrap();
                });
                assert_eq!(read(&url), b"lan");
                worker.join().unwrap();
                println!("{name} default_client=direct");
            }
        }
        api::disable_system_proxy().unwrap();
        assert!(query().unwrap() == saved && !api::is_system_proxy_enabled().unwrap());
        api::enable_system_proxy(port).unwrap();
        // An external override of just the exceptions relinquishes ownership.
        let mut edited = selected;
        edited.bypass = "*.office.test".encode_utf16().collect();
        apply(&edited).unwrap();
        assert!(!api::is_system_proxy_enabled().unwrap());
        api::disable_system_proxy().unwrap();
        assert!(query().unwrap() == edited);
        apply(&saved).unwrap();
        assert!(query().unwrap() == saved);
        api::enable_system_proxy(port).unwrap();
        api::stop_proxy().unwrap();
        assert!(query().unwrap() == saved && !api::is_system_proxy_enabled().unwrap());
    }
}
