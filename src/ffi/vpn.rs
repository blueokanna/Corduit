//! In-process host interfaces. Packet bytes and function pointers never pass through RPC.
use super::catch_ffi_unwind;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use crate::api::unix_tun;

/// Start only the proxy in an extension process that exclusively owns the engine.
///
/// # Safety
/// `profile` must remain readable for `len` bytes until this call returns.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_packet_flow_start_proxy(profile: *const u8, len: usize) -> i32 {
    if profile.is_null() || len == 0 || len > crate::engine::Config::MAX_PROFILE_BYTES {
        return -1;
    }
    catch_ffi_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(profile, len) };
        if std::str::from_utf8(bytes)
            .is_ok_and(|text| crate::api::start_packet_flow_proxy(text).is_ok())
        {
            0
        } else {
            -1
        }
    })
    .unwrap_or(-1)
}

/// Start a Network Extension packet flow after the local inbound is ready.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[unsafe(no_mangle)]
pub extern "C" fn corduit_packet_flow_start(mode: i32, mtu: u16) -> u64 {
    catch_ffi_unwind(|| {
        unix_tun::start_packet_flow(mode, mtu).unwrap_or_else(|error| {
            tracing::error!(%error, "Could not start packet flow");
            0
        })
    })
    .unwrap_or(0)
}

/// Submit one IP packet without the utun address-family prefix.
///
/// # Safety
/// `data` must remain readable for `len` bytes until this call returns.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_packet_flow_submit(id: u64, data: *const u8, len: usize) -> i32 {
    if id == 0
        || data.is_null()
        || len == 0
        || len > crate::netstack::packet_queue::MAX_PACKET_BYTES
    {
        return -1;
    }
    catch_ffi_unwind(|| {
        let Some(flow) = unix_tun::packet_flow(id) else {
            return -1;
        };
        let packet = unsafe { std::slice::from_raw_parts(data, len) };
        flow.submit(packet).map_or(-1, i32::from)
    })
    .unwrap_or(-1)
}

/// Read a raw IP reply on a dedicated host queue. A zero timeout polls once.
///
/// # Safety
/// `out` must point to at least `capacity` writable bytes exclusively owned by the caller.
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_packet_flow_read(
    id: u64,
    out: *mut u8,
    capacity: usize,
    timeout_ms: u32,
) -> i32 {
    if id == 0 || out.is_null() || capacity < crate::netstack::packet_queue::MAX_PACKET_BYTES {
        return -1;
    }
    catch_ffi_unwind(|| {
        let Some(flow) = unix_tun::packet_flow(id) else {
            return -1;
        };
        let timeout = std::time::Duration::from_millis(u64::from(timeout_ms.min(1000)));
        match flow.receive(timeout) {
            Ok(Some(packet)) if !packet.is_empty() && packet.len() <= capacity => {
                unsafe { std::ptr::copy_nonoverlapping(packet.as_ptr(), out, packet.len()) };
                packet.len() as i32
            }
            Ok(None) => 0,
            _ => -1,
        }
    })
    .unwrap_or(-1)
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
#[unsafe(no_mangle)]
pub extern "C" fn corduit_packet_flow_stop(id: u64) -> i32 {
    catch_ffi_unwind(|| unix_tun::stop_packet_flow(id).map_or(-1, |()| 0)).unwrap_or(-1)
}

/// Start the stack over a configured, borrowed kernel utun control socket.
/// The caller retains the original and manages its routes. Serialize lifecycle
/// operations in the owning host. Stop with disable_tun_mode.
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[unsafe(no_mangle)]
pub extern "C" fn corduit_apple_utun_start(fd: i32, mode: i32) -> i32 {
    use std::os::fd::{AsFd, FromRawFd};
    let mode = match mode {
        1 => "global",
        2 => "direct",
        3 => "rule",
        _ => return -1,
    };
    catch_ffi_unwind(|| {
        let owned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if owned < 0 {
            return -1;
        }
        let file = unsafe { std::os::fd::OwnedFd::from_raw_fd(owned) };
        crate::api::start_apple_utun(mode, file.as_fd()).map_or(-1, |_| 0)
    })
    .unwrap_or(-1)
}

/// # Safety
/// `users` must be readable for `count` native UIDs, or null with count zero.
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_apple_utun_uid_guard(users: *const u32, count: usize) -> i32 {
    if count > 256 || (count > 0 && users.is_null()) {
        return -1;
    }
    catch_ffi_unwind(|| {
        let selection = if count == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(users, count) }
        };
        crate::api::set_apple_tun_uid_guard(selection).map_or(-1, |()| 0)
    })
    .unwrap_or(-1)
}

/// Return the in-process SOCKS listener and RFC 1929 credentials for the macOS
/// flow provider. The versioned header is [version, family, port_be, address,
/// username_len, username, password_len, password]. No RPC exposes this value.
///
/// # Safety
/// `out` must lend a writable 532-byte buffer exclusively to this call.
#[cfg(target_os = "macos")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_transparent_endpoint(out: *mut u8, size: usize) -> i32 {
    if out.is_null() || size < 532 {
        return -1;
    }
    catch_ffi_unwind(|| {
        crate::runtime::with_instance(|engine| {
            let config = engine.config();
            let endpoint = crate::runtime::tun_proxy_addr(config)?;
            let mut header = zeroize::Zeroizing::new([0u8; 532]);
            header[0] = 1;
            header[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
            let mut at = match endpoint.ip() {
                std::net::IpAddr::V4(ip) => {
                    header[1] = 4;
                    header[4..8].copy_from_slice(&ip.octets());
                    8
                }
                std::net::IpAddr::V6(ip) => {
                    header[1] = 6;
                    header[4..20].copy_from_slice(&ip.octets());
                    20
                }
            };
            if let Some(auth) = config
                .general
                .authentication
                .as_ref()
                .and_then(|users| users.first())
            {
                for field in [&auth.username, &auth.password] {
                    if !(1..=255).contains(&field.len()) {
                        return Ok(-1);
                    }
                    header[at] = field.len() as u8;
                    at += 1;
                    header[at..at + field.len()].copy_from_slice(field.as_bytes());
                    at += field.len();
                }
            } else {
                at += 2;
            }
            unsafe { std::ptr::copy_nonoverlapping(header.as_ptr(), out, at) };
            Ok(at as i32)
        })
        .unwrap_or(-1)
    })
    .unwrap_or(-1)
}

/// Report the result of the host's process-wide exemption. This does not request it.
#[cfg(target_env = "ohos")]
#[unsafe(no_mangle)]
pub extern "C" fn corduit_ohos_process_protected(protected: bool) {
    let _ = catch_ffi_unwind(|| crate::api::set_ohos_process_protected(protected));
}

#[cfg(target_env = "ohos")]
static OHOS_EXTENSION: parking_lot::Mutex<Option<u64>> = parking_lot::Mutex::new(None);

/// Start the dedicated extension engine after protectProcessNet has succeeded.
///
/// # Safety
/// `profile` must remain readable for `len` bytes. Keep the VPN connection and
/// its descriptor alive until the matching stop returns successfully.
#[cfg(target_env = "ohos")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_ohos_extension_start(
    fd: i32,
    profile: *const u8,
    len: usize,
) -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    if fd < 0 || profile.is_null() || len == 0 || len > crate::engine::Config::MAX_PROFILE_BYTES {
        return 0;
    }
    catch_ffi_unwind(|| {
        let mut active = OHOS_EXTENSION.lock();
        if active.is_some()
            || crate::api::get_ohos_vpn_fd() >= 0
            || crate::netstack::has_protect_callback()
        {
            return 0;
        }
        let bytes = unsafe { std::slice::from_raw_parts(profile, len) };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return 0;
        };
        crate::api::set_ohos_vpn_fd(fd);
        crate::api::set_ohos_process_protected(true);
        if let Err(error) = crate::api::start_packet_flow_proxy(text) {
            crate::api::clear_ohos_vpn_fd();
            tracing::error!(%error, "HarmonyOS engine startup failed");
            return 0;
        }
        if !matches!(crate::api::start_ohos_vpn(), Ok(true)) {
            let _ = crate::api::stop_proxy();
            crate::api::clear_ohos_vpn_fd();
            return 0;
        }
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        *active = Some(id);
        id
    })
    .unwrap_or(0)
}

/// A delayed destroy callback must never stop a replacement VPN session.
#[cfg(target_env = "ohos")]
#[unsafe(no_mangle)]
pub extern "C" fn corduit_ohos_extension_stop(id: u64) -> i32 {
    catch_ffi_unwind(|| {
        let mut active = OHOS_EXTENSION.lock();
        if *active != Some(id) || crate::api::stop_proxy().is_err() {
            return -1;
        }
        crate::api::clear_ohos_vpn_fd();
        *active = None;
        0
    })
    .unwrap_or(-1)
}

/// Register a synchronous VpnExtensionAbility socket protector or clear it with null.
///
/// # Safety
/// The callback must stay loaded until unregistered and all calls have returned.
/// It may run on multiple threads. It must leave the borrowed descriptor open
/// and must not call back into registration or unwind.
#[cfg(target_env = "ohos")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn corduit_ohos_set_protector(
    protect: Option<unsafe extern "C" fn(i32) -> bool>,
) {
    let _ = catch_ffi_unwind(|| match protect {
        Some(protect) => crate::netstack::set_protect_callback(move |fd| unsafe { protect(fd) }),
        None => crate::netstack::clear_protect_callback(),
    });
}
