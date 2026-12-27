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
        // SAFETY: The caller lends a bounded profile for this synchronous call.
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
        // SAFETY: The caller lends a complete packet for this call only.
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
                // SAFETY: The bounded queue owns its packet separately from the host buffer.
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

/// Report the result of the host's process-wide exemption. This does not request it.
#[cfg(target_env = "ohos")]
#[unsafe(no_mangle)]
pub extern "C" fn corduit_ohos_process_protected(protected: bool) {
    let _ = catch_ffi_unwind(|| crate::api::set_ohos_process_protected(protected));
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
        // SAFETY: Registration requires a live synchronous callback that
        // borrows the descriptor only for the duration of this call.
        Some(protect) => crate::netstack::set_protect_callback(move |fd| unsafe { protect(fd) }),
        None => crate::netstack::clear_protect_callback(),
    });
}
