//! Host VPN descriptors and socket protection shared by TUN and outbound sockets.

use std::io;
#[cfg(target_env = "ohos")]
use std::sync::atomic::AtomicBool;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    target_env = "ohos"
))]
use std::sync::atomic::{AtomicI32, Ordering};
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    target_env = "ohos"
))]
use tracing::info;

#[cfg(any(target_os = "android", target_env = "ohos", test))]
mod protection;
#[cfg(target_os = "android")]
static VPN: protection::Protection<'static> = protection::Protection::new(&ANDROID_VPN_FD, None);
#[cfg(target_env = "ohos")]
static VPN: protection::Protection<'static> =
    protection::Protection::new(&OHOS_VPN_FD, Some(&OHOS_PROCESS_PROTECTED));

/// Register a synchronous socket protector. It must not re-enter VPN registration.
#[cfg(any(target_os = "android", target_env = "ohos"))]
pub fn set_protect_callback<F>(callback: F)
where
    F: Fn(i32) -> bool + Send + Sync + 'static,
{
    VPN.replace(Some(Box::new(callback)));
    courierust::courierust_net::outbound::network_changed();
    info!("Socket protect callback registered");
}

/// Unregister the protector after any in-flight calls have finished.
#[cfg(any(target_os = "android", target_env = "ohos"))]
pub fn clear_protect_callback() {
    VPN.replace(None);
    courierust::courierust_net::outbound::network_changed();
    info!("Socket protect callback cleared");
}

#[cfg(any(target_os = "android", target_env = "ohos"))]
pub fn has_protect_callback() -> bool {
    VPN.has_callback()
}

/// Explicitly invoke the host callback, returning false if it is missing.
#[cfg(any(target_os = "android", target_env = "ohos"))]
pub fn protect_socket(fd: i32) -> bool {
    VPN.protect_socket(fd)
}

/// Exempt a socket from the VPN before binding or connecting. An active VPN
/// without a working protector fails with `PermissionDenied` unless OHOS has
/// already exempted the process. A registered callback also runs before startup.
#[cfg(any(target_os = "android", target_env = "ohos"))]
pub fn protect_outbound_fd(fd: i32) -> io::Result<()> {
    VPN.protect_outbound_fd(fd)
}

/// Outbound sockets need no per-descriptor VPN exemption on this platform.
#[cfg(not(any(target_os = "android", target_env = "ohos")))]
pub fn protect_outbound_fd(_fd: i32) -> io::Result<()> {
    Ok(())
}

/// Global Android VPN file descriptor
/// Set by the Android layer when VPN service starts
#[cfg(target_os = "android")]
pub static ANDROID_VPN_FD: AtomicI32 = AtomicI32::new(-1);

/// Set the Android VPN file descriptor from the Java/Kotlin layer
#[cfg(target_os = "android")]
pub fn set_android_vpn_fd(fd: i32) {
    info!("Setting Android VPN fd to {}", fd);
    VPN.set_fd(fd);
    courierust::courierust_net::outbound::network_changed();
}

/// Get the current Android VPN file descriptor
#[cfg(target_os = "android")]
pub fn get_android_vpn_fd() -> i32 {
    ANDROID_VPN_FD.load(Ordering::SeqCst)
}

/// Clear the Android VPN file descriptor (called when VPN stops)
#[cfg(target_os = "android")]
pub fn clear_android_vpn_fd() {
    info!("Clearing Android VPN fd");
    if VPN.clear_fd() {
        courierust::courierust_net::outbound::network_changed();
    }
}

/// Explicit Network Extension packet tunnel descriptor on iOS or macOS.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub static IOS_VPN_FD: AtomicI32 = AtomicI32::new(-1);

/// Set the iOS VPN file descriptor from the Swift/Objective-C layer
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn set_ios_vpn_fd(fd: i32) {
    info!("Setting iOS VPN fd to {}", fd);
    IOS_VPN_FD.store(fd, Ordering::SeqCst);
    courierust::courierust_net::outbound::network_changed();
}

/// Get the current iOS VPN file descriptor
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn get_ios_vpn_fd() -> i32 {
    IOS_VPN_FD.load(Ordering::SeqCst)
}

/// Clear the iOS VPN file descriptor (called when VPN stops)
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn clear_ios_vpn_fd() {
    info!("Clearing iOS VPN fd");
    if IOS_VPN_FD.swap(-1, Ordering::SeqCst) >= 0 {
        courierust::courierust_net::outbound::network_changed();
    }
}

/// Global OHOS VPN file descriptor.
///
/// Set by the HarmonyOS `VpnExtensionAbility`: the extension creates the VPN
/// connection, receives the tun fd from `vpnConnection.create()`, and hands it
/// to the engine through this slot before starting the packet path.
#[cfg(target_env = "ohos")]
pub static OHOS_VPN_FD: AtomicI32 = AtomicI32::new(-1);

/// Set the OHOS VPN file descriptor from the VpnExtensionAbility layer
#[cfg(target_env = "ohos")]
pub fn set_ohos_vpn_fd(fd: i32) {
    info!("Setting OHOS VPN fd to {}", fd);
    if fd < 0 {
        clear_ohos_vpn_fd();
        return;
    }
    VPN.set_fd(fd);
    courierust::courierust_net::outbound::network_changed();
}

/// Get the current OHOS VPN file descriptor
#[cfg(target_env = "ohos")]
pub fn get_ohos_vpn_fd() -> i32 {
    OHOS_VPN_FD.load(Ordering::SeqCst)
}

/// Clear the OHOS VPN file descriptor (called when the VPN stops)
#[cfg(target_env = "ohos")]
pub fn clear_ohos_vpn_fd() {
    info!("Clearing OHOS VPN fd");
    if VPN.clear_fd() {
        courierust::courierust_net::outbound::network_changed();
    }
}

/// Whether the OHOS engine process was exempted from its own tunnel through
/// `protectProcessNet` (API 22+) instead of per-fd `protect` callbacks.
#[cfg(target_env = "ohos")]
pub static OHOS_PROCESS_PROTECTED: AtomicBool = AtomicBool::new(false);

/// Record that the whole process was exempted from the tunnel.
#[cfg(target_env = "ohos")]
pub fn set_ohos_process_protected(protected: bool) {
    if VPN.set_process_protected(protected) {
        courierust::courierust_net::outbound::network_changed();
    }
}

/// Whether the process-level exemption is in force.
#[cfg(target_env = "ohos")]
pub fn is_ohos_process_protected() -> bool {
    OHOS_PROCESS_PROTECTED.load(Ordering::SeqCst)
}
