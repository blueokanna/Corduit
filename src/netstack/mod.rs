//! SolidTCP packet handling and TUN integration.
//!
//! With `solidtcp-core` and no default features, [`solidtcp`] provides packet
//! parsing and construction, NAT state, TCP reassembly and send queues. The
//! host supplies the packet transport and a monotonic clock.
//!
//! The `std` feature adds TUN devices, platform routes, DNS interception,
//! TCP connections and UDP sessions through the local SOCKS5 inbound.
//!
//! # TUN requirements with `std`
//!
//! - Windows requires administrator rights and [Wintun](https://www.wintun.net/).
//!   Install `wintun.dll` next to the executable or in its `wintun` subdirectory.
//! - Linux requires `/dev/net/tun` and `CAP_NET_ADMIN` or root privileges.
//! - Native macOS `utun` setup requires root privileges.
//! - Android requires `VpnService` authorization.
#![cfg_attr(
    feature = "std",
    doc = "\nSee [`vpn::TunPacketProcessor`] for a bounded packet queue example and [`route`] for platform routes."
)]

#[cfg(all(feature = "std", target_os = "android"))]
pub mod android_vpn;
#[cfg(all(
    feature = "std",
    any(
        test,
        target_os = "android",
        all(target_os = "linux", not(target_env = "ohos"))
    )
))]
pub mod ebpf;
#[cfg(feature = "std")]
pub mod error;
#[cfg(feature = "std")]
pub mod packet_queue;
#[cfg(feature = "std")]
pub mod route;
#[cfg(any(feature = "std", feature = "solidtcp-core"))]
pub mod solidtcp;
#[cfg(feature = "std")]
pub mod tun;
#[cfg(feature = "std")]
pub mod vpn;
#[cfg(all(feature = "std", windows))]
pub mod wfp;
#[cfg(all(feature = "std", windows))]
pub mod windows_route;
#[cfg(all(feature = "std", windows))]
pub mod windows_vpn;
#[cfg(all(feature = "std", windows))]
pub mod wintun_embed;

// Re-exports
#[cfg(feature = "std")]
pub use error::{NetStackError, Result};
#[cfg(feature = "std")]
pub use route::RouteManager;
#[cfg(feature = "std")]
pub use tun::{DEFAULT_TUN_MTU, TunConfig, TunDevice};
#[cfg(feature = "std")]
pub use vpn::{TunPacketProcessor, TunTrafficStats};

// Re-export the DNS surface a netstack caller may need. RecurseX is the DNS
// engine itself, so its vocabulary is re-exported rather than mirrored; the
// `dns` modules below it are the adapter from a profile to a resolver.
#[cfg(feature = "std")]
pub use crate::dns::{
    HeaderFlags, Message, Name, Question, RData, Rcode, Record, RrClass, RrType, Upstream,
    UpstreamProtocol, bogon, engine_resolver, upstream,
};

// Android-specific exports
#[cfg(all(feature = "std", target_os = "android"))]
pub use tun::{
    ANDROID_PROXY_MODE, ANDROID_VPN_FD, clear_android_vpn_fd, get_android_proxy_mode,
    get_android_vpn_fd, set_android_proxy_mode, set_android_vpn_fd,
};

#[cfg(all(feature = "std", target_env = "ohos"))]
pub use tun::{
    OHOS_PROCESS_PROTECTED, OHOS_VPN_FD, clear_ohos_vpn_fd, get_ohos_vpn_fd,
    is_ohos_process_protected, set_ohos_process_protected, set_ohos_vpn_fd,
};

#[cfg(all(feature = "std", any(target_os = "ios", target_os = "macos")))]
pub use tun::{IOS_VPN_FD, clear_ios_vpn_fd, get_ios_vpn_fd, set_ios_vpn_fd};

#[cfg(all(feature = "std", target_os = "android"))]
pub use android_vpn::{AndroidVpnProcessor, VpnTrafficStats};

#[cfg(all(feature = "std", any(target_os = "android", target_env = "ohos")))]
pub use solidtcp::{
    clear_protect_callback, has_protect_callback, protect_socket, set_protect_callback,
};

// Windows-specific exports
#[cfg(all(feature = "std", windows))]
pub use windows_vpn::{
    WindowsVpnProcessor, WindowsVpnTrafficStats, get_windows_proxy_mode, set_windows_proxy_mode,
};

#[cfg(all(feature = "std", windows))]
pub use windows_route::{WindowsRouteManager, flush_dns_cache, set_tun_dns};

#[cfg(all(feature = "std", windows))]
pub fn check_wintun_available() -> bool {
    wintun_embed::is_wintun_available()
}

/// Check if wintun.dll is available (non-Windows)
#[cfg(all(feature = "std", not(windows)))]
pub fn check_wintun_available() -> bool {
    true // Not needed on non-Windows platforms
}

/// Get the path where wintun.dll should be placed
#[cfg(all(feature = "std", windows))]
pub fn get_wintun_path() -> Option<std::path::PathBuf> {
    wintun_embed::get_wintun_dll_path().ok()
}

/// Get the path where wintun.dll should be placed (non-Windows)
#[cfg(all(feature = "std", not(windows)))]
pub fn get_wintun_path() -> Option<std::path::PathBuf> {
    None
}

/// Ensure wintun.dll is available, downloading if necessary (Windows only)
#[cfg(all(feature = "std", windows))]
pub fn ensure_wintun() -> Result<std::path::PathBuf> {
    // First try to use existing or embedded
    if let Ok(path) = wintun_embed::ensure_wintun_available() {
        return Ok(path);
    }

    // Try to download
    wintun_embed::download_wintun_dll()
}

/// Ensure wintun.dll is available (non-Windows - always succeeds)
#[cfg(all(feature = "std", not(windows)))]
pub fn ensure_wintun() -> Result<std::path::PathBuf> {
    Ok(std::path::PathBuf::new())
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn test_tun_config_default() {
        let config = TunConfig::default();
        assert_eq!(config.name, "Corduit");
        assert_eq!(config.address, std::net::Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(config.mtu, 1400);
    }
}
