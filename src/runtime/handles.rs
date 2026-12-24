//! Process-owned VPN resources and the default engine handle.
use crate::engine::Corduit;
use crate::error::Result;
use std::sync::Arc;

pub(crate) static CORDUIT_INSTANCE: std::sync::LazyLock<Arc<parking_lot::RwLock<Option<Corduit>>>> =
    std::sync::LazyLock::new(|| Arc::new(parking_lot::RwLock::new(None)));

pub(crate) static TUN_LIFECYCLE_LOCK: std::sync::LazyLock<parking_lot::Mutex<()>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(()));

#[cfg(target_os = "android")]
static ANDROID_VPN_PROCESSOR: std::sync::LazyLock<
    Arc<parking_lot::RwLock<Option<Arc<crate::netstack::AndroidVpnProcessor>>>>,
> = std::sync::LazyLock::new(|| Arc::new(parking_lot::RwLock::new(None)));

#[cfg(target_os = "android")]
pub(super) static ANDROID_TUN_DEVICE: std::sync::LazyLock<
    parking_lot::Mutex<Option<crate::netstack::TunDevice>>,
> = std::sync::LazyLock::new(|| parking_lot::Mutex::new(None));

#[cfg(target_os = "android")]
pub(super) static ANDROID_PACKET_TASK: std::sync::LazyLock<
    parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>,
> = std::sync::LazyLock::new(|| parking_lot::Mutex::new(None));

/// Global Windows VPN processor for stats tracking
#[cfg(windows)]
static WINDOWS_VPN_PROCESSOR: std::sync::LazyLock<
    Arc<parking_lot::RwLock<Option<Arc<crate::netstack::WindowsVpnProcessor>>>>,
> = std::sync::LazyLock::new(|| Arc::new(parking_lot::RwLock::new(None)));

/// Global Windows route manager
#[cfg(windows)]
static WINDOWS_ROUTE_MANAGER: std::sync::LazyLock<
    Arc<parking_lot::RwLock<Option<crate::netstack::WindowsRouteManager>>>,
> = std::sync::LazyLock::new(|| Arc::new(parking_lot::RwLock::new(None)));

/// Global Windows TUN device
#[cfg(windows)]
pub(super) static WINDOWS_TUN_DEVICE: std::sync::LazyLock<
    Arc<parking_lot::RwLock<Option<crate::netstack::TunDevice>>>,
> = std::sync::LazyLock::new(|| Arc::new(parking_lot::RwLock::new(None)));

#[cfg(target_os = "linux")]
use super::unix_tun::RUNTIME as UNIX_TUN;

/// Set the global Android VPN processor
#[cfg(target_os = "android")]
pub fn set_android_vpn_processor(processor: Arc<crate::netstack::AndroidVpnProcessor>) {
    let mut guard = ANDROID_VPN_PROCESSOR.write();
    *guard = Some(processor);
    tracing::info!("Android VPN processor stored globally for stats tracking");
}

/// Clear the global Android VPN processor
#[cfg(target_os = "android")]
pub fn clear_android_vpn_processor() {
    let mut guard = ANDROID_VPN_PROCESSOR.write();
    *guard = None;
    tracing::info!("Android VPN processor cleared");
}

/// Get the global Android VPN processor
#[cfg(target_os = "android")]
pub fn get_android_vpn_processor() -> Option<Arc<crate::netstack::AndroidVpnProcessor>> {
    let guard = ANDROID_VPN_PROCESSOR.read();
    guard.clone()
}

#[cfg(target_os = "android")]
pub fn set_android_tun_device(device: crate::netstack::TunDevice) {
    *ANDROID_TUN_DEVICE.lock() = Some(device);
}

#[cfg(target_os = "android")]
pub fn take_android_tun_device() -> Option<crate::netstack::TunDevice> {
    ANDROID_TUN_DEVICE.lock().take()
}

#[cfg(target_os = "android")]
pub fn set_android_packet_task(task: std::thread::JoinHandle<()>) {
    *ANDROID_PACKET_TASK.lock() = Some(task);
}

#[cfg(target_os = "android")]
pub fn take_android_packet_task() -> Option<std::thread::JoinHandle<()>> {
    ANDROID_PACKET_TASK.lock().take()
}

#[cfg(target_env = "ohos")]
pub fn set_ohos_vpn_processor(processor: Arc<crate::netstack::TunPacketProcessor>) {
    UNIX_TUN.lock().processor = Some(processor);
    tracing::info!("OHOS VPN processor stored globally for stats tracking");
}

#[cfg(target_env = "ohos")]
pub fn clear_ohos_vpn_processor() {
    UNIX_TUN.lock().processor = None;
    tracing::info!("OHOS VPN processor cleared");
}

#[cfg(target_env = "ohos")]
pub fn get_ohos_vpn_processor() -> Option<Arc<crate::netstack::TunPacketProcessor>> {
    UNIX_TUN.lock().processor.clone()
}

#[cfg(target_env = "ohos")]
pub fn set_ohos_tun_device(device: crate::netstack::TunDevice) {
    UNIX_TUN.lock().device = Some(device);
}

#[cfg(target_env = "ohos")]
pub fn take_ohos_tun_device() -> Option<crate::netstack::TunDevice> {
    UNIX_TUN.lock().device.take()
}

#[cfg(target_env = "ohos")]
pub fn set_ohos_packet_task(task: std::thread::JoinHandle<()>) {
    UNIX_TUN.lock().task = Some(task);
}

#[cfg(target_env = "ohos")]
pub fn take_ohos_packet_task() -> Option<std::thread::JoinHandle<()>> {
    UNIX_TUN.lock().task.take()
}

#[cfg(target_os = "linux")]
pub fn set_linux_vpn_processor(processor: Arc<crate::netstack::TunPacketProcessor>) {
    UNIX_TUN.lock().processor = Some(processor);
}

#[cfg(target_os = "linux")]
pub fn get_linux_vpn_processor() -> Option<Arc<crate::netstack::TunPacketProcessor>> {
    UNIX_TUN.lock().processor.clone()
}

#[cfg(target_os = "linux")]
pub fn take_linux_vpn_processor() -> Option<Arc<crate::netstack::TunPacketProcessor>> {
    UNIX_TUN.lock().processor.take()
}

#[cfg(target_os = "linux")]
pub fn set_linux_tun_device(device: crate::netstack::TunDevice) {
    UNIX_TUN.lock().device = Some(device);
}

#[cfg(target_os = "linux")]
pub fn take_linux_tun_device() -> Option<crate::netstack::TunDevice> {
    UNIX_TUN.lock().device.take()
}

#[cfg(target_os = "linux")]
pub fn linux_tun_device_is_running() -> bool {
    UNIX_TUN
        .lock()
        .device
        .as_ref()
        .is_some_and(crate::netstack::TunDevice::is_running)
}

#[cfg(target_os = "linux")]
pub fn set_linux_route_manager(manager: crate::netstack::RouteManager) {
    UNIX_TUN.lock().routes = Some(manager);
}

#[cfg(target_os = "linux")]
pub fn take_linux_route_manager() -> Option<crate::netstack::RouteManager> {
    UNIX_TUN.lock().routes.take()
}

#[cfg(target_os = "linux")]
pub fn set_linux_packet_task(task: std::thread::JoinHandle<()>) {
    UNIX_TUN.lock().task = Some(task);
}

#[cfg(target_os = "linux")]
pub fn take_linux_packet_task() -> Option<std::thread::JoinHandle<()>> {
    UNIX_TUN.lock().task.take()
}

#[cfg(target_os = "linux")]
pub fn linux_packet_task_is_running() -> bool {
    UNIX_TUN
        .lock()
        .task
        .as_ref()
        .is_some_and(|task| !task.is_finished())
}

/// Set the global Windows VPN processor
#[cfg(windows)]
pub fn set_windows_vpn_processor(processor: Arc<crate::netstack::WindowsVpnProcessor>) {
    let mut guard = WINDOWS_VPN_PROCESSOR.write();
    *guard = Some(processor);
    tracing::info!("Windows VPN processor stored globally for stats tracking");
}

/// Clear the global Windows VPN processor
#[cfg(windows)]
pub fn clear_windows_vpn_processor() {
    let mut guard = WINDOWS_VPN_PROCESSOR.write();
    *guard = None;
    tracing::info!("Windows VPN processor cleared");
}

/// Get the global Windows VPN processor
#[cfg(windows)]
pub fn get_windows_vpn_processor() -> Option<Arc<crate::netstack::WindowsVpnProcessor>> {
    let guard = WINDOWS_VPN_PROCESSOR.read();
    guard.clone()
}

#[cfg(windows)]
pub fn take_windows_vpn_processor() -> Option<Arc<crate::netstack::WindowsVpnProcessor>> {
    WINDOWS_VPN_PROCESSOR.write().take()
}

/// Set the global Windows route manager
#[cfg(windows)]
pub fn set_windows_route_manager(manager: crate::netstack::WindowsRouteManager) {
    let mut guard = WINDOWS_ROUTE_MANAGER.write();
    *guard = Some(manager);
    tracing::info!("Windows route manager stored globally");
}

/// Get the global Windows route manager
#[cfg(windows)]
pub fn get_windows_route_manager()
-> Option<parking_lot::MappedRwLockReadGuard<'static, crate::netstack::WindowsRouteManager>> {
    let guard = WINDOWS_ROUTE_MANAGER.read();
    if guard.is_some() {
        Some(parking_lot::RwLockReadGuard::map(guard, |opt| {
            opt.as_ref().unwrap()
        }))
    } else {
        None
    }
}

/// Get mutable access to the global Windows route manager
#[cfg(windows)]
pub fn get_windows_route_manager_mut()
-> Option<parking_lot::MappedRwLockWriteGuard<'static, crate::netstack::WindowsRouteManager>> {
    let guard = WINDOWS_ROUTE_MANAGER.write();
    if guard.is_some() {
        Some(parking_lot::RwLockWriteGuard::map(guard, |opt| {
            opt.as_mut().unwrap()
        }))
    } else {
        None
    }
}

/// Clear the global Windows route manager
#[cfg(windows)]
pub fn clear_windows_route_manager() {
    let mut guard = WINDOWS_ROUTE_MANAGER.write();
    *guard = None;
    tracing::info!("Windows route manager cleared");
}

#[cfg(windows)]
pub fn take_windows_route_manager() -> Option<crate::netstack::WindowsRouteManager> {
    WINDOWS_ROUTE_MANAGER.write().take()
}

/// Set the global Windows TUN device
#[cfg(windows)]
pub fn set_windows_tun_device(device: crate::netstack::TunDevice) {
    let mut guard = WINDOWS_TUN_DEVICE.write();
    *guard = Some(device);
    tracing::info!("Windows TUN device stored globally");
}

/// Clear the global Windows TUN device
#[cfg(windows)]
pub fn clear_windows_tun_device() {
    let mut guard = WINDOWS_TUN_DEVICE.write();
    *guard = None;
    tracing::info!("Windows TUN device cleared");
}

/// Take the global Windows TUN device (removes it from global state)
#[cfg(windows)]
pub fn take_windows_tun_device() -> Option<crate::netstack::TunDevice> {
    let mut guard = WINDOWS_TUN_DEVICE.write();
    guard.take()
}

/// Get the global Corduit instance
pub(super) fn get_corduit_instance() -> Result<Arc<parking_lot::RwLock<Option<Corduit>>>> {
    Ok(Arc::clone(&CORDUIT_INSTANCE))
}
