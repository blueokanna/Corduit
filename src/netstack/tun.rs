use crate::common::cancel::CancellationToken;
use crate::netstack::error::{NetStackError, Result};
use crate::netstack::packet_queue::{self, PacketSender};
use bytes::BytesMut;
use std::net::Ipv4Addr;
use std::sync::Arc;

#[cfg(any(target_os = "android", target_os = "ios", target_env = "ohos"))]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;
#[cfg(any(windows, target_os = "android", target_os = "ios", target_env = "ohos"))]
use tracing::debug;
use tracing::{error, info, warn};

/// How long TUN worker threads wait between polls when idle.
const TUN_POLL_TIMEOUT: Duration = Duration::from_millis(100);

/// A `std::sync::mpsc::Receiver` that can cross thread boundaries.
///
/// `std::sync::mpsc::Receiver<T>` is `Send` when `T: Send`, but never `Sync`. Here the
/// receiver is created on the thread that starts the TUN device, stored in
/// `TunDevice`, and moved out exactly once (via `take_receiver` / `recv`)
/// before being used on a single consumer thread. It is never shared — this
/// wrapper only exposes `&mut self` accessors, so two threads can never race
/// on the underlying channel.
///
/// # Safety
/// - `Send` is derived from the inner receiver and requires `T: Send`.
/// - `Sync`: a shared reference cannot reach the inner receiver (all
///   accessors require `&mut self`), so concurrent access is impossible. The
///   payload must still be safe to transfer between threads.
///
/// Non-`Send` payloads must not become transferable through this wrapper:
///
/// ```compile_fail
/// use corduit::netstack::tun::SendReceiver;
/// fn require_send<T: Send>() {}
/// require_send::<SendReceiver<std::rc::Rc<()>>>();
/// ```
///
/// ```compile_fail
/// use corduit::netstack::tun::SendReceiver;
/// fn require_sync<T: Sync>() {}
/// require_sync::<SendReceiver<std::rc::Rc<()>>>();
/// ```
#[repr(transparent)]
pub struct SendReceiver<T> {
    inner: mpsc::Receiver<T>,
}

unsafe impl<T: Send> Sync for SendReceiver<T> {}

impl<T> SendReceiver<T> {
    fn new(rx: mpsc::Receiver<T>) -> Self {
        Self { inner: rx }
    }

    /// Block until a value is available, checking at most every `timeout`.
    pub fn recv_timeout(&mut self, timeout: Duration) -> std::result::Result<T, RecvTimeoutError> {
        self.inner.recv_timeout(timeout)
    }

    /// Block until a value is available or the channel disconnects.
    pub fn recv(&mut self) -> std::result::Result<T, mpsc::RecvError> {
        self.inner.recv()
    }

    /// Attempt to receive without blocking.
    pub fn try_recv(&mut self) -> std::result::Result<T, mpsc::TryRecvError> {
        self.inner.try_recv()
    }
}

/// Global Android VPN file descriptor
/// Set by the Android layer when VPN service starts
#[cfg(target_os = "android")]
pub static ANDROID_VPN_FD: AtomicI32 = AtomicI32::new(-1);

/// Global Android VPN proxy mode
/// 0 = rule, 1 = global, 2 = direct
#[cfg(target_os = "android")]
pub static ANDROID_PROXY_MODE: AtomicI32 = AtomicI32::new(0);

/// Set the Android VPN file descriptor from the Java/Kotlin layer
#[cfg(target_os = "android")]
pub fn set_android_vpn_fd(fd: i32) {
    info!("Setting Android VPN fd to {}", fd);
    ANDROID_VPN_FD.store(fd, Ordering::SeqCst);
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
    ANDROID_VPN_FD.store(-1, Ordering::SeqCst);
}

/// Set the Android proxy mode
/// mode: 0 = rule, 1 = global, 2 = direct
#[cfg(target_os = "android")]
pub fn set_android_proxy_mode(mode: i32) {
    info!("Setting Android proxy mode to {}", mode);
    ANDROID_PROXY_MODE.store(mode, Ordering::SeqCst);
}

/// Get the current Android proxy mode
#[cfg(target_os = "android")]
pub fn get_android_proxy_mode() -> i32 {
    ANDROID_PROXY_MODE.load(Ordering::SeqCst)
}

/// Global iOS VPN file descriptor
/// Set by the iOS layer (NetworkExtension PacketTunnelProvider) when the VPN starts
#[cfg(target_os = "ios")]
pub static IOS_VPN_FD: AtomicI32 = AtomicI32::new(-1);

/// Set the iOS VPN file descriptor from the Swift/Objective-C layer
#[cfg(target_os = "ios")]
pub fn set_ios_vpn_fd(fd: i32) {
    info!("Setting iOS VPN fd to {}", fd);
    IOS_VPN_FD.store(fd, Ordering::SeqCst);
}

/// Get the current iOS VPN file descriptor
#[cfg(target_os = "ios")]
pub fn get_ios_vpn_fd() -> i32 {
    IOS_VPN_FD.load(Ordering::SeqCst)
}

/// Clear the iOS VPN file descriptor (called when VPN stops)
#[cfg(target_os = "ios")]
pub fn clear_ios_vpn_fd() {
    info!("Clearing iOS VPN fd");
    IOS_VPN_FD.store(-1, Ordering::SeqCst);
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
    OHOS_VPN_FD.store(fd, Ordering::SeqCst);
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
    OHOS_VPN_FD.store(-1, Ordering::SeqCst);
}

/// Whether the OHOS engine process was exempted from its own tunnel through
/// `protectProcessNet` (API 22+) instead of per-fd `protect` callbacks.
#[cfg(target_env = "ohos")]
pub static OHOS_PROCESS_PROTECTED: AtomicBool = AtomicBool::new(false);

/// Record that the whole process was exempted from the tunnel.
#[cfg(target_env = "ohos")]
pub fn set_ohos_process_protected(protected: bool) {
    OHOS_PROCESS_PROTECTED.store(protected, Ordering::SeqCst);
}

/// Whether the process-level exemption is in force.
#[cfg(target_env = "ohos")]
pub fn is_ohos_process_protected() -> bool {
    OHOS_PROCESS_PROTECTED.load(Ordering::SeqCst)
}

/// TUN device configuration
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub mtu: u16,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "Corduit".to_string(),
            address: Ipv4Addr::new(198, 18, 0, 1),
            netmask: Ipv4Addr::new(255, 255, 0, 0),
            mtu: 1500,
            gateway: None,
            dns: vec![Ipv4Addr::new(198, 18, 0, 2)],
        }
    }
}

impl TunConfig {
    /// Prefix length implied by [`TunConfig::netmask`].
    ///
    /// Both platform setup paths want it: `netsh` (Windows) and `tun_rs`
    /// (Linux/macOS/BSD) configure the interface from a prefix length, not
    /// from a dotted mask.
    pub fn prefix_len(&self) -> u8 {
        self.netmask
            .octets()
            .iter()
            .map(|o| o.count_ones() as u8)
            .sum()
    }
}

/// TUN device wrapper
pub struct TunDevice {
    config: TunConfig,
    tx: Option<PacketSender>,
    rx: Option<SendReceiver<BytesMut>>,
    running: Arc<AtomicBool>,
    shutdown: Option<CancellationToken>,
    #[cfg(windows)]
    windows_session: Option<Arc<wintun_bindings::Session>>,
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
    ))]
    unix_workers: Vec<std::thread::JoinHandle<()>>,
}

impl TunDevice {
    pub fn new(name: &str, addr: &str, netmask: &str) -> Result<Self> {
        let address: Ipv4Addr = addr
            .parse()
            .map_err(|e| NetStackError::Parse(format!("Invalid address: {}", e)))?;
        let netmask: Ipv4Addr = netmask
            .parse()
            .map_err(|e| NetStackError::Parse(format!("Invalid netmask: {}", e)))?;

        Self::with_config(TunConfig {
            name: name.to_string(),
            address,
            netmask,
            ..Default::default()
        })
    }

    pub fn with_config(config: TunConfig) -> Result<Self> {
        Ok(Self {
            config,
            tx: None,
            rx: None,
            running: Arc::new(AtomicBool::new(false)),
            shutdown: None,
            #[cfg(windows)]
            windows_session: None,
            #[cfg(any(
                all(target_os = "linux", not(target_env = "ohos")),
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
            ))]
            unix_workers: Vec::new(),
        })
    }

    pub fn config(&self) -> &TunConfig {
        &self.config
    }
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn start(&mut self) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }
        self.release_workers();
        info!("Starting TUN device: {}", self.config.name);
        self.running = Arc::new(AtomicBool::new(true));

        #[cfg(windows)]
        if let Err(error) = self.start_windows() {
            self.release_workers();
            return Err(error);
        }

        #[cfg(any(
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
        ))]
        if let Err(error) = self.start_unix() {
            self.release_workers();
            return Err(error);
        }

        #[cfg(target_os = "android")]
        if let Err(error) = self.start_android() {
            self.release_workers();
            return Err(error);
        }

        #[cfg(target_os = "ios")]
        if let Err(error) = self.start_ios() {
            self.release_workers();
            return Err(error);
        }

        #[cfg(target_env = "ohos")]
        if let Err(error) = self.start_ohos() {
            self.release_workers();
            return Err(error);
        }

        info!("TUN device {} started successfully", self.config.name);
        Ok(())
    }

    #[cfg(windows)]
    fn start_windows(&mut self) -> Result<()> {
        use crate::netstack::wintun_embed;
        use wintun_bindings::Adapter;
        // 4 MiB per ring absorbs bursts without reserving the 64 MiB maximum.
        const RING_CAPACITY: u32 = 4 * 1024 * 1024;

        let dll_path = match wintun_embed::ensure_wintun_available() {
            Ok(path) => path,
            Err(_) => wintun_embed::download_wintun_dll()?,
        };

        info!("Loading wintun.dll from {:?}", dll_path);

        let wintun = unsafe {
            wintun_bindings::load_from_path(&dll_path)
                .map_err(|e| NetStackError::TunError(format!("Failed to load wintun.dll: {}", e)))?
        };

        let adapter = match Adapter::open(&wintun, &self.config.name) {
            Ok(adapter) => {
                info!("Opened existing adapter: {}", self.config.name);
                adapter
            }
            Err(_) => {
                info!("Creating new adapter: {}", self.config.name);
                Adapter::create(&wintun, &self.config.name, "Corduit", None).map_err(|e| {
                    NetStackError::TunError(format!("Failed to create adapter: {}", e))
                })?
            }
        };

        let prefix_len = self.config.prefix_len();
        self.configure_windows_adapter(prefix_len)?;

        let session = adapter
            .start_session(RING_CAPACITY)
            .map_err(|e| NetStackError::TunError(format!("Failed to start session: {}", e)))?;

        info!(
            "Wintun session started with ring capacity: {} bytes",
            RING_CAPACITY
        );

        let (tx_to_tun, rx_from_stack) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel::<BytesMut>(1024);
        let shutdown = CancellationToken::new();

        self.tx = Some(tx_to_tun);
        self.rx = Some(SendReceiver::new(rx_from_tun));
        self.shutdown = Some(shutdown.clone());
        self.windows_session = Some(session.clone());

        let running = self.running.clone();
        let session_read = session.clone();
        let session_write = session.clone();

        let running_read = running.clone();
        let shutdown_read = shutdown.clone();
        std::thread::Builder::new()
            .name("tun-read".into())
            .spawn(move || {
                info!("TUN read task started");

                loop {
                    if !running_read.load(Ordering::Relaxed) || shutdown_read.is_cancelled() {
                        break;
                    }

                    match session_read.receive_blocking() {
                        Ok(packet) => {
                            let data = BytesMut::from(packet.bytes());
                            if matches!(
                                tx_to_stack.try_send(data),
                                Err(mpsc::TrySendError::Disconnected(_))
                            ) {
                                debug!("Stack receiver dropped");
                                break;
                            }
                        }
                        Err(e) => {
                            let err_str = e.to_string();
                            if err_str.contains("shutdown") || err_str.contains("EOF") {
                                info!("TUN adapter terminating");
                                break;
                            } else {
                                warn!("TUN read error: {}", e);
                                std::thread::sleep(Duration::from_millis(10));
                            }
                        }
                    }
                }
                shutdown_read.cancel();
                running_read.store(false, Ordering::Relaxed);
                info!("TUN read task stopped");
            })
            .map_err(NetStackError::Io)?;

        let running_write = running.clone();
        let shutdown_write = shutdown.clone();
        let rx_from_stack = rx_from_stack;
        std::thread::Builder::new()
            .name("tun-write".into())
            .spawn(move || {
                info!("TUN write task started");

                loop {
                    if shutdown_write.is_cancelled() {
                        debug!("TUN shutdown requested");
                        break;
                    }

                    match rx_from_stack.recv_timeout(TUN_POLL_TIMEOUT) {
                        Ok(packet) => {
                            let Ok(len) = u16::try_from(packet.len()) else {
                                warn!("Discarding oversized Wintun packet");
                                continue;
                            };
                            match session_write.allocate_send_packet(len) {
                                Ok(mut send_packet) => {
                                    send_packet.bytes_mut().copy_from_slice(&packet);
                                    session_write.send_packet(send_packet);
                                }
                                Err(e) => {
                                    if !e.to_string().contains("ERROR_BUFFER_OVERFLOW") {
                                        error!("Failed to allocate send packet: {}", e);
                                    }
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                shutdown_write.cancel();
                running_write.store(false, Ordering::Relaxed);
                info!("TUN write task stopped");
            })
            .map_err(NetStackError::Io)?;

        Ok(())
    }

    #[cfg(windows)]
    fn configure_windows_adapter(&self, prefix_len: u8) -> Result<()> {
        use std::process::Command;

        let name = crate::netstack::windows_route::sanitize_interface_name(&self.config.name)
            .map_err(NetStackError::InvalidConfig)?;

        let ip_str = self.config.address.to_string();
        info!(
            "Configuring adapter with IP: {}/{} and name {:?}",
            ip_str, prefix_len, name
        );

        match Command::new("netsh")
            .args([
                "interface",
                "ip",
                "set",
                "address",
                &format!("name=\"{}\"", name),
                "source=static",
                &format!("addr={}", ip_str),
                &format!("mask={}", self.config.netmask),
                "gateway=none",
            ])
            .output()
        {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                return Err(NetStackError::InterfaceError(format!(
                    "netsh could not set the adapter address: {} {}",
                    String::from_utf8_lossy(&output.stdout).trim(),
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            Err(error) => return Err(NetStackError::Io(error)),
        }

        // Set MTU
        let _ = Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "subinterface",
                &format!("\"{}\"", name),
                &format!("mtu={}", self.config.mtu),
                "store=active",
            ])
            .output();

        for (i, dns) in self.config.dns.iter().enumerate() {
            let mut args = vec![
                "interface".to_string(),
                "ip".to_string(),
                if i == 0 { "set" } else { "add" }.to_string(),
                "dns".to_string(),
                format!("name=\"{}\"", name),
            ];
            if i == 0 {
                args.push("source=static".to_string());
            }
            args.push(format!("addr={}", dns));
            if i == 0 {
                args.push("register=primary".to_string());
                args.push("validate=no".to_string());
            }
            match Command::new("netsh").args(&args).output() {
                Ok(output) if output.status.success() => {}
                Ok(output) => {
                    return Err(NetStackError::InterfaceError(format!(
                        "netsh could not set DNS {dns}: {} {}",
                        String::from_utf8_lossy(&output.stdout).trim(),
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                Err(error) => return Err(NetStackError::Io(error)),
            }
        }

        let _ = Command::new("powershell")
            .args([
                "-Command",
                &format!(
                    "Set-NetIPInterface -InterfaceAlias '{}' -InterfaceMetric 1 -ErrorAction SilentlyContinue",
                    name
                ),
            ])
            .output();

        // Also set IPv4 interface metric via netsh for compatibility
        let _ = Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "interface",
                &format!("\"{}\"", name),
                "metric=1",
            ])
            .output();

        info!("Adapter configured successfully with high priority DNS");
        Ok(())
    }

    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
    ))]
    fn start_unix(&mut self) -> Result<()> {
        use std::os::fd::AsRawFd;
        use tun_rs::DeviceBuilder;

        let prefix_len = self.config.prefix_len();

        let device = DeviceBuilder::new()
            .name(&self.config.name)
            .ipv4(self.config.address, prefix_len, None::<Ipv4Addr>)
            .mtu(self.config.mtu)
            .build_sync()
            .map_err(|e| NetStackError::TunError(format!("Failed to create TUN: {}", e)))?;
        device.set_nonblocking(true).map_err(NetStackError::Io)?;
        let device = Arc::new(device);

        info!(
            "TUN device created: {} with address {}/{}",
            self.config.name, self.config.address, prefix_len
        );

        let (tx_to_tun, rx_from_stack) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel::<BytesMut>(1024);
        let shutdown = CancellationToken::new();

        self.tx = Some(tx_to_tun);
        self.rx = Some(SendReceiver::new(rx_from_tun));
        self.shutdown = Some(shutdown.clone());

        let running_read = self.running.clone();
        let shutdown_read = shutdown.clone();
        let read_device = Arc::clone(&device);
        let reader = std::thread::Builder::new()
            .name("tun-read".into())
            .spawn(move || {
                let mut read_buf = vec![0u8; 65535];

                loop {
                    if !running_read.load(Ordering::Relaxed) || shutdown_read.is_cancelled() {
                        break;
                    }

                    let mut pfd = libc::pollfd {
                        fd: read_device.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ret = unsafe { libc::poll(&mut pfd, 1, 100) };
                    if ret < 0 {
                        let e = std::io::Error::last_os_error();
                        if e.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        error!("TUN poll error: {}", e);
                        break;
                    }
                    if ret == 0 {
                        continue;
                    }
                    if pfd.revents & libc::POLLIN == 0 {
                        error!("TUN descriptor stopped accepting reads: {}", pfd.revents);
                        break;
                    }
                    match read_device.recv(&mut read_buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let packet = BytesMut::from(&read_buf[..n]);
                            if matches!(
                                tx_to_stack.try_send(packet),
                                Err(mpsc::TrySendError::Disconnected(_))
                            ) {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => {
                            error!("TUN read error: {e}");
                            break;
                        }
                    }
                }

                shutdown_read.cancel();
                running_read.store(false, Ordering::Relaxed);
                info!("TUN read task stopped");
            })
            .map_err(NetStackError::Io)?;
        self.unix_workers.push(reader);

        let running_write = self.running.clone();
        let writer = std::thread::Builder::new()
            .name("tun-write".into())
            .spawn(move || {
                while !shutdown.is_cancelled() {
                    match rx_from_stack.recv_timeout(TUN_POLL_TIMEOUT) {
                        Ok(packet) => {
                            while !shutdown.is_cancelled() {
                                match device.send(&packet) {
                                    Ok(n) if n == packet.len() => break,
                                    Ok(n) => {
                                        error!("TUN accepted {n} of {} packet bytes", packet.len());
                                        break;
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                                        continue;
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                    Err(e) => {
                                        error!("TUN write error: {e}");
                                        break;
                                    }
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }

                shutdown.cancel();
                running_write.store(false, Ordering::Relaxed);
                info!("TUN write task stopped");
            })
            .map_err(NetStackError::Io)?;
        self.unix_workers.push(writer);

        Ok(())
    }

    /// Shared fd-based TUN implementation for platforms where the OS creates
    /// the TUN device and hands us the file descriptor (Android `VpnService`,
    /// iOS `NetworkExtension`/`PacketTunnelProvider`, HarmonyOS
    /// `VpnExtensionAbility`). The descriptor is duplicated so we never take
    /// ownership of the caller's fd.
    #[cfg(any(target_os = "android", target_os = "ios", target_env = "ohos"))]
    fn start_from_fd(&mut self, fd: i32) -> Result<()> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        if fd < 0 {
            return Err(NetStackError::TunError(
                "VPN file descriptor is not set".to_string(),
            ));
        }

        info!("Starting TUN with VPN fd={}", fd);

        let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(NetStackError::TunError(format!(
                "Failed to duplicate VPN fd: {}",
                std::io::Error::last_os_error()
            )));
        }

        info!("Duplicated VPN fd: {} -> {}", fd, dup_fd);

        let device = Arc::new(unsafe { OwnedFd::from_raw_fd(dup_fd) });

        let (tx_to_tun, rx_from_stack) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel::<BytesMut>(1024);
        let shutdown = CancellationToken::new();

        self.tx = Some(tx_to_tun);
        self.rx = Some(SendReceiver::new(rx_from_tun));
        self.shutdown = Some(shutdown.clone());

        let running = self.running.clone();
        let read_shutdown = shutdown.clone();
        let write_shutdown = shutdown;

        let running_read = running.clone();
        let read_device = Arc::clone(&device);
        std::thread::Builder::new()
            .name("tun-fd-read".into())
            .spawn(move || {
                info!("Android TUN read task started");
                let mut read_buf = vec![0u8; 65535];

                loop {
                    if !running_read.load(Ordering::Relaxed) || read_shutdown.is_cancelled() {
                        break;
                    }

                    let mut pfd = libc::pollfd {
                        fd: read_device.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ret = unsafe { libc::poll(&mut pfd, 1, 100) };
                    if ret < 0 {
                        let e = std::io::Error::last_os_error();
                        if e.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        error!("TUN fd poll error: {}", e);
                        break;
                    }
                    if ret == 0 {
                        continue;
                    }
                    if pfd.revents & libc::POLLIN != 0 {
                        let n = unsafe {
                            libc::read(
                                read_device.as_raw_fd(),
                                read_buf.as_mut_ptr().cast(),
                                read_buf.len(),
                            )
                        };
                        if n < 0 {
                            let e = std::io::Error::last_os_error();
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::Interrupted
                            {
                                continue;
                            }
                            error!("TUN fd read error: {}", e);
                            break;
                        }
                        if n == 0 {
                            info!("TUN fd read EOF");
                            break;
                        }
                        let packet = BytesMut::from(&read_buf[..n as usize]);
                        if matches!(
                            tx_to_stack.try_send(packet),
                            Err(mpsc::TrySendError::Disconnected(_))
                        ) {
                            debug!("Stack receiver dropped");
                            break;
                        }
                    } else {
                        error!("VPN descriptor stopped accepting reads: {}", pfd.revents);
                        break;
                    }
                }

                read_shutdown.cancel();
                running_read.store(false, Ordering::Relaxed);
                info!("VPN TUN read task stopped");
            })
            .map_err(NetStackError::Io)?;

        let running_write = running.clone();
        let rx_from_stack = rx_from_stack;
        std::thread::Builder::new()
            .name("tun-fd-write".into())
            .spawn(move || {
                info!("Android TUN write task started");

                loop {
                    if write_shutdown.is_cancelled() {
                        debug!("TUN shutdown requested");
                        break;
                    }

                    match rx_from_stack.recv_timeout(TUN_POLL_TIMEOUT) {
                        Ok(packet) => {
                            while !write_shutdown.is_cancelled() {
                                let n = unsafe {
                                    libc::write(
                                        device.as_raw_fd(),
                                        packet.as_ptr().cast(),
                                        packet.len(),
                                    )
                                };
                                if n < 0 {
                                    let e = std::io::Error::last_os_error();
                                    if e.kind() == std::io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    if e.kind() != std::io::ErrorKind::WouldBlock {
                                        error!("TUN fd write error: {e}");
                                    }
                                } else if n as usize != packet.len() {
                                    error!("VPN TUN accepted {n} of {} packet bytes", packet.len());
                                }
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }

                write_shutdown.cancel();
                running_write.store(false, Ordering::Relaxed);
                info!("VPN TUN write task stopped");
            })
            .map_err(NetStackError::Io)?;

        info!("TUN initialized with fd={}", fd);
        Ok(())
    }

    /// Android TUN implementation: the device is created by `VpnService` and
    /// we receive the file descriptor through `set_android_vpn_fd`.
    #[cfg(target_os = "android")]
    fn start_android(&mut self) -> Result<()> {
        let fd = ANDROID_VPN_FD.load(Ordering::Relaxed);
        self.start_from_fd(fd)
    }

    /// iOS TUN implementation: the device is created by `NetworkExtension`
    /// (`PacketTunnelProvider`) and we receive the file descriptor through
    /// `set_ios_vpn_fd`.
    #[cfg(target_os = "ios")]
    fn start_ios(&mut self) -> Result<()> {
        let fd = IOS_VPN_FD.load(Ordering::Relaxed);
        self.start_from_fd(fd)
    }

    /// OHOS TUN implementation: the device is created by the
    /// `VpnExtensionAbility` (`vpnConnection.create()`) and we receive the
    /// file descriptor through `set_ohos_vpn_fd`.
    #[cfg(target_env = "ohos")]
    fn start_ohos(&mut self) -> Result<()> {
        let fd = OHOS_VPN_FD.load(Ordering::Relaxed);
        self.start_from_fd(fd)
    }

    pub fn stop(&mut self) -> Result<()> {
        info!("Stopping TUN device: {}", self.config.name);
        self.release_workers();
        info!("TUN device {} stopped", self.config.name);
        Ok(())
    }

    fn release_workers(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Some(shutdown) = self.shutdown.take() {
            shutdown.cancel();
        }

        #[cfg(windows)]
        if let Some(session) = self.windows_session.take() {
            let _ = session.shutdown();
        }

        self.tx = None;
        self.rx = None;

        #[cfg(any(
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
        ))]
        for worker in self.unix_workers.drain(..) {
            if worker.join().is_err() {
                error!("TUN worker panicked");
            }
        }
    }

    pub fn send(&self, packet: BytesMut) -> Result<()> {
        if let Some(tx) = &self.tx {
            tx.send(packet).map_err(|_| NetStackError::ChannelClosed)?;
            Ok(())
        } else {
            Err(NetStackError::NotRunning)
        }
    }

    pub fn recv(&mut self) -> Result<BytesMut> {
        if let Some(rx) = &mut self.rx {
            loop {
                match rx.recv_timeout(TUN_POLL_TIMEOUT) {
                    Ok(packet) => return Ok(packet),
                    Err(RecvTimeoutError::Timeout) => {
                        // Disjoint field access: `self.rx` is mutably borrowed
                        // above, but the running flag is a separate field.
                        if !self.running.load(Ordering::Relaxed) {
                            return Err(NetStackError::NotRunning);
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(NetStackError::ChannelClosed);
                    }
                }
            }
        } else {
            Err(NetStackError::NotRunning)
        }
    }

    pub fn get_sender(&self) -> Option<PacketSender> {
        self.tx.clone()
    }
    pub fn take_receiver(&mut self) -> Option<SendReceiver<BytesMut>> {
        self.rx.take()
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        if self.is_running() {
            warn!("TUN device dropped while still running");
        }

        self.release_workers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_len_from_netmask() {
        let prefix_len = |netmask: Ipv4Addr| {
            TunConfig {
                netmask,
                ..TunConfig::default()
            }
            .prefix_len()
        };
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 0)), 24);
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 0, 0)), 16);
        assert_eq!(prefix_len(Ipv4Addr::new(255, 0, 0, 0)), 8);
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 255)), 32);
        assert_eq!(prefix_len(Ipv4Addr::new(0, 0, 0, 0)), 0);
    }

    #[test]
    fn test_tun_config_default() {
        let config = TunConfig::default();
        assert_eq!(config.name, "Corduit");
        assert_eq!(config.address, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(config.mtu, 1500);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux CAP_NET_ADMIN and /dev/net/tun"]
    fn linux_tun_lifecycle() {
        use std::path::Path;
        use std::time::{Duration, Instant};

        let name = format!("vgtest{}", std::process::id() % 100_000);
        let mut device = TunDevice::with_config(TunConfig {
            name: name.clone(),
            address: Ipv4Addr::new(198, 18, 255, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            mtu: 1_400,
            ..TunConfig::default()
        })
        .expect("TUN configuration should be valid");

        device.start().expect("Linux TUN should start");
        assert!(device.is_running());
        assert!(Path::new(&format!("/sys/class/net/{name}")).exists());

        device.stop().expect("Linux TUN should stop");
        assert!(!device.is_running());

        let interface_path = format!("/sys/class/net/{name}");
        let deadline = Instant::now() + Duration::from_secs(2);
        while Path::new(&interface_path).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !Path::new(&interface_path).exists(),
            "Linux TUN interface was not released after stop"
        );
    }
}
