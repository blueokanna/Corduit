use crate::common::cancel::CancellationToken;
use crate::netstack::error::{NetStackError, Result};
use crate::netstack::packet_queue::{self, PacketSender};
use bytes::BytesMut;
use std::net::Ipv4Addr;
use std::sync::Arc;

#[cfg(target_os = "android")]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;
use tracing::{debug, error, info, warn};

#[cfg(windows)]
mod wintun_io;
#[cfg(windows)]
pub use wintun_io::{WindowsTunIoCounters, WindowsTunIoSample};

/// Default IP MTU for Corduit-managed TUN devices and the userspace stack.
pub const DEFAULT_TUN_MTU: u16 = 1400;

/// How long TUN worker threads wait between polls when idle.
const TUN_POLL_TIMEOUT: Duration = Duration::from_millis(100);
const TUN_RX_QUEUE_CAPACITY: usize = 128;
const TUN_RX_SLAB_BYTES: usize = 16 * 1024;

#[cfg(any(windows, unix, test))]
const DNS_RESERVED_SLOTS: u16 = 4;

#[cfg(any(windows, unix, test))]
fn is_dns_packet(packet: &[u8]) -> bool {
    super::solidtcp::packet::parse_packet(packet).is_ok_and(|p| p.is_dns())
}

#[cfg(any(windows, unix, test))]
#[derive(Debug, PartialEq, Eq)]
enum IngressDrop {
    Dns,
    Other,
    #[cfg(unix)]
    Closed,
}

#[cfg(any(windows, unix, test))]
#[derive(Default)]
struct IngressBudget {
    depth: packet_queue::QueueDepth,
    bytes: packet_queue::ByteBudget,
}

#[cfg(any(windows, unix, test))]
impl IngressBudget {
    /// Admit before copying. Parse DNS only when either resource is scarce.
    fn reserve(&self, packet: &[u8]) -> std::result::Result<(), IngressDrop> {
        const LIMIT: usize = packet_queue::MAX_QUEUED_BYTES;
        const RESERVED: usize = DNS_RESERVED_SLOTS as usize * packet_queue::MAX_PACKET_BYTES;
        const SLOTS: u16 = TUN_RX_QUEUE_CAPACITY as u16;
        let length = packet.len();
        if self.claim(length, LIMIT - RESERVED, SLOTS - DNS_RESERVED_SLOTS) {
            return Ok(());
        }
        if !is_dns_packet(packet) {
            return Err(IngressDrop::Other);
        }
        self.claim(length, LIMIT, SLOTS)
            .then_some(())
            .ok_or(IngressDrop::Dns)
    }

    fn claim(&self, length: usize, limit: usize, slots: u16) -> bool {
        if !self.bytes.reserve(length, limit) {
            return false;
        }
        if self.depth.reserve(slots) {
            return true;
        }
        self.bytes.release(length);
        false
    }

    fn release(&self, length: usize) {
        self.bytes.release(length);
        self.depth.release();
    }
}

#[cfg(any(unix, test))]
struct HostIngress<T> {
    budget: Arc<IngressBudget>,
    length: fn(&T) -> usize,
    running: Arc<AtomicBool>,
    shutdown: Option<CancellationToken>,
}

#[cfg(any(unix, test))]
impl HostIngress<BytesMut> {
    fn new(budget: &Arc<IngressBudget>, device: &TunDevice) -> Self {
        Self {
            budget: Arc::clone(budget),
            length: BytesMut::len,
            running: Arc::clone(&device.running),
            shutdown: device.shutdown.clone(),
        }
    }
}

#[cfg(any(unix, test))]
impl<T> Drop for HostIngress<T> {
    fn drop(&mut self) {
        // A saturated queue can reject all packets before try_send observes
        // disconnection. Signal only this generation, including on idle links.
        self.running.store(false, Ordering::Release);
        if let Some(stop) = &self.shutdown {
            stop.cancel();
        }
    }
}

#[derive(Default)]
struct PacketSlab(BytesMut);

impl PacketSlab {
    /// The host supplies the exact record length. Initialize each byte once,
    /// and keep jumbo records from pinning a slab shared with small packets.
    #[cfg(any(windows, test, target_os = "ios", target_os = "macos"))]
    fn copy_packet(&mut self, packet: &[u8]) -> BytesMut {
        if packet.len() > TUN_RX_SLAB_BYTES / 2 {
            return BytesMut::from(packet);
        }
        self.0.clear();
        if !self.0.try_reclaim(packet.len()) {
            self.0 = BytesMut::with_capacity(TUN_RX_SLAB_BYTES);
        }
        self.0.extend_from_slice(packet);
        self.take(packet.len())
    }

    #[cfg(any(windows, test, target_os = "ios", target_os = "macos"))]
    fn forward_copy(
        &mut self,
        sender: &mpsc::SyncSender<BytesMut>,
        budget: &IngressBudget,
        packet: &[u8],
    ) -> std::result::Result<bool, ()> {
        if budget.reserve(packet).is_err() {
            return Ok(false);
        }
        match sender.try_send(self.copy_packet(packet)) {
            Ok(()) => Ok(true),
            Err(error) => {
                budget.release(packet.len());
                match error {
                    mpsc::TrySendError::Full(_) => Ok(false),
                    mpsc::TrySendError::Disconnected(_) => Err(()),
                }
            }
        }
    }

    #[cfg(any(not(windows), test))]
    fn buffer(&mut self, required: usize) -> &mut [u8] {
        if self.0.len() < required {
            let size = required.max(TUN_RX_SLAB_BYTES);
            self.0.clear();
            if self.0.try_reclaim(size) {
                self.0.resize(size, 0);
            } else {
                self.0 = BytesMut::zeroed(size);
            }
        }
        &mut self.0[..required]
    }

    fn take(&mut self, length: usize) -> BytesMut {
        self.0.split_to(length)
    }

    #[cfg(any(unix, test))]
    fn try_send(
        &mut self,
        sender: &mpsc::SyncSender<BytesMut>,
        len: usize,
    ) -> std::result::Result<bool, ()> {
        // A maximum-size fallback read may contain a very short IP packet.
        // Reuse the large scratch buffer instead of pinning it in the FIFO.
        let keep_buffer = self.0.capacity() > TUN_RX_SLAB_BYTES && len <= TUN_RX_SLAB_BYTES / 2;
        let packet = if keep_buffer {
            BytesMut::from(&self.0[..len])
        } else {
            self.take(len)
        };
        match sender.try_send(packet) {
            Ok(()) => Ok(true),
            Err(mpsc::TrySendError::Full(mut packet)) => {
                if !keep_buffer {
                    packet.unsplit(std::mem::take(&mut self.0));
                    self.0 = packet;
                }
                Ok(false)
            }
            Err(mpsc::TrySendError::Disconnected(_)) => Err(()),
        }
    }

    #[cfg(unix)]
    fn forward_read(
        &mut self,
        sender: &mpsc::SyncSender<BytesMut>,
        len: usize,
        budget: &IngressBudget,
    ) -> std::result::Result<(), IngressDrop> {
        budget.reserve(&self.0[..len])?;
        match self.try_send(sender, len) {
            Ok(true) => Ok(()),
            Ok(false) => {
                budget.release(len);
                Err(if is_dns_packet(&self.0[..len]) {
                    IngressDrop::Dns
                } else {
                    IngressDrop::Other
                })
            }
            Err(()) => {
                budget.release(len);
                Err(IngressDrop::Closed)
            }
        }
    }
}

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
pub struct SendReceiver<T> {
    inner: mpsc::Receiver<T>,
    #[cfg(any(unix, test))]
    host_ingress: Option<HostIngress<T>>,
    #[cfg(windows)]
    ingress: Option<wintun_io::Ingress<T>>,
}

unsafe impl<T: Send> Sync for SendReceiver<T> {}

impl<T> SendReceiver<T> {
    fn new(rx: mpsc::Receiver<T>) -> Self {
        Self {
            inner: rx,
            #[cfg(windows)]
            ingress: None,
            #[cfg(any(unix, test))]
            host_ingress: None,
        }
    }

    fn received<E>(&self, value: std::result::Result<T, E>) -> std::result::Result<T, E> {
        #[cfg(any(unix, test))]
        if let Ok(packet) = &value
            && let Some(host) = &self.host_ingress
        {
            host.budget.release((host.length)(packet));
        }
        #[cfg(windows)]
        if let Ok(packet) = &value
            && let Some(ingress) = &self.ingress
        {
            ingress.release(packet);
        }
        value
    }

    /// Block until a value is available, checking at most every `timeout`.
    pub fn recv_timeout(&mut self, timeout: Duration) -> std::result::Result<T, RecvTimeoutError> {
        self.received(self.inner.recv_timeout(timeout))
    }

    /// Block until a value is available or the channel disconnects.
    pub fn recv(&mut self) -> std::result::Result<T, mpsc::RecvError> {
        self.received(self.inner.recv())
    }

    /// Attempt to receive without blocking.
    pub fn try_recv(&mut self) -> std::result::Result<T, mpsc::TryRecvError> {
        self.received(self.inner.try_recv())
    }
}

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    target_env = "ohos",
    all(unix, test)
))]
fn duplicate_vpn_fd(fd: i32) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::FileTypeExt;

    if fd < 0 {
        return Err(NetStackError::TunError(
            "VPN file descriptor is not set".into(),
        ));
    }
    // SAFETY: fcntl validates the supplied descriptor and returns a new owned fd.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(NetStackError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: the successful fcntl call transferred ownership of the duplicate.
    let host = unsafe { std::fs::File::from_raw_fd(duplicate) };
    let kind = host.metadata()?.file_type();
    if !kind.is_char_device() && !kind.is_socket() {
        return Err(NetStackError::InvalidConfig(
            "Expected a VPN device or socket".into(),
        ));
    }
    Ok(host.into())
}

#[cfg(any(
    target_env = "ohos",
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    all(unix, test)
))]
mod descriptor;
#[cfg(any(target_os = "ios", target_os = "macos", test))]
pub(crate) mod packet_flow;
#[cfg(any(
    target_env = "ohos",
    target_os = "android",
    target_os = "ios",
    target_os = "macos"
))]
use descriptor::VpnDescriptor;

#[cfg(target_os = "android")]
pub use crate::platform::{
    ANDROID_VPN_FD, clear_android_vpn_fd, get_android_vpn_fd, set_android_vpn_fd,
};
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub use crate::platform::{IOS_VPN_FD, clear_ios_vpn_fd, get_ios_vpn_fd, set_ios_vpn_fd};
#[cfg(target_env = "ohos")]
pub use crate::platform::{
    OHOS_PROCESS_PROTECTED, OHOS_VPN_FD, clear_ohos_vpn_fd, get_ohos_vpn_fd,
    is_ohos_process_protected, set_ohos_process_protected, set_ohos_vpn_fd,
};

/// Global Android VPN proxy mode
/// 0 = rule, 1 = global, 2 = direct
#[cfg(target_os = "android")]
pub static ANDROID_PROXY_MODE: AtomicI32 = AtomicI32::new(0);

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
            mtu: DEFAULT_TUN_MTU,
            gateway: None,
            dns: vec![Ipv4Addr::new(198, 18, 0, 2)],
        }
    }
}

impl TunConfig {
    /// Point-to-point /31 and single-host /32 links have no directed broadcast.
    pub fn broadcast(&self) -> Option<Ipv4Addr> {
        (self.prefix_len() < 31).then(|| self.address | !self.netmask)
    }

    /// Prefix length implied by [`TunConfig::netmask`].
    ///
    /// Desktop TUN setup uses this prefix to configure the interface and its routes.
    pub fn prefix_len(&self) -> u8 {
        self.netmask
            .octets()
            .iter()
            .map(|o| o.count_ones() as u8)
            .sum()
    }
}

#[cfg(any(target_os = "macos", test))]
fn utun_name(name: &str) -> Result<Option<&str>> {
    if matches!(name, "" | "Corduit" | "utun") {
        return Ok(None);
    }
    if name.strip_prefix("utun").is_some_and(|index| {
        index
            .parse::<u32>()
            .is_ok_and(|n| n < u32::MAX && n.to_string() == index)
    }) {
        return Ok(Some(name));
    }
    Err(NetStackError::InvalidConfig(
        "Native macOS TUN interface name must be utun or utun followed by a unit number".into(),
    ))
}

/// TUN device wrapper
pub struct TunDevice {
    config: TunConfig,
    #[cfg(unix)]
    fastun_drops: Arc<[std::sync::atomic::AtomicU64; 2]>,
    tx: Option<PacketSender>,
    rx: Option<SendReceiver<BytesMut>>,
    running: Arc<AtomicBool>,
    shutdown: Option<CancellationToken>,
    #[cfg(any(target_os = "android", target_os = "macos", target_os = "linux"))]
    pub(crate) native: Option<fastun::Tun>,
    #[cfg(windows)]
    windows_session: Option<Arc<crate::wintun::Session>>,
    #[cfg(windows)]
    windows_io: Option<(Arc<wintun_io::IoStats>, crate::common::timer::TimerHandle)>,
    #[cfg(windows)]
    windows_settings: Option<Box<super::windows_route::AdapterSettings>>,
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
    host_descriptor: Option<VpnDescriptor>,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    flow: Option<Arc<packet_flow::PacketFlow>>,
    workers: Vec<std::thread::JoinHandle<()>>,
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
        #[cfg(windows)]
        crate::netstack::windows_route::sanitize_interface_name(&config.name)
            .map_err(NetStackError::InvalidConfig)?;
        if config.mtu < 576 {
            return Err(NetStackError::InvalidConfig(
                "TUN MTU must be at least 576".into(),
            ));
        }
        if !u32::from(!config.netmask).wrapping_add(1).is_power_of_two() {
            return Err(NetStackError::InvalidConfig(
                "A nonzero contiguous TUN netmask is required".into(),
            ));
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        if config.name.len() >= libc::IFNAMSIZ || config.name.as_bytes().contains(&0) {
            return Err(NetStackError::TunError(
                "TUN interface name is too long or contains NUL".into(),
            ));
        }
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if !config.name.is_empty() && !crate::netstack::route::valid_device(&config.name) {
            return Err(NetStackError::InvalidConfig(
                "Invalid Linux TUN interface name".into(),
            ));
        }
        Ok(Self {
            config,
            #[cfg(unix)]
            fastun_drops: Arc::default(),
            tx: None,
            rx: None,
            running: Arc::new(AtomicBool::new(false)),
            shutdown: None,
            #[cfg(any(target_os = "android", target_os = "macos", target_os = "linux"))]
            native: None,
            #[cfg(windows)]
            windows_session: None,
            #[cfg(windows)]
            windows_io: None,
            #[cfg(windows)]
            windows_settings: None,
            #[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
            host_descriptor: None,
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            flow: None,
            workers: Vec::new(),
        })
    }

    pub fn config(&self) -> &TunConfig {
        &self.config
    }
    pub fn is_running(&self) -> bool {
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        if self
            .workers
            .iter()
            .any(std::thread::JoinHandle::is_finished)
        {
            return false;
        }
        true
    }

    pub fn start(&mut self) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }
        Self::prepare_open(true)?(self)
    }

    // The runtime installs routes only after the packet worker and outbound
    // protection are ready. A standalone device keeps its connected subnet.
    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos"
    ))]
    pub(crate) fn prepare_start() -> Result<impl FnOnce(&mut Self) -> Result<()>> {
        Self::prepare_open(false)
    }

    #[cfg(any(target_os = "android", target_env = "ohos"))]
    pub(crate) fn start_rooted(&mut self, ipv6: ipnet::Ipv6Net) -> Result<()> {
        self.release_workers();
        self.running = Arc::new(AtomicBool::new(true));
        if let Err(error) = self.start_unix(false, Some(ipv6)) {
            self.release_workers();
            return Err(error);
        }
        Ok(())
    }

    // Pin the host's open file description before teardown. Change shared status
    // flags only after the previous workers have restored their original state.
    fn prepare_open(_prefix_routes: bool) -> Result<impl FnOnce(&mut Self) -> Result<()>> {
        #[cfg(target_os = "android")]
        let fd = duplicate_vpn_fd(get_android_vpn_fd())?;
        #[cfg(target_os = "ios")]
        let fd = duplicate_vpn_fd(get_ios_vpn_fd())?;
        #[cfg(target_env = "ohos")]
        let fd = duplicate_vpn_fd(get_ohos_vpn_fd())?;
        #[cfg(target_os = "macos")]
        let fd = match get_ios_vpn_fd() {
            -1 => None,
            raw => Some(duplicate_vpn_fd(raw)?),
        };

        Ok(move |device: &mut Self| {
            #[cfg(windows)]
            device.restore_windows_settings()?;
            device.release_workers();
            device.running = Arc::new(AtomicBool::new(true));
            #[cfg(windows)]
            let result = device.start_windows();
            #[cfg(any(target_os = "android", target_os = "ios", target_env = "ohos"))]
            let result = device.start_from_fd(fd);
            #[cfg(target_os = "macos")]
            let result = match fd {
                Some(host) => device.start_from_fd(host),
                None => device.start_unix(_prefix_routes, None),
            };
            #[cfg(any(
                all(target_os = "linux", not(target_env = "ohos")),
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            let result = device.start_unix(_prefix_routes, None);
            #[cfg(not(any(
                windows,
                target_os = "linux",
                target_os = "android",
                target_os = "ios",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            let result = Err(NetStackError::TunError(
                "No TUN backend on this platform".into(),
            ));
            if let Err(cause) = result {
                #[cfg(windows)]
                let cleanup = device.restore_windows_settings();
                device.release_workers();
                #[cfg(windows)]
                if let Err(error) = cleanup {
                    return Err(NetStackError::InterfaceError(format!(
                        "{cause}, adapter cleanup failed: {error}"
                    )));
                }
                return Err(cause);
            }
            Ok(())
        })
    }

    #[cfg(windows)]
    fn start_windows(&mut self) -> Result<()> {
        let ring_capacity = wintun_io::ring_capacity(self.config.mtu);
        let adapter =
            crate::wintun::Adapter::open_or_create(&self.config.name).map_err(|error| {
                NetStackError::TunError(format!(
                    "Cannot open or create adapter {:?}: {error}",
                    self.config.name
                ))
            })?;
        let id = adapter.luid();
        let session = Arc::new(adapter.start_session(ring_capacity).map_err(|error| {
            NetStackError::TunError(format!("Cannot register Wintun rings: {error}"))
        })?);
        self.windows_session = Some(Arc::clone(&session));
        let settings = self
            .windows_settings
            .insert(Box::new(super::windows_route::AdapterSettings::new(id)));
        settings
            .configure(&self.config)
            .map_err(NetStackError::InterfaceError)?;

        info!(
            "Wintun session started with ring capacity: {} bytes",
            ring_capacity
        );

        let (tx_to_tun, rx_from_stack) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel(TUN_RX_QUEUE_CAPACITY);
        let shutdown = CancellationToken::new();
        let stats = Arc::new(wintun_io::IoStats::default());

        self.tx = Some(tx_to_tun.clone());
        let mut receiver = SendReceiver::new(rx_from_tun);
        receiver.ingress = Some(wintun_io::Ingress::new(Arc::clone(&stats), &session));
        self.rx = Some(receiver);
        self.shutdown = Some(shutdown.clone());
        let running = self.running.clone();
        let session_read = session.clone();
        let session_write = session.clone();

        let running_read = running.clone();
        let shutdown_read = shutdown.clone();
        let read_stats = Arc::clone(&stats);
        let reader = std::thread::Builder::new()
            .name("tun-read".into())
            .spawn(move || {
                info!("TUN read task started");
                let mut slab = PacketSlab::default();
                let failures = crate::common::LogThrottle::new(Duration::from_secs(1));

                loop {
                    if !running_read.load(Ordering::Relaxed)
                        || shutdown_read.is_cancelled()
                        || read_stats.ingress_closed.load(Ordering::Acquire)
                    {
                        break;
                    }

                    match read_stats.receive(&session_read) {
                        Ok(packet) => {
                            if !read_stats.forward(&tx_to_stack, &mut slab, packet.bytes()) {
                                debug!("Stack receiver dropped");
                                break;
                            }
                        }
                        Err(error) if wintun_io::session_ended(&error) => break,
                        Err(error) => {
                            if let Some(suppressed) = failures.admit() {
                                warn!(%error, suppressed, "Wintun receive failed");
                            }
                            shutdown_read.wait(Duration::from_millis(10));
                        }
                    }
                }
                shutdown_read.cancel();
                running_read.store(false, Ordering::Relaxed);
                info!("TUN read task stopped");
            })
            .map_err(NetStackError::Io)?;

        self.workers.push(reader);
        let running_write = running.clone();
        let shutdown_write = shutdown.clone();
        let write_stats = Arc::clone(&stats);
        let writer = std::thread::Builder::new()
            .name("tun-write".into())
            .spawn(move || {
                info!("TUN write task started");
                let failures = crate::common::LogThrottle::new(Duration::from_secs(1));

                loop {
                    if shutdown_write.is_cancelled() {
                        debug!("TUN shutdown requested");
                        break;
                    }

                    match rx_from_stack.recv_timeout(TUN_POLL_TIMEOUT) {
                        Ok(_) if shutdown_write.is_cancelled() => break,
                        Ok(packet) => {
                            let Ok(len) = u16::try_from(packet.len()) else {
                                warn!("Discarding oversized Wintun packet");
                                continue;
                            };
                            match session_write.send_packet(&packet) {
                                Ok(()) => {
                                    write_stats.driver_sent.fetch_add(1, Ordering::Relaxed);
                                    write_stats
                                        .driver_sent_bytes
                                        .fetch_add(u64::from(len), Ordering::Relaxed);
                                }
                                Err(error) if wintun_io::session_ended(&error) => break,
                                Err(error) if wintun_io::ring_full(&error) => {
                                    write_stats
                                        .driver_send_ring_full
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(error) => {
                                    write_stats
                                        .driver_send_errors
                                        .fetch_add(1, Ordering::Relaxed);
                                    if let Some(suppressed) = failures.admit() {
                                        warn!(%error, suppressed, "Wintun send failed");
                                    }
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                shutdown_write.cancel();
                running_write.store(false, Ordering::Release);
                if let Err(error) = session_write.shutdown() {
                    warn!(%error, "Failed to wake the Wintun reader");
                }
                info!("TUN write task stopped");
            })
            .map_err(NetStackError::Io)?;
        self.workers.push(writer);
        let timer = stats.observe(tx_to_tun);
        self.windows_io = Some((stats, timer));
        Ok(())
    }

    /// Latest completed interval from the Windows packet workers, sampled once a second.
    #[cfg(windows)]
    pub fn windows_io_sample(&self) -> Option<WindowsTunIoSample> {
        self.windows_io.as_ref()?.0.latest()
    }

    #[cfg(windows)]
    pub(crate) fn retain_packet_worker(&mut self, worker: std::thread::JoinHandle<()>) {
        self.workers.push(worker);
    }

    #[cfg(windows)]
    fn restore_windows_settings(&mut self) -> Result<()> {
        if let Some(settings) = &mut self.windows_settings {
            settings.restore().map_err(NetStackError::InterfaceError)?;
            self.windows_settings = None;
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn windows_luid(&self) -> Option<u64> {
        self.windows_settings.as_ref().map(|settings| settings.id)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
    ))]
    fn start_unix(&mut self, _prefix_routes: bool, ipv6: Option<ipnet::Ipv6Net>) -> Result<()> {
        use std::io::ErrorKind;

        let name = &self.config.name;
        let network = ipnet::Ipv4Net::new(self.config.address, self.config.prefix_len())
            .map_err(|error| NetStackError::TunError(error.to_string()))?;
        let builder = fastun::Tun::builder().mtu(u32::from(self.config.mtu));
        let builder = match ipv6 {
            Some(net) => builder.address(net.into()),
            None => builder,
        };
        #[cfg(target_os = "macos")]
        let builder = match utun_name(name)? {
            None => builder,
            Some(name) => builder.name(name),
        };
        #[cfg(not(target_os = "macos"))]
        let builder = builder.name(name);
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        let builder = builder
            .address(network.into())
            .prefix_routes(_prefix_routes)
            .reuse(false);
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        let builder = builder.peer_address(network.into(), network.broadcast().into());

        let offload_supported = cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "openbsd"
        ));
        let build = builder.clone().offload(offload_supported).build();
        let (device, mut queues) = match build {
            Err(error)
                if offload_supported
                    && (error.kind() == ErrorKind::Unsupported
                        || matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOTTY))) =>
            {
                warn!("TUN offload unavailable, retrying with plain IP packets: {error}");
                builder.offload(false).build()
            }
            result => result,
        }
        .map_err(|error| NetStackError::TunError(format!("Failed to create TUN: {error}")))?;

        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        if network.prefix_len() < 32
            && let Err(error) = device.add_route(network.trunc().into(), None)
            && error.kind() != ErrorKind::AlreadyExists
        {
            warn!("Failed to add TUN subnet route for {network}: {error}");
        }
        let queue = queues
            .pop()
            .ok_or_else(|| NetStackError::TunError("TUN device has no packet queue".into()))?;
        self.config.name = device.name()?;
        self.config.mtu = u16::try_from(device.mtu()?)
            .ok()
            .filter(|&mtu| mtu >= 576)
            .ok_or_else(|| NetStackError::InvalidConfig("Invalid TUN MTU".into()))?;
        let offload = device.offload();
        #[cfg(any(target_os = "android", target_os = "macos", target_os = "linux"))]
        {
            self.native = Some(device);
        }
        info!(name = %self.config.name, %network, mtu = self.config.mtu, tcp_offload = offload.tcp,
            udp_offload = offload.udp, "TUN device configured");
        self.start_fastun(queue)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
    ))]
    fn start_fastun(&mut self, queue: fastun::Queue) -> Result<()> {
        use std::io::ErrorKind;

        const BATCH_SIZE: usize = 8;
        let (mut tun_reader, mut tun_writer) = queue
            .split_with_capacity(BATCH_SIZE)
            .map_err(NetStackError::Io)?;
        let (tx_to_tun, rx_from_stack) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel(TUN_RX_QUEUE_CAPACITY);
        let shutdown = CancellationToken::new();
        let read_timeout = match fastun::Interrupt::new() {
            Ok(interrupt) => {
                tun_reader.set_interrupt(Some(interrupt.clone()));
                tun_writer.set_interrupt(Some(interrupt.clone()));
                shutdown.on_cancel(move || {
                    if let Err(error) = interrupt.trigger() {
                        warn!(%error, "Failed to wake the TUN packet workers");
                    }
                });
                Duration::from_secs(1)
            }
            Err(error) => {
                debug!(%error, "TUN interrupt unavailable, using timed reads");
                TUN_POLL_TIMEOUT
            }
        };
        tun_reader.set_timeout(Some(read_timeout));
        tun_writer.set_timeout(Some(TUN_POLL_TIMEOUT));

        let ingress = Arc::new(IngressBudget::default());
        let mut receiver = SendReceiver::new(rx_from_tun);
        self.shutdown = Some(shutdown.clone());
        receiver.host_ingress = Some(HostIngress::new(&ingress, self));
        self.tx = Some(tx_to_tun);
        self.rx = Some(receiver);

        let read_size = usize::from(self.config.mtu).max(2048);
        let drops = self.fastun_drops.clone();
        let running_read = self.running.clone();
        let shutdown_read = shutdown.clone();
        let reader = std::thread::Builder::new()
            .name("tun-read".into())
            .spawn(move || {
                let mut slab = PacketSlab::default();

                loop {
                    if !running_read.load(Ordering::Relaxed) || shutdown_read.is_cancelled() {
                        break;
                    }

                    let result = match tun_reader.blocking_recv_packet(slab.buffer(read_size)) {
                        Err(error)
                            if error.kind() == ErrorKind::InvalidInput
                                && read_size < packet_queue::MAX_PACKET_BYTES =>
                        {
                            tun_reader.try_recv_packet(slab.buffer(packet_queue::MAX_PACKET_BYTES))
                        }
                        result => result,
                    };
                    match result {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Err(reason) = slab.forward_read(&tx_to_stack, n, &ingress) {
                                if reason == IngressDrop::Closed {
                                    break;
                                }
                                drops[0].fetch_add(1, Ordering::Relaxed);
                                if reason == IngressDrop::Dns {
                                    drops[1].fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(e)
                            if e.kind() == ErrorKind::InvalidInput
                                && tun_reader.try_recv().is_ok() =>
                        {
                            debug!("Discarding invalid TUN receive batch: {e}");
                        }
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
        self.workers.push(reader);

        let running_write = self.running.clone();
        let writer = std::thread::Builder::new()
            .name("tun-write".into())
            .spawn(move || {
                let mut batch = Vec::with_capacity(BATCH_SIZE);
                while !shutdown.is_cancelled() {
                    let drain = if tun_writer.pending().writes == 0 {
                        Ok(())
                    } else {
                        tun_writer.blocking_writable()
                    };
                    match drain {
                        Ok(()) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                ErrorKind::TimedOut
                                    | ErrorKind::WouldBlock
                                    | ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(error) => {
                            error!("TUN write error: {error}");
                            break;
                        }
                    }
                    let result = match rx_from_stack.recv_timeout(TUN_POLL_TIMEOUT) {
                        Ok(_) if shutdown.is_cancelled() => break,
                        Ok(first) => {
                            batch.push(first);
                            while batch.len() < BATCH_SIZE {
                                let Ok(packet) = rx_from_stack.try_recv() else {
                                    break;
                                };
                                batch.push(packet);
                            }
                            let mut packets = [fastun::Packet::new(&[]); BATCH_SIZE];
                            for (slot, packet) in packets.iter_mut().zip(&batch) {
                                *slot = fastun::Packet::new(packet);
                            }
                            let result = tun_writer.blocking_send(&packets[..batch.len()]);
                            batch.clear();
                            result
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    if let Err(error) = result
                        && !matches!(
                            error.kind(),
                            ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                        )
                    {
                        error!("TUN write error: {error}");
                        break;
                    }
                }

                shutdown.cancel();
                running_write.store(false, Ordering::Relaxed);
                info!("TUN write task stopped");
            })
            .map_err(NetStackError::Io)?;
        self.workers.push(writer);

        Ok(())
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    pub(crate) fn start_utun(&mut self, fd: std::os::fd::OwnedFd) -> Result<()> {
        self.release_workers();
        self.running = Arc::new(AtomicBool::new(true));
        if let Err(error) = self.start_from_fd(fd) {
            self.release_workers();
            return Err(error);
        }
        Ok(())
    }

    #[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
    fn start_from_fd(&mut self, fd: std::os::fd::OwnedFd) -> Result<()> {
        let host = VpnDescriptor::new(fd)?;
        let (device, queue) = fastun::Tun::from_fd(host.duplicate()?).map_err(|error| {
            NetStackError::TunError(format!("Failed to adopt VPN TUN: {error}"))
        })?;
        if device.packet_information() {
            return Err(NetStackError::TunError(
                "VPN TUN must expose plain IP packets".into(),
            ));
        }
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            self.config.name = device.name()?;
            self.config.mtu = u16::try_from(device.mtu()?)
                .ok()
                .filter(|&n| n >= 576)
                .ok_or_else(|| NetStackError::InvalidConfig("Invalid utun MTU".into()))?;
        }
        self.host_descriptor = Some(host);
        self.start_fastun(queue)
    }

    #[cfg(target_env = "ohos")]
    fn start_from_fd(&mut self, fd: std::os::fd::OwnedFd) -> Result<()> {
        use std::os::fd::AsRawFd;

        let device = Arc::new(VpnDescriptor::new(fd)?);
        let read_size = usize::from(self.config.mtu) + 1;

        let (tx_to_tun, rx_from_stack) = packet_queue::channel(packet_queue::MAX_QUEUED_PACKETS);
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel(TUN_RX_QUEUE_CAPACITY);
        let shutdown = CancellationToken::new();

        self.tx = Some(tx_to_tun);
        let ingress = Arc::new(IngressBudget::default());
        let mut receiver = SendReceiver::new(rx_from_tun);
        self.shutdown = Some(shutdown.clone());
        receiver.host_ingress = Some(HostIngress::new(&ingress, self));
        self.rx = Some(receiver);

        let running = self.running.clone();
        let read_shutdown = shutdown.clone();
        let write_shutdown = shutdown;

        let running_read = running.clone();
        let read_device = Arc::clone(&device);
        let reader = std::thread::Builder::new()
            .name("tun-fd-read".into())
            .spawn(move || {
                info!("VPN TUN read task started");
                let mut slab = PacketSlab::default();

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
                        let read_buf = slab.buffer(read_size);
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
                        if n as usize == read_size {
                            continue;
                        }
                        if slab.forward_read(&tx_to_stack, n as usize, &ingress)
                            == Err(IngressDrop::Closed)
                        {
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

        self.workers.push(reader);
        let writer = std::thread::Builder::new()
            .name("tun-fd-write".into())
            .spawn(move || {
                while !write_shutdown.is_cancelled() {
                    let packet = match rx_from_stack.recv_timeout(TUN_POLL_TIMEOUT) {
                        Ok(packet) => packet,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    if let Err(error) = device.write_packet(&packet, &write_shutdown) {
                        error!("VPN TUN write failed: {error}");
                        break;
                    }
                }
                write_shutdown.cancel();
                running.store(false, Ordering::Release);
            })?;
        self.workers.push(writer);

        info!("HarmonyOS VPN packet workers started");
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        info!("Stopping TUN device: {}", self.config.name);
        #[cfg(windows)]
        let restored = self.restore_windows_settings();
        self.release_workers();
        #[cfg(windows)]
        restored?;
        info!("TUN device {} stopped", self.config.name);
        Ok(())
    }

    fn release_workers(&mut self) {
        self.running.store(false, Ordering::Release);
        #[cfg(windows)]
        drop(self.windows_io.take());
        if let Some(shutdown) = self.shutdown.take() {
            shutdown.cancel();
        }

        #[cfg(windows)]
        if let Some(session) = &self.windows_session {
            if let Err(error) = session.shutdown() {
                warn!(%error, "Failed to signal Wintun shutdown");
            }
            if self.windows_settings.is_none() {
                self.windows_session = None;
            }
        }

        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if let Some(flow) = self.flow.take() {
            flow.close();
        }
        self.tx = None;
        self.rx = None;
        #[cfg(any(target_os = "android", target_os = "macos", target_os = "linux"))]
        {
            self.native = None;
        }

        for worker in self.workers.drain(..) {
            if worker.join().is_err() {
                error!("TUN worker panicked");
            }
        }
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
        {
            self.host_descriptor = None;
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

    /// Lifetime ingress queue rejections for this fastun device and the subset
    /// addressed to UDP port 53. Kernel drops before a read are not observable here.
    #[cfg(all(unix, not(target_env = "ohos")))]
    pub fn fastun_ingress_drops(&self) -> (u64, u64) {
        (
            self.fastun_drops[0].load(Ordering::Relaxed),
            self.fastun_drops[1].load(Ordering::Relaxed),
        )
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

        #[cfg(windows)]
        if let Err(error) = self.restore_windows_settings() {
            error!(%error, "TUN adapter cleanup failed");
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

    #[cfg(unix)]
    #[test]
    fn host_descriptor_is_pinned_without_changing_shared_flags() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(duplicate_vpn_fd(file.as_raw_fd()).is_err());
        let (host, peer) = UnixDatagram::pair().unwrap();
        host.set_nonblocking(true).unwrap();
        let owned = duplicate_vpn_fd(host.as_raw_fd()).unwrap();
        drop(host);
        let socket = UnixDatagram::from(owned);
        assert_eq!(
            socket.recv(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        peer.send(b"x").unwrap();
        let mut packet = [0];
        assert_eq!(socket.recv(&mut packet).unwrap(), 1);
        assert_eq!(&packet, b"x");
    }

    #[test]
    fn invalid_tun_configuration_fails_before_opening_a_device() {
        for (mtu, netmask) in [
            (0, [255, 255, 0, 0]),
            (1400, [255, 0, 255, 0]),
            (1400, [0; 4]),
        ] {
            assert!(
                TunDevice::with_config(TunConfig {
                    mtu,
                    netmask: netmask.into(),
                    ..TunConfig::default()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn directed_broadcast_depends_on_the_interface_prefix() {
        let mut config = TunConfig {
            address: Ipv4Addr::new(192, 0, 2, 129),
            ..Default::default()
        };
        for (mask, last) in [(128, Some(255)), (252, Some(131)), (254, None), (255, None)] {
            config.netmask = Ipv4Addr::new(255, 255, 255, mask);
            assert_eq!(
                config.broadcast(),
                last.map(|v| Ipv4Addr::new(192, 0, 2, v))
            );
        }
    }

    #[test]
    fn test_tun_config_default() {
        let config = TunConfig::default();
        assert_eq!(config.name, "Corduit");
        assert_eq!(config.address, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(config.mtu, 1400);
    }

    #[test]
    fn receive_slab_splits_packets_without_copying_or_aliasing() {
        let mut slab = PacketSlab::default();
        let first_slot = slab.buffer(2048);
        first_slot[..3].copy_from_slice(b"one");
        let address = first_slot.as_ptr();
        let first = slab.take(3);
        let next_slot = slab.buffer(2048);
        assert_eq!(next_slot.as_ptr(), address.wrapping_add(3));
        next_slot[..3].copy_from_slice(b"two");
        let second = slab.take(3);
        assert_eq!(&first[..], b"one");
        assert_eq!(&second[..], b"two");
    }

    #[test]
    fn ingress_reserves_dns_capacity_only_under_pressure_and_stays_bounded() {
        use crate::netstack::solidtcp::packet::{build_ipv4_udp, build_ipv6_udp};
        let budget = IngressBudget::default();
        let ordinary = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 53, 3000, &[0; 12]);
        let dns4 = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 3000, 53, &[0; 12]);
        let addr = std::net::Ipv6Addr::LOCALHOST;
        let dns6 = build_ipv6_udp(addr, addr, 3000, 53, &[0; 12]);
        for _ in 0..124 {
            budget.reserve(&ordinary).unwrap();
        }
        assert_eq!(budget.reserve(&ordinary), Err(IngressDrop::Other));
        assert_eq!(budget.reserve(&dns4[..28]), Err(IngressDrop::Other));
        for packet in [&dns4, &dns6, &dns4, &dns6] {
            budget.reserve(packet).unwrap();
        }
        assert_eq!(budget.reserve(&dns4), Err(IngressDrop::Dns));
        assert_eq!(budget.depth.sample(), (128, 128));
        for _ in 0..5 {
            budget.release(ordinary.len());
        }
        budget.reserve(&ordinary).unwrap();
        assert_eq!(budget.depth.sample().0, 124);
    }

    #[test]
    fn small_packets_do_not_hold_a_large_device_read_buffer() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut slab = PacketSlab::default();
        let scratch = slab.buffer(packet_queue::MAX_PACKET_BYTES);
        let address = scratch.as_ptr();
        scratch[..3].copy_from_slice(b"one");
        assert_eq!(slab.try_send(&tx, 3), Ok(true));
        slab.buffer(2048)[..3].copy_from_slice(b"two");
        assert_eq!(slab.try_send(&tx, 3), Ok(false));
        assert_eq!(
            slab.buffer(packet_queue::MAX_PACKET_BYTES).as_ptr(),
            address
        );
        let packet = rx.try_recv().unwrap();
        assert_eq!(&packet[..], b"one");
        assert_eq!(packet.capacity(), 3);
    }

    #[test]
    fn a_full_receive_queue_reuses_the_rejected_slot_without_overwriting_queued_data() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut slab = PacketSlab::default();
        slab.buffer(3).copy_from_slice(b"one");
        assert_eq!(slab.try_send(&tx, 3), Ok(true));
        let slot = slab.buffer(1400).as_ptr();
        for value in 0..32 {
            let packet = slab.buffer(1400);
            assert_eq!(packet.as_ptr(), slot);
            packet.fill(value);
            assert_eq!(slab.try_send(&tx, 1400), Ok(false));
        }
        assert_eq!(&rx.try_recv().unwrap()[..], b"one");
        slab.buffer(3).copy_from_slice(b"two");
        assert_eq!(slab.try_send(&tx, 3), Ok(true));
        assert_eq!(&rx.try_recv().unwrap()[..], b"two");
        drop(rx);
        assert_eq!(slab.try_send(&tx, 3), Err(()));
    }

    #[test]
    fn native_utun_name_distinguishes_auto_assignment_and_exact_units() {
        for automatic in ["", "Corduit", "utun"] {
            assert_eq!(utun_name(automatic).unwrap(), None);
        }
        assert_eq!(utun_name("utun0").unwrap(), Some("utun0"));
        assert_eq!(utun_name("utun12").unwrap(), Some("utun12"));
        for invalid in ["en0", "utun-1", "utun+1", "utun01", "utun4294967295"] {
            assert!(utun_name(invalid).is_err());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires native macOS utun privileges"]
    fn native_utun_lifecycle() {
        assert_eq!(get_ios_vpn_fd(), -1);
        let mut device = TunDevice::with_config(TunConfig {
            name: "utun".into(),
            mtu: 1500,
            ..Default::default()
        })
        .unwrap();
        TunDevice::prepare_start().unwrap()(&mut device).unwrap();
        assert!(device.is_running());
        let native = device.native.as_ref().unwrap();
        assert!(native.is_up().unwrap());
        assert!(utun_name(&device.config().name).unwrap().is_some());
        assert_eq!(native.mtu().unwrap(), 1500);
        assert!(
            native
                .addresses()
                .unwrap()
                .iter()
                .any(|addr| addr.addr() == device.config().address)
        );
        device.stop().unwrap();
        assert!(!device.is_running());
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[test]
    fn linux_tun_rejects_invalid_interface_names() {
        for name in [
            "tun\0hidden".into(),
            "a".repeat(libc::IFNAMSIZ),
            "tun%d".into(),
            "-dev".into(),
            "tun 0".into(),
            "tun/0".into(),
        ] {
            let error = TunDevice::with_config(TunConfig {
                name,
                ..TunConfig::default()
            })
            .err()
            .expect("invalid interface name");
            assert!(error.to_string().contains("TUN interface name"));
        }
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[test]
    #[ignore = "requires Linux CAP_NET_ADMIN and /dev/net/tun"]
    fn linux_tun_lifecycle() {
        use std::path::Path;
        use std::time::Instant;

        let name = format!("vgtest{}", std::process::id() % 100_000);
        let config = TunConfig {
            name: name.clone(),
            address: Ipv4Addr::new(198, 18, 255, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            mtu: 1_400,
            ..TunConfig::default()
        };
        let interface_path = format!("/sys/class/net/{name}");
        let interface = Path::new(&interface_path);
        let wait_for_removal = || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while interface.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!interface.exists(), "Linux TUN interface was not released");
        };

        let mut device = TunDevice::with_config(config.clone()).unwrap();
        for _ in 0..2 {
            device.start().expect("Linux TUN should start");
            assert!(device.is_running());
            assert_eq!(
                std::fs::read_to_string(interface.join("mtu"))
                    .unwrap()
                    .trim(),
                config.mtu.to_string()
            );
            std::net::UdpSocket::bind((config.address, 0)).expect("Linux TUN IPv4 address was set");

            device.stop().expect("Linux TUN should stop");
            assert!(!device.is_running());
            wait_for_removal();
        }
    }
}
