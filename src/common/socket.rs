//! Blocking socket primitives for the Corduit synchronous engine.
//!
//! Every socket in Corduit is a plain `std` socket configured with explicit
//! read/write timeouts. A timeout surfaces as `io::ErrorKind::WouldBlock` or
//! `TimedOut` from the read/write call, which the caller treats as "nothing
//! happened yet" — exactly how a synchronous engine bounds blocking
//! operations without an async reactor.
//!
//! * [`connect`] performs a timeout-bounded TCP connect on every platform
//!   (via `socket2`'s `connect_timeout`, which polls the socket internally).
//! * [`connect_host`] resolves a hostname and tries each candidate address
//!   in turn, or all at once when `tcp-concurrent` is enabled.
//! * [`configure`] applies nodelay / keepalive / read / write timeouts.
//! * [`udp_exchange`] performs a one-shot UDP request/reply on a fresh
//!   socket, immune to Windows ICMP poisoning.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
#[cfg(any(windows, test))]
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::CancellationToken;

mod dial;
#[cfg(any(unix, windows))]
mod race;
pub mod transport;
pub use dial::{DialContext, DnsRole, HostResolver, set_tcp_concurrent, tcp_concurrent};
pub(crate) use dial::{DialSettings, register_default_resolver, register_physical_dns};

/// Ceiling on how many addresses are dialled concurrently.
///
/// A name with eight addresses should not open eight sockets to answer one
/// connect; the first few candidates carry almost all of the benefit, and the
/// rest are the ones most likely to look alike anyway.
const MAX_CONCURRENT_DIALS: usize = 4;

thread_local! {
    #[cfg_attr(target_os = "android", expect(clippy::missing_const_for_thread_local,
        reason = "Android's std expands const thread locals through a generated initializer function"))]
    static DNS_DIAL: std::cell::RefCell<Option<DnsScope>> = const { std::cell::RefCell::new(None) };
    #[cfg_attr(target_os = "android", expect(clippy::missing_const_for_thread_local,
        reason = "Android's std expands const thread locals through a generated initializer function"))]
    static DIAL_CANCEL: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
}

/// Synchronous outbound implementations enter their own resolver scopes.
/// Keep the caller's cancellation separate from those settings, and never
/// attach it to a shared transport or to later work on the same thread.
pub(crate) fn with_dial_cancel<T>(token: &CancellationToken, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<CancellationToken>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DIAL_CANCEL.replace(self.0.take());
        }
    }
    let _restore = Restore(DIAL_CANCEL.replace(Some(token.clone())));
    work()
}

#[derive(Clone)]
struct DnsScope {
    end: Instant,
    // A lookup can outlive a timed-out caller or its parent tunnel.
    _permit: std::sync::Arc<()>,
}

pub(crate) fn check_dns_recursion() -> io::Result<()> {
    if DNS_DIAL.with_borrow(Option::is_some) {
        return Err(io::Error::other("recursive DNS proxy dial"));
    }
    Ok(())
}

// A proxy may use the ordinary socket API while opening its tunnel. Its node
// lookup must fit in the upstream's budget and may never dial the proxy again.
pub(crate) fn with_dns_dial<T>(
    end: Instant,
    permit: std::sync::Arc<()>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    check_dns_recursion()?;
    crate::common::stream::handshake::left(end)?;
    in_dns_scope(
        DnsScope {
            end,
            _permit: permit,
        },
        work,
    )
}

fn in_dns_scope<T>(scope: DnsScope, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<DnsScope>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DNS_DIAL.replace(self.0.take());
        }
    }
    let _restore = Restore(DNS_DIAL.replace(Some(scope)));
    work()
}

fn dial_timeout(timeout: Duration) -> io::Result<Duration> {
    match DNS_DIAL.with_borrow(|scope| scope.as_ref().map(|s| s.end)) {
        Some(end) => Ok(timeout.min(crate::common::stream::handshake::left(end)?)),
        None => Ok(timeout),
    }
}

/// Exempt an outbound socket from the engine's own tunnel (Android, OHOS).
///
/// The engine **is** the VPN. On the OEM builds that route the VPN app's
/// own traffic into its own TUN, an unprotected outbound socket loops
/// straight back into the netstack — `VpnService.protect` (Android) and the
/// `vpnConnection.protect` callback behind `set_protect_callback` (OHOS) must be
/// invoked before `connect`/`bind` for the routing decision to stick. A no-op on
/// every other platform.
///
/// Returns `PermissionDenied` when protection fails, including a missing callback
/// while a VPN descriptor is installed. Callers must propagate this error before
/// connecting or sending data. OHOS may instead protect the entire process.
pub use crate::platform::protect_outbound_fd;

/// Publish IPv4 and IPv6 egress together. Zero leaves that family unpinned.
#[cfg(windows)]
static OUTBOUND_INTERFACES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(windows)]
mod egress {
    use super::transport::network_changed;
    use super::{OUTBOUND_INTERFACES, Ordering};
    use parking_lot::Mutex;

    // Serialize writers only. Socket creation always reads one atomic pair.
    static OWNER: Mutex<Owner> = Mutex::new(Owner::Free);

    #[derive(Default)]
    enum Owner {
        #[default]
        Free,
        Managed(u64),
        Overridden,
    }

    pub(crate) struct EgressGuard(());

    impl EgressGuard {
        pub(crate) fn claim(v4: Option<u32>, v6: Option<u32>) -> Result<Self, String> {
            let pair = u64::from(v4.unwrap_or(0)) | (u64::from(v6.unwrap_or(0)) << 32);
            let mut owner = OWNER.lock();
            if !matches!(*owner, Owner::Free) {
                return Err("Another Windows TUN owns the outbound interfaces".into());
            }
            let old = OUTBOUND_INTERFACES.swap(pair, Ordering::AcqRel);
            *owner = Owner::Managed(old);
            drop(owner);
            if old != pair {
                network_changed();
            }
            Ok(Self(()))
        }
    }

    impl Drop for EgressGuard {
        fn drop(&mut self) {
            let changed = match std::mem::take(&mut *OWNER.lock()) {
                Owner::Managed(old) => OUTBOUND_INTERFACES.swap(old, Ordering::AcqRel) != old,
                _ => false,
            };
            if changed {
                network_changed();
            }
        }
    }

    pub(super) fn set(index: u32) {
        let pair = u64::from(index) | (u64::from(index) << 32);
        let mut owner = OWNER.lock();
        if matches!(*owner, Owner::Managed(_)) {
            *owner = Owner::Overridden;
        }
        let old = OUTBOUND_INTERFACES.swap(pair, Ordering::AcqRel);
        drop(owner);
        if old != pair {
            network_changed();
        }
    }
}

#[cfg(windows)]
pub(crate) use egress::EgressGuard;

/// Pin both address families to the same interface, or clear both pins.
#[cfg(windows)]
pub fn set_outbound_interface_index(index: Option<u32>) {
    egress::set(index.unwrap_or(0));
}

/// See [`set_outbound_interface_index`]; no-op on non-Windows platforms.
#[cfg(not(windows))]
pub fn set_outbound_interface_index(_index: Option<u32>) {}

#[cfg(windows)]
pub(crate) fn outbound_interface_index(ipv6: bool) -> Option<u32> {
    let pair = OUTBOUND_INTERFACES.load(Ordering::Acquire);
    let index = if ipv6 {
        (pair >> 32) as u32
    } else {
        pair as u32
    };
    (index != 0).then_some(index)
}

/// Apply `IP_UNICAST_IF` / `IPV6_UNICAST_IF` to a freshly created socket.
///
/// The option only affects unicast route selection for the address family it
/// is set on, IPv4 carries the index in network byte order; IPv6 uses host byte order (per the
/// WinSock documentation). A loopback destination never needs the pin and is
/// left alone, so loopback traffic keeps taking the loopback route.
///
/// # Safety
///
/// The crate denies `unsafe` in this module tree; this is the single audited
/// exception, because `setsockopt` has no safe wrapper and there is no other
/// way to pin a socket to an interface on Windows. The unsafe surface is one
/// call: a scalar option written from a stack value that outlives the call,
/// against a socket this function owns, with the result checked.
#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_outbound_interface_raw(
    raw: std::os::windows::io::RawSocket,
    destination: std::net::IpAddr,
) -> io::Result<()> {
    const UNICAST_IF: libc::c_int = 31;
    const IPPROTO_IP: libc::c_int = 0;
    const IPPROTO_IPV6: libc::c_int = 41;

    if destination.is_loopback() {
        return Ok(());
    }
    let ipv6 = destination.is_ipv6();
    let Some(index) = outbound_interface_index(ipv6) else {
        return Ok(());
    };
    let value = if ipv6 { index } else { index.to_be() };
    let level = if ipv6 { IPPROTO_IPV6 } else { IPPROTO_IP };
    let result = unsafe {
        libc::setsockopt(
            raw as libc::SOCKET,
            level,
            UNICAST_IF,
            &value as *const u32 as *const libc::c_char,
            std::mem::size_of::<u32>() as libc::c_int,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// See [`apply_outbound_interface_raw`]; the `socket2` spelling.
#[cfg(windows)]
fn apply_outbound_interface(
    sock: &socket2::Socket,
    destination: std::net::IpAddr,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    apply_outbound_interface_raw(sock.as_raw_socket(), destination)
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
mod desktop;
#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
use desktop::apply_outbound_interface;
#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(crate) use desktop::{clear_egress, install_egress};

#[cfg(not(any(
    windows,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
)))]
fn apply_outbound_interface(
    _sock: &socket2::Socket,
    _destination: std::net::IpAddr,
) -> io::Result<()> {
    Ok(())
}

/// Pin a `std` UDP socket to the engine's physical interface (Windows).
///
/// Sockets that the engine builds through [`udp_bind_for`] are pinned there;
/// this is for the ones a transport builds itself — the QUIC client's socket
/// is the caller — whose datagrams would otherwise follow the TUN capture
/// route and re-enter the engine's own netstack.
#[cfg(windows)]
pub fn pin_outbound_udp_socket(udp: &std::net::UdpSocket, destination: std::net::IpAddr) {
    use std::os::windows::io::AsRawSocket;
    if let Err(error) = apply_outbound_interface_raw(udp.as_raw_socket(), destination) {
        tracing::warn!("Cannot pin outbound UDP socket: {error}");
    }
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub fn pin_outbound_udp_socket(udp: &UdpSocket, destination: IpAddr) {
    if let Err(error) = apply_outbound_interface(&socket2::SockRef::from(udp), destination) {
        tracing::warn!("Cannot pin outbound UDP socket: {error}");
    }
}

#[cfg(not(any(
    windows,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
)))]
pub fn pin_outbound_udp_socket(_udp: &UdpSocket, _destination: IpAddr) {}

/// Exempt a `socket2` socket from the engine's own tunnel.
fn protect_socket2(sock: &socket2::Socket) -> io::Result<()> {
    #[cfg(any(target_os = "android", target_env = "ohos"))]
    {
        use std::os::fd::AsRawFd;
        protect_outbound_fd(sock.as_raw_fd())?;
    }
    #[cfg(not(any(target_os = "android", target_env = "ohos")))]
    let _ = sock;
    Ok(())
}

/// Establish a TCP connection to `addr` within `timeout`.
///
/// Uses a non-blocking connect polled by the OS (`socket2`'s
/// `connect_timeout`), so a black-holed peer cannot hang the caller past
/// the budget — the classic failure mode of a plain blocking `connect`.
pub fn connect(addr: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    connect_addr(addr, timeout).map(|dial| dial.stream)
}

/// Keep the selected address with its socket, including when several DNS
/// candidates race. A caller tracking the destination need not query it again.
#[derive(Debug)]
pub(crate) struct ConnectedTcp {
    pub(crate) stream: TcpStream,
    pub(crate) address: SocketAddr,
}

pub(crate) fn connect_addr(addr: &SocketAddr, timeout: Duration) -> io::Result<ConnectedTcp> {
    let cancel = DIAL_CANCEL.with_borrow(Clone::clone);
    connect_addr_with_cancel(addr, timeout, cancel.as_ref())
}

pub(crate) fn connect_addr_with_cancel(
    addr: &SocketAddr,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> io::Result<ConnectedTcp> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    let timeout = dial_timeout(timeout)?;
    #[cfg(any(unix, windows))]
    if cancel.is_some() {
        return race::connect(std::slice::from_ref(addr), timeout, cancel);
    }
    let (sock, addr) = tcp_socket(*addr)?;
    sock.connect_timeout(&addr.into(), timeout)?;
    // Winsock can report writability before a duplicate inherits the connected
    // state. As in race::Attempt::finish, confirm the peer on the original
    // socket. Otherwise the duplicate can send data but fail SD_SEND with
    // WSAENOTCONN, leaving a peer that reads through FIN waiting indefinitely.
    #[cfg(windows)]
    sock.peer_addr()?;
    finish_tcp(sock, addr)
}

fn tcp_socket(addr: SocketAddr) -> io::Result<(socket2::Socket, SocketAddr)> {
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    let addr = match addr {
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => {
            SocketAddr::new(addr.ip().to_canonical(), addr.port())
        }
        _ => addr,
    };
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    protect_socket2(&sock)?;
    apply_outbound_interface(&sock, addr.ip())?;
    Ok((sock, addr))
}

fn finish_tcp(sock: socket2::Socket, address: SocketAddr) -> io::Result<ConnectedTcp> {
    let stream: TcpStream = sock.into();
    stream.set_nodelay(true)?;
    enable_tcp_keepalive(&stream);
    Ok(ConnectedTcp { stream, address })
}

/// Start keepalive probes before the relay's idle deadline on supported sockets.
pub(crate) fn enable_tcp_keepalive(stream: &TcpStream) {
    let probe = socket2::TcpKeepalive::new().with_time(Duration::from_secs(45));
    #[cfg(any(
        windows,
        target_os = "android",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
    ))]
    let probe = probe.with_interval(Duration::from_secs(15)).with_retries(3);
    if let Err(error) = socket2::SockRef::from(stream).set_tcp_keepalive(&probe) {
        tracing::debug!(%error, "could not configure TCP keepalive");
    }
}

/// Resolve `host:port` and connect to the first reachable address within
/// `timeout`. Resolution itself is bounded via [`resolve_host`].
///
/// The engine's own DNS settings win over the system resolver: subscription
/// profiles frequently make their node domains resolvable only through a
/// private `nameserver-policy` resolver, and the system resolver would
/// answer NXDOMAIN — or worse, a decoy address — for them.
pub fn connect_host(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    DialContext::current().connect_host(host, port, timeout)
}

fn connect_host_with(
    host: &str,
    port: u16,
    timeout: Duration,
    concurrent: bool,
    cancel: Option<&CancellationToken>,
    resolve: impl FnOnce(&str, u16, Duration) -> io::Result<Vec<SocketAddr>>,
) -> io::Result<ConnectedTcp> {
    let timeout = dial_timeout(timeout)?;
    let started = Instant::now();
    let mut addrs = resolve(host, port, timeout)?;
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no addresses for {host}:{port}"),
        ));
    }

    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS exhausted the connection deadline",
        ));
    }
    if concurrent && addrs.len() > 1 {
        return connect_first(&addrs, remaining, cancel);
    }

    // Serial mode still needs an early attempt on the other family. In
    // particular, a long list of unreachable A records must not starve AAAA.
    let dual_stack = promote_alternate_family(&mut addrs);
    let mut last = None;
    for (index, addr) in addrs.iter().enumerate() {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection deadline exhausted",
            ));
        }
        let mut per = remaining / (addrs.len() - index) as u32;
        if dual_stack && index == 0 {
            per = per.min(Duration::from_secs(3));
        }
        if per.is_zero() {
            break;
        }
        match connect_addr_with_cancel(addr, per, cancel) {
            Ok(s) => return Ok(s),
            Err(e) if cancel.is_some_and(CancellationToken::is_cancelled) => return Err(e),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses")))
}

pub(crate) fn promote_alternate_family(addrs: &mut [SocketAddr]) -> bool {
    let Some((first, rest)) = addrs.split_first_mut() else {
        return false;
    };
    let v6 = first.ip().to_canonical().is_ipv6();
    let Some(index) = rest
        .iter()
        .position(|addr| addr.ip().to_canonical().is_ipv6() != v6)
    else {
        return false;
    };
    rest[..=index].rotate_right(1);
    true
}

/// Preserve resolver preference within each family. Include the other family
/// in the first pair even when the resolver groups all A records together.
pub(crate) fn dial_order(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    if addrs.is_empty() {
        return Vec::new();
    }
    let mut ordered = Vec::with_capacity(addrs.len());
    let first_v6 = addrs[0].ip().to_canonical().is_ipv6();
    let preferred = |addr: &&SocketAddr| addr.ip().to_canonical().is_ipv6() == first_v6;
    let mut first = addrs.iter().filter(preferred);
    let mut second = addrs.iter().filter(|addr| !preferred(addr));
    while ordered.len() < addrs.len() {
        ordered.extend(first.next());
        ordered.extend(second.next());
    }
    ordered
}

/// Race up to four candidates under the original connection deadline.
pub(crate) fn connect_first(
    addrs: &[SocketAddr],
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> io::Result<ConnectedTcp> {
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no addresses"));
    }
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP connect timeout must be nonzero",
        ));
    }

    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    let timeout = dial_timeout(timeout)?;
    #[cfg(any(unix, windows))]
    {
        if addrs.len() <= 2 {
            return race::connect(addrs, timeout, cancel);
        }
        let start = Instant::now();
        let ordered = dial_order(addrs);
        let left = timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        race::connect(&ordered, left, cancel)
    }
    #[cfg(not(any(unix, windows)))]
    threaded_connect(dial_order(addrs), timeout, cancel)
}

/// Fallback for targets without poll or WSAPoll.
#[cfg(any(test, not(any(unix, windows))))]
fn threaded_connect(
    addrs: Vec<SocketAddr>,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> io::Result<ConnectedTcp> {
    use std::sync::atomic::{AtomicBool, Ordering};

    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let attempts = addrs.len().min(MAX_CONCURRENT_DIALS);

    let addresses = std::sync::Arc::new(addrs);
    let won = std::sync::Arc::new(AtomicBool::new(false));
    for lane in 0..attempts {
        let addresses = addresses.clone();
        let won = won.clone();
        let cancel = cancel.cloned();
        let result_tx = tx.clone();
        let spawned = std::thread::Builder::new()
            .name("corduit-connect".into())
            .spawn(move || {
                let mut candidates = addresses[lane..].iter().step_by(attempts);
                let mut last = io::ErrorKind::TimedOut.into();
                while let Some(addr) = candidates.next() {
                    let remaining = timeout.saturating_sub(started.elapsed());
                    let budget = remaining / (candidates.len() + 1) as u32;
                    if budget.is_zero() {
                        last = io::ErrorKind::TimedOut.into();
                        break;
                    }
                    match connect_addr_with_cancel(addr, budget, cancel.as_ref()) {
                        Ok(stream) => {
                            if !won.swap(true, Ordering::AcqRel) {
                                let _ = result_tx.send(Ok(stream));
                            }
                            return;
                        }
                        Err(_) if won.load(Ordering::Acquire) => return,
                        Err(e) if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) => {
                            last = e;
                            break;
                        }
                        Err(error) => last = error,
                    }
                }
                let _ = result_tx.send(Err(last));
            });
        if let Err(error) = spawned {
            let _ = tx.send(Err(error));
        }
    }
    drop(tx);
    collect_dials(rx, attempts, started, timeout)
}

/// Collect dial results against one shared budget. An earlier failure must not
/// hide a later success, extend the deadline, or mask an unfinished attempt.
#[cfg(any(test, not(any(unix, windows))))]
fn collect_dials(
    rx: mpsc::Receiver<io::Result<ConnectedTcp>>,
    attempts: usize,
    started: Instant,
    timeout: Duration,
) -> io::Result<ConnectedTcp> {
    let mut last: Option<io::Error> = None;
    for _ in 0..attempts {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP dial timed out",
            ));
        }
        match rx.recv_timeout(remaining) {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = Some(error),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP dial timed out",
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("TCP dial worker exited without a result"));
            }
        }
    }

    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses")))
}

/// A lookup can wait on its other address family. Reserve an idle worker or
/// start a new one so nested lookups never queue behind their callers.
pub(crate) fn dispatch_lookup(job: impl FnOnce() + Send + 'static) -> io::Result<()> {
    use crate::common::exec::BlockingWorkers;
    use std::sync::{Arc, LazyLock};
    static WORKERS: LazyLock<Arc<BlockingWorkers>> =
        LazyLock::new(|| BlockingWorkers::new("corduit-resolve", 2 * 1024 * 1024));
    match DNS_DIAL.with_borrow(Clone::clone) {
        Some(scope) => WORKERS.dispatch(move || in_dns_scope(scope, job)),
        None => WORKERS.dispatch(job),
    }
}

/// System lookups cannot be interrupted. Bound the number still running
/// after their callers have gone away, independently of ordinary traffic.
fn dispatch_cancellable_lookup<T: Send + 'static>(
    budget: &'static super::budget::Budget,
    token: &CancellationToken,
    tx: mpsc::SyncSender<io::Result<T>>,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<Option<super::cancel::CancelRegistration>> {
    let permit = budget.acquire().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "too many pending diagnostic or relay lookups",
        )
    })?;
    // A weak sender preserves disconnection if the resolver unwinds.
    let tx = std::sync::Arc::new(tx);
    let wake = std::sync::Arc::downgrade(&tx);
    let registration = token.on_cancel_scoped(move || {
        if let Some(tx) = wake.upgrade() {
            let _ = tx.try_send(Err(io::ErrorKind::ConnectionAborted.into()));
        }
    });
    if token.is_cancelled() {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    dispatch_lookup(move || {
        let result = work();
        drop(permit);
        let _ = tx.try_send(result);
    })?;
    Ok(registration)
}

/// Each caller owns a separate receiver so a late answer can never be reused.
fn bounded_lookup<T, F>(
    label: impl std::fmt::Display,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
    work: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    let timeout = dial_timeout(timeout)?;
    if timeout.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let started = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1);
    let _registration = if let Some(token) = cancel {
        static LOOKUPS: super::budget::Budget = super::budget::Budget::new(32);
        dispatch_cancellable_lookup(&LOOKUPS, token, tx, work)?
    } else {
        dispatch_lookup(move || {
            let _ = tx.send(work());
        })
        .map_err(|e| io::Error::other(format!("failed to spawn the resolver thread: {e}")))?;
        None
    };
    match rx.recv_timeout(timeout.saturating_sub(started.elapsed())) {
        _ if cancel.is_some_and(CancellationToken::is_cancelled) => {
            Err(io::ErrorKind::ConnectionAborted.into())
        }
        Ok(_) if started.elapsed() >= timeout => Err(io::ErrorKind::TimedOut.into()),
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("resolving {label} timed out"),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::other("resolver thread panicked"))
        }
    }
}

/// Resolve within a bounded wait, honoring configured DNS for TCP, UDP and UI.
/// System DNS is permitted only when there is no engine DNS configuration.
pub fn resolve_host(host: &str, port: u16, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
    DialContext::current().resolve_host(host, port, timeout)
}

/// Address of a payload destination inside a tunnel, distinct from its gateway.
pub(crate) fn resolve_destination(
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    DialContext::current()
        .for_role(DnsRole::General)
        .resolve_host(host, port, timeout)
}

/// A server field has a separate port. Strip exactly one pair of brackets
/// around a verified IPv6 literal, never around a host name or an IPv4 address.
pub(crate) fn bracketed_ipv6(host: &str) -> Option<&str> {
    let inner = host.strip_prefix('[')?.strip_suffix(']')?;
    inner.parse::<std::net::Ipv6Addr>().ok().map(|_| inner)
}

fn resolve_host_with(
    host: &str,
    port: u16,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
    engine: impl FnOnce(&str, u16) -> Option<io::Result<Vec<SocketAddr>>> + Send + 'static,
) -> io::Result<Vec<SocketAddr>> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    let host = bracketed_ipv6(host).unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if host.contains(['[', ']']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid bracketed address",
        ));
    }
    let host_owned = host.to_owned();
    bounded_lookup(format_args!("{host}:{port}"), timeout, cancel, move || {
        let addresses = match engine(&host_owned, port) {
            Some(result) => result?,
            None => resolve_system(&host_owned, port)?,
        };
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS returned no addresses",
            ));
        }
        Ok(addresses)
    })
}

/// The last resort for a dial, with the TUN in mind.
///
/// While a TUN's DNS capture is installed, the OS resolver is pointed at the
/// tunnel — which is this process — so asking it routes the query back into
/// the engine and answers with a fake address the dial can only re-enter.
/// The physical servers captured before the capture was installed answer
/// instead, queried directly from a pinned socket so the exchange never
/// touches the tunnel. With no tunnel up this is plain `to_socket_addrs`.
fn resolve_system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Some(loopback) = crate::common::domain::localhost_addresses(host) {
        return Ok(loopback.map(|ip| SocketAddr::new(ip, port)).to_vec());
    }
    if let Some(resolve) = dial::physical_dns() {
        let addresses = resolve(host)?;
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no addresses for {host}"),
            ));
        }
        return Ok(addresses
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    (host, port)
        .to_socket_addrs()
        .map(|iter| iter.collect::<Vec<SocketAddr>>())
}

/// As [`resolve_system`], without a port: the address list a rule matches on.
pub(crate) fn resolve_system_ips(host: &str) -> io::Result<Vec<IpAddr>> {
    let addresses = resolve_system(host, 0)?;
    Ok(unique_addresses(
        addresses.into_iter().map(|address| address.ip()),
    ))
}

/// Resolve a hostname to addresses of **both** families, with a bounded wait.
///
/// The engine's own DNS answers first, for the same reason [`connect_host`]
/// prefers it — and here the reason is sharper than convenience: a rule that
/// matches on a resolved address must see the addresses the connection will
/// actually use. Resolving through the system resolver while the dial goes
/// through a profile-configured one lets a `geoip` or `ip-cidr` rule decide on
/// one answer and the connection use another, and the two disagree exactly when
/// the profile's DNS was configured to make them.
///
/// Both families are asked for because a rule matches against all of them. The
/// system resolver is used only when no engine resolver is configured.
pub fn resolve_host_all(host: &str, timeout: Duration) -> io::Result<Vec<IpAddr>> {
    DialContext::current().resolve_host_all(host, timeout)
}

#[cfg(test)]
type AddressLookup = fn(&str, u16) -> Option<io::Result<Vec<SocketAddr>>>;

fn resolve_host_all_with(
    host: &str,
    timeout: Duration,
    engine: impl FnOnce(&str, u16) -> Option<io::Result<Vec<SocketAddr>>> + Send + 'static,
) -> io::Result<Vec<IpAddr>> {
    // A single engine lookup pins both families to the same resolver across reloads.
    let cancel = DIAL_CANCEL.with_borrow(Clone::clone);
    let sockets = resolve_host_with(host, 0, timeout, cancel.as_ref(), engine)?;
    Ok(unique_addresses(sockets.into_iter().map(|s| s.ip())))
}

/// Preserve dial order. Small replies need only the output buffer, while a
/// large RRset should not require comparing every pair of addresses.
pub(crate) fn unique_addresses<T: Copy + Eq + std::hash::Hash>(
    items: impl Iterator<Item = T>,
) -> Vec<T> {
    use std::collections::HashSet;
    let mut addresses = Vec::with_capacity(items.size_hint().0);
    let mut seen = None;
    for item in items {
        let unique = if addresses.len() < 8 {
            !addresses.contains(&item)
        } else {
            seen.get_or_insert_with(|| addresses.iter().copied().collect::<HashSet<T>>())
                .insert(item)
        };
        if unique {
            addresses.push(item);
        }
    }
    addresses
}

/// Apply TCP options: nodelay, keepalive and read/write timeouts.
pub fn configure(
    stream: &TcpStream,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    enable_tcp_keepalive(stream);
    stream.set_read_timeout(read_timeout)?;
    stream.set_write_timeout(write_timeout)?;
    Ok(())
}

/// Bind a UDP socket to `bind` and set its read timeout.
///
/// Only explicit multicast group addresses enable address reuse. To keep a
/// unicast mapping across operations, reuse the socket or its `try_clone`.
///
/// No interface pin is applied here: the bind address of a wildcard socket
/// says nothing about where its datagrams will go, and pinning a socket that
/// answers a local client would push loopback traffic onto the physical
/// interface. Callers that dial a known unicast destination use
/// [`udp_bind_for`].
pub fn udp_bind(bind: SocketAddr, read_timeout: Duration) -> io::Result<UdpSocket> {
    udp_bind_for(bind, read_timeout, None)
}

/// As [`udp_bind`], pinning the socket to the engine's physical interface
/// when `destination` is a known, non-loopback unicast address.
///
/// This is the UDP half of the TUN bypass: without the pin, a datagram sent
/// by the engine's own outbound takes the capture route, re-enters the TUN
/// and loops. The pin must be decided *per destination*, which is why it is a
/// parameter rather than a property of the bind address.
pub fn udp_bind_for(
    bind: SocketAddr,
    read_timeout: Duration,
    destination: Option<IpAddr>,
) -> io::Result<UdpSocket> {
    // DIRECT and some transports supply an IPv4 wildcard even for IPv6 peers.
    // The caller still passes the original (possibly mapped) address to connect.
    let bind = match destination {
        Some(peer) if bind.ip().is_unspecified() && bind.is_ipv6() != peer.is_ipv6() => {
            if peer.is_ipv6() {
                SocketAddr::from(([0u16; 8], bind.port()))
            } else {
                SocketAddr::from(([0u8; 4], bind.port()))
            }
        }
        _ => bind,
    };
    let domain = if bind.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    protect_socket2(&sock)?;
    // Darwin limits each UDP send to SO_SNDBUF, typically 9 KiB by default.
    #[cfg(target_vendor = "apple")]
    if sock.send_buffer_size()? < u16::MAX as usize {
        sock.set_send_buffer_size(u16::MAX as usize)?;
    }
    if let Some(addr) = destination {
        if addr.is_ipv6() && addr.to_canonical().is_ipv4() && bind.is_ipv6() {
            sock.set_only_v6(false)?;
        }
        apply_outbound_interface(&sock, addr)?;
    }
    // Unicast associations must own their return address. Sharing it can
    // deliver one session's replies to a different socket.
    if bind.ip().is_multicast() {
        sock.set_reuse_address(true)?;
    }
    sock.bind(&bind.into())?;
    let udp: UdpSocket = sock.into();
    udp.set_read_timeout(Some(read_timeout))?;
    Ok(udp)
}

/// Read a connected datagram into a buffer with one extra byte. An oversized
/// datagram returns `None` on both Winsock and Unix. A zero-length datagram
/// returns an empty slice. Peeking leaves either kind pending for `recv`.
#[cfg(feature = "ip-tunnel")]
pub(crate) fn recv_bounded_udp<'a>(
    socket: &UdpSocket,
    buf: &'a mut [u8],
    peek: bool,
) -> io::Result<Option<&'a mut [u8]>> {
    let result = if peek {
        socket.peek(buf)
    } else {
        socket.recv(buf)
    };
    match result {
        Ok(n) if n < buf.len() => Ok(Some(&mut buf[..n])),
        Ok(_) => Ok(None),
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(windows::Win32::Networking::WinSock::WSAEMSGSIZE.0) => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Set DF on IPv4 tunnels that perform their own datagram segmentation.
#[cfg(feature = "ip-tunnel")]
#[allow(unsafe_code)]
pub(crate) fn udp_dont_fragment_v4(socket: &UdpSocket) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows::Win32::Networking::WinSock::{
            IP_DONTFRAGMENT, IPPROTO_IP, SOCKET, setsockopt,
        };
        // SAFETY: Winsock copies the four-byte BOOL synchronously. The
        // borrowed socket remains valid for the duration of the call.
        let result = unsafe {
            setsockopt(
                SOCKET(socket.as_raw_socket() as usize),
                IPPROTO_IP.0,
                IP_DONTFRAGMENT,
                Some(&1u32.to_ne_bytes()),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    ))]
    {
        use std::os::fd::AsRawFd;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (option, value) = (libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_DO);
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        let (option, value) = (libc::IP_DONTFRAG, 1 as libc::c_int);
        // SAFETY: both options accept a native int. The socket and scalar
        // are borrowed until setsockopt returns and no pointer is retained.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                option,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    )))]
    let _ = socket;
    Ok(())
}

/// Send `data` to `target` over a *fresh* connected UDP socket and wait for
/// a reply within `timeout`.
///
/// A fresh socket per exchange sidesteps ICMP-port-unreachable poisoning of
/// a long-lived socket: a "connected" UDP socket on Windows turns an ICMP
/// error into `ConnectionReset` on the *next* read, which would kill a
/// reused socket. One-shot sockets are immune.
pub fn udp_exchange(
    target: &SocketAddr,
    data: &[u8],
    timeout: Duration,
    local_bind: Option<SocketAddr>,
) -> io::Result<Vec<u8>> {
    let bind = local_bind.unwrap_or_else(|| match target {
        SocketAddr::V4(_) => SocketAddr::from((IpAddr::V4([0, 0, 0, 0].into()), 0)),
        SocketAddr::V6(_) => SocketAddr::from((IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0].into()), 0)),
    });
    let sock = udp_bind_for(bind, timeout, Some(target.ip()))?;
    sock.connect(target)?;
    sock.send(data)?;
    let mut buf = [0u8; 65536];
    let n = recv_udp_timeout(&sock, &mut buf, timeout)?;
    Ok(buf[..n].to_vec())
}

/// Receive one UDP datagram, mapping `WouldBlock`/`TimedOut` into
/// [`io::ErrorKind::TimedOut`] and treating `ConnectionReset` (the Windows
/// ICMP artifact on connected sockets) as "keep waiting".
pub fn recv_udp_timeout(sock: &UdpSocket, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match sock.recv(buf) {
            Ok(n) => return Ok(n),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "udp recv timed out",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Tests that release and rebind a port race with automatic port selection.
/// Spread initial reservations below the usual ephemeral range so one excluded
/// block cannot exhaust all candidates. A rebind must use the original port.
#[cfg(test)]
pub(crate) fn reserve_test_port<T>(mut bind: impl FnMut(u16) -> io::Result<T>) -> T {
    use std::sync::atomic::AtomicU32;
    static OFFSET: AtomicU32 = AtomicU32::new(0);
    for _ in 0..32 {
        let slot = std::process::id().wrapping_add(OFFSET.fetch_add(509, Ordering::Relaxed));
        let port = 16_384 + (slot % 16_384) as u16;
        match bind(port) {
            Ok(bound) => return bound,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) => {}
            Err(e) => panic!("cannot reserve loopback port {port}: {e}"),
        }
    }
    panic!("no available loopback port")
}

/// Hold the resolver until the caller has returned. Its late answer points
/// at a real listener so an accidental follow-up dial is observable.
#[cfg(test)]
pub(crate) fn assert_lookup_cancelled(
    role: DnsRole,
    host: &str,
    attempt: impl FnOnce(u16, &CancellationToken) + Send,
) {
    use std::sync::Arc;
    const WAIT: Duration = Duration::from_secs(3);
    struct Delayed {
        address: SocketAddr,
        started: mpsc::Sender<(DnsRole, String)>,
        release: CancellationToken,
        returned: mpsc::Sender<()>,
    }
    impl HostResolver for Delayed {
        fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            panic!("missing DNS role")
        }

        fn resolve_for(&self, role: DnsRole, name: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            self.started.send((role, name.to_owned())).unwrap();
            assert!(self.release.wait(WAIT * 2));
            self.returned.send(()).unwrap();
            Ok(vec![self.address])
        }
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let (started, query) = mpsc::channel();
    let (returned, answer) = mpsc::channel();
    let release = CancellationToken::new();
    let resolver = Delayed {
        address,
        started,
        release: release.clone(),
        returned,
    };
    let dial = DialContext::new(Some(Arc::new(resolver)), true);
    let (done, result) = mpsc::channel();
    let cancel = CancellationToken::new();
    std::thread::scope(|scope| {
        let signal = cancel.clone();
        scope.spawn(move || {
            dial.scope(|| attempt(address.port(), &signal));
            done.send(()).unwrap();
        });
        assert_eq!(query.recv_timeout(WAIT).unwrap(), (role, host.to_owned()));
        cancel.cancel();
        let stopped = result.recv_timeout(WAIT);
        release.cancel();
        stopped.expect("caller waited for the blocked resolver");
        answer.recv_timeout(WAIT).unwrap();
    });
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const DIAL_TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn cancelled_lookup_keeps_its_permit_until_the_worker_finishes() {
        use crate::common::budget::Budget;
        static LIMIT: Budget = Budget::new(1);
        let token = CancellationToken::new();
        let (tx, rx) = mpsc::sync_channel(1);
        let (release, wait) = mpsc::channel();
        let (started, ready) = mpsc::channel();
        let registration = dispatch_cancellable_lookup(&LIMIT, &token, tx, move || {
            started.send(()).unwrap();
            wait.recv_timeout(DIAL_TEST_TIMEOUT).unwrap();
            Ok(42)
        })
        .unwrap();
        ready.recv_timeout(DIAL_TEST_TIMEOUT).unwrap();
        token.cancel();
        assert_eq!(
            rx.recv_timeout(DIAL_TEST_TIMEOUT)
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
        drop(registration);
        let next = CancellationToken::new();
        for _ in 0..64 {
            let (tx, _) = mpsc::sync_channel(1);
            let result = dispatch_cancellable_lookup(&LIMIT, &next, tx, || Ok(()));
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        }
        assert_eq!(next.pending_hooks(), 0);
        assert_eq!(
            bounded_lookup("ordinary", DIAL_TEST_TIMEOUT, None, || Ok(7)).unwrap(),
            7
        );
        release.send(()).unwrap();
        // Only this abandoned channel could receive the late answer. The real
        // caller would have dropped it as soon as it observed cancellation.
        assert_eq!(rx.recv_timeout(DIAL_TEST_TIMEOUT).unwrap().unwrap(), 42);
        let (tx, rx) = mpsc::sync_channel(1);
        let _registration = dispatch_cancellable_lookup(&LIMIT, &next, tx, || Ok(15)).unwrap();
        assert_eq!(rx.recv_timeout(DIAL_TEST_TIMEOUT).unwrap().unwrap(), 15);
    }

    #[test]
    fn cancelled_lookup_handles_errors_timeouts_and_racing_answers() {
        let token = CancellationToken::new();
        let denied = bounded_lookup::<(), _>("denied", DIAL_TEST_TIMEOUT, Some(&token), || {
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(denied.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let panicked = bounded_lookup::<(), _>("unwind", DIAL_TEST_TIMEOUT, Some(&token), || {
            std::panic::resume_unwind(Box::new("resolver failed"))
        });
        assert_eq!(panicked.unwrap_err().kind(), io::ErrorKind::Other);
        let (release, wait) = mpsc::channel();
        let timeout = bounded_lookup("slow", Duration::from_millis(25), Some(&token), move || {
            let _ = wait.recv_timeout(DIAL_TEST_TIMEOUT);
            Ok(1)
        });
        assert_eq!(timeout.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(token.pending_hooks(), 0);
        release.send(()).unwrap();
        assert_eq!(
            bounded_lookup("next", DIAL_TEST_TIMEOUT, Some(&token), || Ok(2)).unwrap(),
            2
        );
        let signal = token.clone();
        let cancelled = bounded_lookup("race", DIAL_TEST_TIMEOUT, Some(&token), move || {
            signal.cancel();
            Ok(3)
        });
        assert_eq!(
            cancelled.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(token.pending_hooks(), 0);
    }

    #[test]
    fn lookup_cancellation_hooks_retire_and_pre_cancelled_queries_do_not_start() {
        let token = CancellationToken::new();
        for _ in 0..8 {
            let value =
                bounded_lookup("test", DIAL_TEST_TIMEOUT, Some(&token), || Ok(123)).unwrap();
            assert_eq!(value, 123);
            assert_eq!(token.pending_hooks(), 0);
        }
        token.cancel();
        for host in ["127.0.0.1", "[::1]", "blocked.invalid"] {
            let error = resolve_host_with(host, 443, DIAL_TEST_TIMEOUT, Some(&token), |_, _| {
                panic!("resolver called after cancellation")
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        }
    }

    #[test]
    fn proxy_dns_limits_nested_connects_and_lookup_workers_without_affecting_other_dials() {
        use std::sync::Arc;
        let end = Instant::now() + Duration::from_secs(3);
        let normal = Duration::from_secs(30);
        with_dns_dial(end, Arc::new(()), || {
            assert!(dial_timeout(normal)? <= Duration::from_secs(3));
            assert_eq!(
                dial_timeout(Duration::from_millis(1))?,
                Duration::from_millis(1)
            );
            assert!(with_dns_dial(end, Arc::new(()), || Ok(())).is_err());
            bounded_lookup("node", normal, None, move || {
                assert_eq!(DNS_DIAL.with_borrow(|s| s.as_ref().unwrap().end), end);
                assert!(with_dns_dial(end, Arc::new(()), || Ok(())).is_err());
                Ok(())
            })
        })
        .unwrap();
        check_dns_recursion().unwrap();
        assert_eq!(dial_timeout(normal).unwrap(), normal);
        assert_eq!(
            with_dns_dial(Instant::now(), Arc::new(()), || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn unicast_udp_binding_has_one_owner_until_drop() {
        use std::io::ErrorKind;
        use std::net::SocketAddr;
        let timeout = std::time::Duration::from_secs(2);
        for host in ["127.0.0.1", "::1"] {
            let ip = host.parse().unwrap();
            let first = super::reserve_test_port(|port| {
                super::udp_bind(SocketAddr::new(ip, port), timeout)
            });
            let addr = first.local_addr().unwrap();
            assert_eq!(
                super::udp_bind(addr, timeout).unwrap_err().kind(),
                ErrorKind::AddrInUse
            );
            drop(first);
            let second = super::udp_bind(addr, timeout).unwrap();
            assert_eq!(second.local_addr().unwrap(), addr);
        }
    }

    #[test]
    fn udp_wildcard_follows_the_peer_and_preserves_mapped_addresses() {
        use std::net::{SocketAddr, UdpSocket};
        let timeout = std::time::Duration::from_secs(2);
        for (local, server, peer) in [
            ("0.0.0.0:0", "[::1]:0", "::1"),
            ("0.0.0.0:0", "127.0.0.1:0", "::ffff:127.0.0.1"),
            ("[::]:0", "127.0.0.1:0", "127.0.0.1"),
        ] {
            let server = UdpSocket::bind(server).unwrap();
            server.set_read_timeout(Some(timeout)).unwrap();
            let peer = SocketAddr::new(peer.parse().unwrap(), server.local_addr().unwrap().port());
            let client =
                super::udp_bind_for(local.parse().unwrap(), timeout, Some(peer.ip())).unwrap();
            client.connect(peer).unwrap();
            client.send(b"ping").unwrap();
            let mut buf = [0; 4];
            let (len, source) = server.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len], b"ping");
            server.send_to(b"pong", source).unwrap();
            assert_eq!(client.recv(&mut buf).unwrap(), 4);
            assert_eq!(&buf, b"pong");
        }
    }

    #[test]
    fn dns_time_is_charged_to_the_connection_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let result = super::connect_host_with(
            "test.invalid",
            address.port(),
            std::time::Duration::from_millis(1),
            false,
            None,
            |_, _, _| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                Ok(vec![address])
            },
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn connect_enables_tcp_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = connect(&listener.local_addr().unwrap(), DIAL_TEST_TIMEOUT).unwrap();
        assert!(socket2::SockRef::from(&socket).keepalive().unwrap());
    }

    #[test]
    fn connect_timeout_fails_fast() {
        let addr: SocketAddr = "192.0.2.1:65000".parse().unwrap();
        let start = std::time::Instant::now();
        let res = connect(&addr, Duration::from_millis(300));
        assert!(res.is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    fn dial_listener() -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener
            .set_nonblocking(true)
            .expect("non-blocking listener");
        listener
    }

    /// Keep listeners and accepted streams owned by the test. Closing an
    /// accepted socket while the client is still polling connect can produce
    /// POLLHUP on Windows. No detached accept thread or early close is needed:
    /// the kernel completes the handshake before the test calls accept.
    fn accept_dial(listener: &TcpListener) -> TcpStream {
        let start = std::time::Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking peer");
                    configure(&stream, Some(DIAL_TEST_TIMEOUT), Some(DIAL_TEST_TIMEOUT))
                        .expect("peer timeouts");
                    return stream;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < DIAL_TEST_TIMEOUT, "dial never arrived");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
    }

    fn assert_no_dial(listener: &TcpListener) {
        assert_eq!(
            listener.accept().expect_err("unexpected dial").kind(),
            io::ErrorKind::WouldBlock
        );
    }

    fn assert_round_trip(client: &mut TcpStream, peer: &mut TcpStream) {
        assert!(client.nodelay().expect("TCP_NODELAY"));
        configure(client, Some(DIAL_TEST_TIMEOUT), Some(DIAL_TEST_TIMEOUT))
            .expect("client timeouts");
        client.write_all(b"ping").expect("client write");
        let mut message = [0; 4];
        peer.read_exact(&mut message).expect("peer read");
        assert_eq!(&message, b"ping");
        peer.write_all(b"pong").expect("peer write");
        client.read_exact(&mut message).expect("client read");
        assert_eq!(&message, b"pong");
    }

    #[test]
    fn cancelled_dial_does_not_start_another_address_after_resolution() {
        for concurrent in [false, true] {
            let listener = dial_listener();
            let live = listener.local_addr().unwrap();
            let token = CancellationToken::new();
            let result = connect_host_with(
                "node.test",
                live.port(),
                DIAL_TEST_TIMEOUT,
                concurrent,
                Some(&token),
                |_, _, _| {
                    token.cancel();
                    Ok(vec![live, live])
                },
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            assert_no_dial(&listener);
        }
    }

    #[test]
    fn cancellable_connect_checks_socket_errors_and_returns_a_blocking_stream() {
        let listener = dial_listener();
        let live = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let mut connected =
            connect_addr_with_cancel(&live, DIAL_TEST_TIMEOUT, Some(&token)).unwrap();
        let mut peer = accept_dial(&listener);
        assert_round_trip(&mut connected.stream, &mut peer);

        // Darwin drops SYNs that match a bound-only TCP socket in TCPS_CLOSED.
        // An established client reserves the port without matching a new tuple.
        let destination = connected.stream.local_addr().unwrap();
        let error =
            connect_addr_with_cancel(&destination, DIAL_TEST_TIMEOUT, Some(&token)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_round_trip(&mut connected.stream, &mut peer);
    }

    /// Racing dials every candidate; dialling in order stops at the first one
    /// that answers.
    ///
    /// Observed on the listeners rather than timed: the difference is which
    /// sockets get opened, and a timing assertion would depend on how fast an
    /// unreachable address happens to fail on the machine running the test.
    #[test]
    fn racing_dials_every_candidate() {
        let first = dial_listener();
        let second = dial_listener();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();

        let mut stream =
            connect(&first_addr, DIAL_TEST_TIMEOUT).expect("the first listener accepts");
        let mut peer = accept_dial(&first);
        assert_round_trip(&mut stream, &mut peer);
        assert_no_dial(&second);

        let mut winner = connect_first(&[first_addr, second_addr], DIAL_TEST_TIMEOUT, None)
            .expect("at least one candidate answers");
        let mut first_peer = accept_dial(&first);
        let mut second_peer = accept_dial(&second);
        assert_eq!(winner.stream.peer_addr().unwrap(), winner.address);
        let (winner_peer, loser_peer) = if winner.address == first_addr {
            (&mut first_peer, &mut second_peer)
        } else {
            (&mut second_peer, &mut first_peer)
        };
        assert_round_trip(&mut winner.stream, winner_peer);
        assert_eq!(loser_peer.read(&mut [0]).expect("loser closes"), 0);
        drop(winner);
        assert_eq!(winner_peer.read(&mut [0]).expect("winner closes"), 0);
        assert_no_dial(&first);
        assert_no_dial(&second);
    }

    #[test]
    fn ipv6_proxy_literals_and_serial_family_fallback() {
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let live = listener.local_addr().unwrap();
        let dead = SocketAddr::from(([127, 0, 0, 1], 0));
        let other = SocketAddr::from(([127, 0, 0, 2], 0));
        let mut addrs = [dead, other, live];
        assert!(promote_alternate_family(&mut addrs));
        assert_eq!(addrs, [dead, live, other]);
        for literal in ["::1", "[::1]"] {
            let stream = connect_host(literal, live.port(), DIAL_TEST_TIMEOUT).unwrap();
            assert_eq!(stream.peer_addr().unwrap(), live);
            drop(listener.accept().unwrap());
        }
        for invalid in [
            "[::1]:80",
            "[[::1]]",
            "[::1",
            "[127.0.0.1]",
            "[test.invalid]",
        ] {
            let error = resolve_host_with(invalid, 80, DIAL_TEST_TIMEOUT, None, |_, _| {
                panic!("unexpected DNS")
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        for concurrent in [false, true] {
            let connected = connect_host_with(
                "node.test",
                live.port(),
                DIAL_TEST_TIMEOUT,
                concurrent,
                Some(&CancellationToken::new()),
                |_, _, _| Ok(vec![dead, other, live]),
            )
            .unwrap();
            assert_eq!(connected.address, live);
            drop(listener.accept().unwrap());
        }
    }

    #[cfg(windows)]
    #[test]
    fn freshly_duplicated_dial_delivers_fin_before_accept_and_keeps_the_read_half() {
        use std::net::Shutdown;

        let listener = dial_listener();
        let live = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        for cancel in [None, Some(&token)] {
            for _ in 0..32 {
                let dial = connect_addr_with_cancel(&live, DIAL_TEST_TIMEOUT, cancel).unwrap();
                let mut copy = dial.stream.try_clone().unwrap();
                drop(dial);
                copy.set_nonblocking(true).unwrap();
                copy.write_all(b"query").unwrap();
                // Check the raw Winsock result before any peer lookup on the copy.
                copy.shutdown(Shutdown::Write).unwrap();

                let mut peer = accept_dial(&listener);
                let mut request = Vec::new();
                peer.read_to_end(&mut request).unwrap();
                assert_eq!(request, b"query");
                peer.write_all(b"ok").unwrap();
                peer.shutdown(Shutdown::Write).unwrap();
                copy.set_nonblocking(false).unwrap();
                copy.set_read_timeout(Some(DIAL_TEST_TIMEOUT)).unwrap();
                let mut reply = Vec::new();
                copy.read_to_end(&mut reply).unwrap();
                assert_eq!(reply, b"ok");
            }
        }
    }

    #[test]
    fn resolved_dials_keep_the_successful_address_with_the_stream() {
        for concurrent in [false, true] {
            let listener = dial_listener();
            let live = listener.local_addr().unwrap();
            let mut unavailable = live;
            unavailable.set_port(0);
            let dial = connect_host_with(
                "test.invalid",
                live.port(),
                DIAL_TEST_TIMEOUT,
                concurrent,
                None,
                |_, _, _| Ok(vec![unavailable, live]),
            )
            .unwrap();
            assert_eq!(dial.address, live);
            assert_eq!(dial.stream.peer_addr().unwrap(), live);
        }
    }

    #[test]
    fn racing_is_local_to_the_dial_and_scoped_cancellation_covers_literals() {
        let listener = dial_listener();
        let live = listener.local_addr().unwrap();
        let dead = SocketAddr::from(([127, 0, 0, 1], 0));
        let token = CancellationToken::new();
        for addresses in [[dead, live], [live, dead]] {
            let mut winner = connect_first(&addresses, DIAL_TEST_TIMEOUT, Some(&token)).unwrap();
            assert_eq!(winner.address, live);
            assert_round_trip(&mut winner.stream, &mut accept_dial(&listener));
            assert!(!token.is_cancelled());
            assert_eq!(token.pending_hooks(), 0);
        }
        token.cancel();
        let error = connect_first(&[live, live], DIAL_TEST_TIMEOUT, Some(&token)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        with_dial_cancel(&token, || {
            let error = connect(&live, DIAL_TEST_TIMEOUT).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        });
        assert_no_dial(&listener);
        let mut stream = connect(&live, DIAL_TEST_TIMEOUT).unwrap();
        assert_round_trip(&mut stream, &mut accept_dial(&listener));
    }

    #[test]
    fn threaded_fallback_keeps_the_address_of_the_successful_socket() {
        let listener = dial_listener();
        let live = listener.local_addr().unwrap();
        let dead = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut winner = threaded_connect(vec![dead, live], DIAL_TEST_TIMEOUT, None).unwrap();
        assert_eq!(winner.address, live);
        assert_round_trip(&mut winner.stream, &mut accept_dial(&listener));
    }

    #[test]
    fn racing_limits_concurrent_dials() {
        let listeners: Vec<_> = (0..MAX_CONCURRENT_DIALS + 1)
            .map(|_| dial_listener())
            .collect();
        let addresses: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let winner =
            connect_first(&addresses, DIAL_TEST_TIMEOUT, None).expect("a candidate answers");
        let peers: Vec<_> = listeners[..MAX_CONCURRENT_DIALS]
            .iter()
            .map(accept_dial)
            .collect();
        drop(winner);
        for mut peer in peers {
            assert_eq!(peer.read(&mut [0]).expect("dial closes"), 0);
        }
        assert_no_dial(&listeners[MAX_CONCURRENT_DIALS]);
    }

    #[test]
    fn racing_tries_later_addresses_and_keeps_both_families_in_the_first_pair() {
        let listener = dial_listener();
        let live = listener.local_addr().unwrap();
        let mut addresses = vec![SocketAddr::from(([127, 0, 0, 1], 0)); MAX_CONCURRENT_DIALS];
        addresses.push(live);
        let winner = connect_first(&addresses, DIAL_TEST_TIMEOUT, None).unwrap();
        assert_eq!(winner.address, live);
        assert_eq!(winner.stream.peer_addr().unwrap(), live);
        let v6 = "[::1]:443".parse().unwrap();
        addresses.push(v6);
        assert_eq!(dial_order(&addresses)[1], v6);
        addresses.reverse();
        assert_eq!(dial_order(&addresses)[..2], [v6, live]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn racing_refills_after_asynchronous_refusals_and_reports_the_socket_error() {
        // Keep all four non-listening client ports reserved throughout the race.
        let listener = dial_listener();
        let live = listener.local_addr().unwrap();
        let mut guards = Vec::with_capacity(MAX_CONCURRENT_DIALS);
        let mut candidates = Vec::with_capacity(MAX_CONCURRENT_DIALS + 1);
        for _ in 0..MAX_CONCURRENT_DIALS {
            let client = connect(&live, DIAL_TEST_TIMEOUT).unwrap();
            candidates.push(client.local_addr().unwrap());
            guards.push((client, accept_dial(&listener)));
        }
        let token = CancellationToken::new();
        let failure = connect_first(&candidates, DIAL_TEST_TIMEOUT, Some(&token)).unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::ConnectionRefused);

        candidates.push(live);
        let mut winner = connect_first(&candidates, DIAL_TEST_TIMEOUT, Some(&token)).unwrap();
        assert_eq!(winner.address, live);
        assert_round_trip(&mut winner.stream, &mut accept_dial(&listener));
        for (mut client, mut peer) in guards {
            assert_round_trip(&mut client, &mut peer);
        }
        assert_eq!(token.pending_hooks(), 0);
    }

    #[test]
    fn racing_survives_a_failed_candidate() {
        for kind in [io::ErrorKind::ConnectionRefused, io::ErrorKind::TimedOut] {
            for failure_first in [true, false] {
                let listener = dial_listener();
                let address = listener.local_addr().unwrap();
                let stream = connect_addr(&address, DIAL_TEST_TIMEOUT).unwrap();
                let mut peer = accept_dial(&listener);
                let (tx, rx) = mpsc::channel();
                let failure = Err(io::Error::new(kind, "candidate failed"));
                if failure_first {
                    tx.send(failure).unwrap();
                    tx.send(Ok(stream)).unwrap();
                } else {
                    tx.send(Ok(stream)).unwrap();
                    tx.send(failure).unwrap();
                }
                drop(tx);
                let mut winner = collect_dials(rx, 2, Instant::now(), DIAL_TEST_TIMEOUT)
                    .expect("a failed candidate must not hide a successful one");
                assert_eq!(winner.address, address);
                assert_eq!(winner.stream.peer_addr().unwrap(), address);
                assert_round_trip(&mut winner.stream, &mut peer);
            }
        }
    }

    #[test]
    fn racing_preserves_the_last_completed_error() {
        for kind in [io::ErrorKind::ConnectionRefused, io::ErrorKind::TimedOut] {
            let (tx, rx) = mpsc::channel();
            tx.send(Err(io::Error::other("first failure"))).unwrap();
            tx.send(Err(io::Error::new(kind, "last failure"))).unwrap();
            drop(tx);
            let error = collect_dials(rx, 2, Instant::now(), DIAL_TEST_TIMEOUT).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), "last failure");
        }
    }

    #[test]
    fn racing_timeout_does_not_report_an_earlier_refusal() {
        let (tx, rx) = mpsc::channel();
        tx.send(Err(io::ErrorKind::ConnectionRefused.into()))
            .unwrap();
        // Keep the sender alive to represent a second, unfinished attempt.
        let error = collect_dials(rx, 2, Instant::now(), Duration::from_millis(10)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(tx);
    }

    #[test]
    fn racing_does_not_restart_an_expired_budget() {
        let (tx, rx) = mpsc::channel();
        tx.send(Err(io::ErrorKind::ConnectionRefused.into()))
            .unwrap();
        drop(tx);
        let timeout = Duration::from_secs(1);
        let started = Instant::now().checked_sub(timeout).unwrap();
        let error = collect_dials(rx, 1, started, timeout).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn racing_reports_a_worker_that_exits_without_a_result() {
        let (tx, rx) = mpsc::channel();
        tx.send(Err(io::ErrorKind::ConnectionRefused.into()))
            .unwrap();
        drop(tx);
        let error = collect_dials(rx, 2, Instant::now(), DIAL_TEST_TIMEOUT).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.to_string().contains("worker exited without a result"));
    }

    #[test]
    fn racing_rejects_empty_candidates_and_zero_timeout() {
        assert_eq!(
            connect_first(&[], DIAL_TEST_TIMEOUT, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let listener = dial_listener();
        assert_eq!(
            connect_first(&[listener.local_addr().unwrap()], Duration::ZERO, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_no_dial(&listener);
    }

    /// The switch the engine installs from `tcp-concurrent` reaches the dial path.
    ///
    /// A process-wide flag, so this test leaves it as it found it: another test
    /// dialling a host would otherwise race the setting rather than the addresses.
    #[test]
    fn the_concurrent_switch_round_trips() {
        let original = tcp_concurrent();
        set_tcp_concurrent(true);
        assert!(tcp_concurrent());
        set_tcp_concurrent(false);
        assert!(!tcp_concurrent());
        set_tcp_concurrent(original);
    }

    #[test]
    fn connect_host_rejects_unresolvable() {
        let res = connect_host(
            "this-host-does-not-exist.invalid",
            80,
            Duration::from_secs(5),
        );
        assert!(res.is_err());
    }

    #[test]
    fn resolve_host_resolves_localhost() {
        let addrs = resolve_host("localhost", 8080, Duration::from_secs(5)).expect("localhost");
        assert!(
            !addrs.is_empty(),
            "localhost must resolve to at least one address"
        );
        assert!(addrs.iter().all(|addr| addr.port() == 8080));
    }

    #[test]
    fn udp_exchange_times_out() {
        let target: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let start = std::time::Instant::now();
        let res = udp_exchange(&target, b"ping", Duration::from_millis(200), None);
        assert!(res.is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    // -- which resolver answers, in which order ----------------------------

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip literal")
    }

    /// How many times the stub engine was consulted.
    ///
    /// A `fn` pointer cannot capture, so the stub records through a static. Only
    /// one test below reads it, and it resets before use.
    static ENGINE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn engine_answers(_host: &str, port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
        ENGINE_CALLS.fetch_add(1, Ordering::SeqCst);
        Some(Ok(["10.9.8.7", "2001:db8::7", "10.9.8.7"]
            .map(|s| SocketAddr::new(ip(s), port))
            .to_vec()))
    }

    fn engine_absent(_host: &str, _port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
        None
    }

    fn engine_must_not_be_asked(_host: &str, _port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
        panic!("a literal must never reach a resolver")
    }

    /// The engine's answer wins, both families are asked for, and the system
    /// resolver is not consulted — `node.invalid` cannot resolve, so a fallback
    /// would show up as an error instead of an answer.
    #[test]
    fn the_engine_answers_first_and_for_both_families() {
        ENGINE_CALLS.store(0, Ordering::SeqCst);
        let addresses =
            resolve_host_all_with("node.invalid", Duration::from_secs(2), engine_answers)
                .expect("the engine answered");
        assert_eq!(
            addresses,
            vec![ip("10.9.8.7"), ip("2001:db8::7")],
            "IPv4 must stay first: the caller dials in the order it is handed"
        );
        assert_eq!(
            ENGINE_CALLS.load(Ordering::SeqCst),
            1,
            "both families must come from the same engine call"
        );
    }

    #[test]
    fn large_address_sets_keep_the_first_occurrence_in_dial_order() {
        let expected: Vec<_> = (1..=32)
            .rev()
            .map(|n| IpAddr::from([192, 0, 2, n]))
            .collect();
        let repeated = expected
            .iter()
            .copied()
            .flat_map(|ip| [ip, ip])
            .chain(expected.iter().copied());
        assert_eq!(unique_addresses(repeated), expected);
    }

    #[test]
    fn a_literal_needs_no_resolver() {
        let addresses =
            resolve_host_all_with("10.1.2.3", Duration::from_secs(1), engine_must_not_be_asked)
                .expect("a literal resolves to itself");
        assert_eq!(addresses, vec![ip("10.1.2.3")]);
    }

    /// With no engine DNS configured, the system resolver is the path — which is
    /// what every caller had before the engine had a resolver at all.
    #[test]
    fn dial_and_display_dns_never_replace_a_configured_failure() {
        let empty: AddressLookup = |_, _| Some(Ok(Vec::new()));
        let failed: AddressLookup = |_, _| {
            Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "policy denied",
            )))
        };
        for engine in [empty, failed] {
            assert!(
                resolve_host_with("localhost", 443, Duration::from_secs(2), None, engine).is_err()
            );
        }
        let answer: AddressLookup = |_, port| {
            Some(Ok(vec![SocketAddr::new(
                "203.0.113.7".parse().unwrap(),
                port,
            )]))
        };
        assert_eq!(
            resolve_host_with("localhost", 443, Duration::from_secs(2), None, answer).unwrap(),
            vec!["203.0.113.7:443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn configured_dns_failures_cannot_escape_via_localhost_os_resolution() {
        let empty: AddressLookup = |_, _| Some(Ok(Vec::new()));
        let failed: AddressLookup = |_, _| Some(Err(io::Error::other("policy denied")));
        let panicked: AddressLookup = |_, _| panic!("resolver worker failed");
        for engine in [empty, failed, panicked] {
            resolve_host_all_with("localhost", Duration::from_secs(2), engine)
                .expect_err("configured DNS must not be bypassed by the OS resolver");
        }
    }

    #[test]
    fn localhost_subdomains_stay_on_loopback_without_engine_dns() {
        let host = "Preview.LocalHost.";
        for name in [host, r"Preview.\108ocalhost."] {
            let addresses =
                resolve_host_all_with(name, Duration::from_secs(5), engine_absent).unwrap();
            assert_eq!(addresses, [ip("127.0.0.1"), ip("::1")]);
        }
        let sockets =
            resolve_host_with(host, 8080, Duration::from_secs(5), None, |_, _| None).unwrap();
        assert_eq!(
            sockets,
            [
                "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
                "[::1]:8080".parse().unwrap()
            ]
        );
    }

    /// A name nothing can resolve is an error, not an empty success: the router
    /// distinguishes the two when it decides whether a rule saw an address.
    #[test]
    fn a_name_nothing_can_resolve_is_an_error() {
        assert!(
            resolve_host_all_with(
                "nothing-can-resolve-this.invalid",
                Duration::from_secs(5),
                engine_absent
            )
            .is_err()
        );
    }
}
