//! Name resolution and address selection for a single dial.

use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// DNS policy is selected before dialing. A remote target carried as a name
/// in a proxy handshake never enters any of these local resolvers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DnsRole {
    #[default]
    General,
    Direct,
    ProxyServer,
}

/// A configured resolver is authoritative, including failures and empty answers.
pub trait HostResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;

    fn resolve_for(&self, _role: DnsRole, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.resolve(host, port)
    }

    /// Explicit, local IP overrides for a destination carried through a proxy.
    /// This lookup must never perform I/O or return cached network answers.
    fn proxy_addresses(&self, _host: &str) -> Option<&[IpAddr]> {
        None
    }
}

/// One coherent snapshot, captured before a lookup can leave the calling thread.
#[derive(Clone, Default)]
pub(crate) struct DialSettings {
    pub resolver: Option<Arc<dyn HostResolver>>,
    pub tcp_concurrent: bool,
}

#[derive(Clone)]
enum DialSource {
    Fixed(Option<DialSettings>),
    Live(Arc<dyn Fn() -> Option<DialSettings> + Send + Sync>),
    Process,
}

/// A resolver and address racing policy shared by a set of outbound connections.
#[derive(Clone)]
pub struct DialContext(DialSource, DnsRole);

type ResolverSource = fn() -> Option<Arc<dyn HostResolver>>;
type PhysicalLookup = fn(&str) -> io::Result<Vec<IpAddr>>;

static DEFAULT_RESOLVER: OnceLock<ResolverSource> = OnceLock::new();
static DEFAULT_CONCURRENT: AtomicBool = AtomicBool::new(false);
static PHYSICAL_DNS: OnceLock<fn() -> Option<PhysicalLookup>> = OnceLock::new();

pub(crate) fn register_default_resolver(source: ResolverSource) {
    DEFAULT_RESOLVER.get_or_init(|| source);
}

pub(crate) fn register_physical_dns(source: fn() -> Option<PhysicalLookup>) {
    PHYSICAL_DNS.get_or_init(|| source);
}

pub(super) fn physical_dns() -> Option<PhysicalLookup> {
    PHYSICAL_DNS.get().and_then(|source| source())
}

/// Change the address selection policy for the process API only.
pub fn set_tcp_concurrent(enabled: bool) {
    DEFAULT_CONCURRENT.store(enabled, Ordering::Relaxed);
}

/// The address selection policy in the current synchronous call.
pub fn tcp_concurrent() -> bool {
    SCOPED.with_borrow(|current| {
        current.as_ref().map_or_else(
            || DEFAULT_CONCURRENT.load(Ordering::Relaxed),
            DialContext::tcp_concurrent,
        )
    })
}

thread_local! {
    #[cfg_attr(target_os = "android", expect(clippy::missing_const_for_thread_local,
        reason = "Android's std expands const thread locals through a generated initializer function"))]
    static SCOPED: RefCell<Option<DialContext>> = const { RefCell::new(None) };
}

impl DialContext {
    pub fn new(resolver: Option<Arc<dyn HostResolver>>, tcp_concurrent: bool) -> Self {
        Self(
            DialSource::Fixed(Some(DialSettings {
                resolver,
                tcp_concurrent,
            })),
            DnsRole::General,
        )
    }

    pub(crate) fn live(source: impl Fn() -> Option<DialSettings> + Send + Sync + 'static) -> Self {
        Self(DialSource::Live(Arc::new(source)), DnsRole::General)
    }

    /// Select the purpose of local DNS lookups, retaining the live owner.
    pub fn for_role(mut self, role: DnsRole) -> Self {
        self.1 = role;
        self
    }

    // None is a stopped owner. An active owner may still use the system resolver.
    fn settings(&self) -> Option<DialSettings> {
        match &self.0 {
            DialSource::Fixed(settings) => settings.clone(),
            DialSource::Live(source) => source(),
            DialSource::Process => Some(DialSettings {
                resolver: DEFAULT_RESOLVER.get().and_then(|source| source()),
                tcp_concurrent: DEFAULT_CONCURRENT.load(Ordering::Relaxed),
            }),
        }
    }

    fn active_settings(&self) -> io::Result<DialSettings> {
        self.settings()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "dial context stopped"))
    }

    pub(crate) fn ensure_active(&self) -> io::Result<()> {
        self.active_settings().map(drop)
    }

    pub(crate) fn with_proxy_addresses<T>(
        &self,
        host: &str,
        select: impl FnOnce(&[IpAddr]) -> T,
    ) -> Option<T> {
        let resolver = self.settings()?.resolver?;
        resolver
            .proxy_addresses(host)
            .filter(|ips| !ips.is_empty())
            .map(select)
    }

    pub(crate) fn snapshot(&self) -> Self {
        Self(DialSource::Fixed(self.settings()), self.1)
    }

    /// Keep a caller's admission permit alive inside a blocking lookup. A timed
    /// out caller must not free capacity while its resolver is still working.
    pub(crate) fn with_lookup_guard(&self, guard: Arc<()>) -> io::Result<Self> {
        struct Guarded {
            resolver: Option<Arc<dyn HostResolver>>,
            role: DnsRole,
            _guard: Arc<()>,
        }
        impl HostResolver for Guarded {
            fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
                match &self.resolver {
                    Some(resolver) => resolver.resolve_for(self.role, host, port),
                    None => super::resolve_system(host, port),
                }
            }
        }
        let settings = self.active_settings()?;
        let resolver = Guarded {
            resolver: settings.resolver,
            role: self.1,
            _guard: guard,
        };
        Ok(Self::new(Some(Arc::new(resolver)), settings.tcp_concurrent))
    }

    pub fn tcp_concurrent(&self) -> bool {
        self.settings().is_some_and(|s| s.tcp_concurrent)
    }

    pub(crate) fn needs_socket_transport(&self) -> bool {
        self.settings().is_none_or(|s| s.resolver.is_some()) || physical_dns().is_some()
    }

    pub(crate) fn process_default() -> Self {
        Self(DialSource::Process, DnsRole::General)
    }

    pub(crate) fn current() -> Self {
        SCOPED
            .with_borrow(Clone::clone)
            .unwrap_or_else(Self::process_default)
    }

    /// Adapt synchronous protocol implementations that use the free socket functions.
    /// A worker must capture the context before dispatch and enter its own scope.
    pub(crate) fn scope<R>(&self, work: impl FnOnce() -> R) -> R {
        self.snapshot().run_scoped(work)
    }

    /// Check the owner even when a cached transport bypasses the socket factory.
    pub(crate) fn try_scope<T, E: From<io::Error>>(
        &self,
        work: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        Self(DialSource::Fixed(Some(self.active_settings()?)), self.1).run_scoped(work)
    }

    fn run_scoped<R>(self, work: impl FnOnce() -> R) -> R {
        struct Restore(Option<DialContext>);
        impl Drop for Restore {
            fn drop(&mut self) {
                SCOPED.replace(self.0.take());
            }
        }
        let _restore = Restore(SCOPED.replace(Some(self)));
        work()
    }

    pub fn resolve_host(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<Vec<SocketAddr>> {
        let cancel = super::DIAL_CANCEL.with_borrow(Clone::clone);
        self.resolve_host_with_cancel(host, port, timeout, cancel.as_ref())
    }

    pub(crate) fn resolve_host_with_cancel(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        cancel: Option<&crate::common::CancellationToken>,
    ) -> io::Result<Vec<SocketAddr>> {
        let resolver = self.active_settings()?.resolver;
        let role = self.1;
        super::resolve_host_with(host, port, timeout, cancel, move |name, port| {
            resolver.map(|resolver| resolver.resolve_for(role, name, port))
        })
    }

    pub fn resolve_host_all(&self, host: &str, timeout: Duration) -> io::Result<Vec<IpAddr>> {
        let resolver = self.active_settings()?.resolver;
        let role = self.1;
        super::resolve_host_all_with(host, timeout, move |name, port| {
            resolver.map(|resolver| resolver.resolve_for(role, name, port))
        })
    }

    pub fn connect_host(&self, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
        self.connect_host_addr(host, port, timeout)
            .map(|dial| dial.stream)
    }

    pub(crate) fn connect_host_addr(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<super::ConnectedTcp> {
        let cancel = super::DIAL_CANCEL.with_borrow(Clone::clone);
        self.connect_host_with_cancel(host, port, timeout, cancel.as_ref())
    }

    pub(crate) fn connect_host_with_cancel(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        cancel: Option<&crate::common::CancellationToken>,
    ) -> io::Result<super::ConnectedTcp> {
        let settings = self.active_settings()?;
        let role = self.1;
        super::connect_host_with(
            host,
            port,
            timeout,
            settings.tcp_concurrent,
            cancel,
            |name, port, budget| {
                super::resolve_host_with(name, port, budget, cancel, move |name, port| {
                    settings
                        .resolver
                        .map(|resolver| resolver.resolve_for(role, name, port))
                })
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    struct Loopback;
    impl HostResolver for Loopback {
        fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            assert_eq!(host, "private.invalid");
            Ok(vec![(Ipv4Addr::LOCALHOST, port).into()])
        }
    }

    struct Denied;
    impl HostResolver for Denied {
        fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    #[test]
    fn injected_resolver_controls_real_dials_and_errors_never_fall_back() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(3);
        let dial = DialContext::new(Some(Arc::new(Loopback)), false);
        let stream = dial
            .connect_host("private.invalid", addr.port(), timeout)
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
        let denied = DialContext::new(Some(Arc::new(Denied)), true);
        let error = denied
            .connect_host("localhost", addr.port(), timeout)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn unwinding_a_nested_scope_restores_the_previous_dial_policy() {
        let outer = DialContext::new(Some(Arc::new(Loopback)), true);
        outer.scope(|| {
            let result = std::panic::catch_unwind(|| {
                DialContext::new(Some(Arc::new(Denied)), false).scope(|| {
                    assert!(!tcp_concurrent());
                    panic!("abort inner operation");
                })
            });
            assert!(result.is_err());
            assert!(tcp_concurrent());
            let ips =
                super::super::resolve_host_all("private.invalid", Duration::from_secs(3)).unwrap();
            assert_eq!(ips, [Ipv4Addr::LOCALHOST]);
        });
        assert!(SCOPED.with_borrow(Option::is_none));
    }
}
