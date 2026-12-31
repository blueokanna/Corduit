//! WFP local TCP relay. The dynamic session is always released before either
//! listening socket. A bare loopback connection has no ALE context and closes.
use super::{CorduitError, Result, TUN_LIFECYCLE_LOCK, with_instance};
use crate::common::{listener::ConnectionListener, socket::redirect};
use crate::engine::inbound::intercept;
use crate::engine::routing::InboundContext;
use crate::netstack::wfp::AppRouteGuard;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::Path;
use std::sync::Arc;

struct Redirect {
    _policy: AppRouteGuard,
    _listeners: [ConnectionListener; 2],
}

static ACTIVE: Mutex<Option<Redirect>> = Mutex::new(None);

pub(super) fn stop() {
    ACTIVE.lock().take();
}

/// Redirect new non-loopback TCP connects from selected process instances to
/// this engine. Requires a running engine, BFE access and the signed ALE driver.
/// This capture works independently of the Wintun route manager. Pass an empty
/// slice to disarm the filters and stop the listeners before replacing the list.
pub fn set_windows_tcp_redirect(pids: &[u32]) -> Result<()> {
    let _guard = TUN_LIFECYCLE_LOCK.lock();
    if pids.is_empty() {
        stop();
        return Ok(());
    }
    if pids.len() > 256 || pids.contains(&0) || pids.contains(&std::process::id()) {
        return Err(CorduitError::Config(
            "Expected 1..=256 client PIDs distinct from the engine".into(),
        ));
    }
    let mut active = ACTIVE.lock();
    if active.is_some() {
        return Err(CorduitError::Routing(
            "Stop the previous WFP redirect first".into(),
        ));
    }
    let manager = with_instance(|engine| {
        if !engine.is_running()? {
            return Err(CorduitError::Network("Proxy service is stopped".into()));
        }
        Ok(engine.proxy_manager())
    })?;
    let mut sorted = pids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let clients: Arc<[u32]> = sorted.into();
    let listen = |ip: IpAddr| -> std::io::Result<ConnectionListener> {
        let socket = TcpListener::bind((ip, 0))?;
        let bound = socket.local_addr()?;
        let mut listener = ConnectionListener::new(socket, bound, 1024);
        let router = manager.router();
        let outbounds = manager.outbound_manager_arc();
        let clients = Arc::clone(&clients);
        listener.start_owned("corduit-wfp", move |client| {
            let Ok(connection) = redirect::query(&client.stream, &clients) else {
                return;
            };
            let pid = connection.pid;
            let original = connection.target;
            let image = router.redirect_image(pid, client.peer);
            let inbound = InboundContext {
                name: Some("windows-redirect"),
                inbound_type: Some("WFP"),
                port: Some(bound.port()),
                ..Default::default()
            };
            if let Err(error) = connection.relay(|| {
                intercept::relay(
                    client,
                    original,
                    &router,
                    &outbounds,
                    inbound,
                    Some((pid, image.as_deref().map(Path::new))),
                )
            }) {
                tracing::debug!(%error, pid, "WFP relay ended");
            }
        })?;
        Ok(listener)
    };
    let bind = |ip| {
        listen(ip).map_err(|e| CorduitError::Network(format!("Cannot bind WFP listener: {e}")))
    };
    let listeners = [
        bind(Ipv4Addr::LOCALHOST.into())?,
        bind(Ipv6Addr::LOCALHOST.into())?,
    ];
    let ports = listeners.each_ref().map(|listener| listener.addr().port());
    let policy = AppRouteGuard::redirect_tcp(&clients, ports)
        .map_err(|e| CorduitError::Routing(format!("Cannot activate WFP TCP redirect: {e}")))?;
    *active = Some(Redirect {
        _policy: policy,
        _listeners: listeners,
    });
    Ok(())
}
