//! Transparent TCP relays share the same router, tracker and cancellation
//! contract. The OS adapter supplies the original destination and owner.
use crate::common::listener::Accepted;
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundManager, TargetAddr};
use crate::engine::routing::{InboundContext, Network, RouteRequest, Router};
use std::net::SocketAddr;
use std::time::Duration;

pub(crate) fn relay(
    client: Accepted,
    original: SocketAddr,
    router: &Router,
    outbounds: &OutboundManager,
    inbound: InboundContext<'_>,
    owner: Option<(u32, Option<&std::path::Path>)>,
) -> Result<()> {
    let peer = client.peer;
    let image = owner.and_then(|(_, path)| path);
    let decision = router.route(&RouteRequest {
        dst_ip: Some(original.ip()),
        dst_port: Some(original.port()),
        src_ip: Some(peer.ip()),
        src_port: Some(peer.port()),
        process_name: image.and_then(|p| p.file_name()?.to_str()),
        process_path: image.and_then(|p| p.to_str()),
        pid: owner.map(|(pid, _)| pid),
        network: Network::Tcp,
        inbound,
        ..RouteRequest::default()
    });
    let outbound_tag = decision.outbound;
    let outbound = outbounds
        .get_proxy(&outbound_tag)
        .ok_or_else(|| Error::config(format!("Outbound '{outbound_tag}' not found")))?;
    tracing::info!("Transparent TCP {peer} -> {original} via {outbound_tag}");
    if decision.reject_drop && outbound.is_reject() {
        super::forward::silent_drop(&client.stream, &client.slot);
        return Ok(());
    }
    let tracker = outbounds.connection_tracker();
    let tracked = tracker.track(TrackedConnection::new_with_ip(
        inbound.name.unwrap_or_default().to_owned(),
        outbound_tag,
        original.ip().to_string(),
        Some(original.ip().to_string()),
        original.port(),
        inbound.inbound_type.unwrap_or_default().to_owned(),
        "tcp".to_string(),
        decision
            .rule_type
            .map(|kind| format!("{kind:?}"))
            .unwrap_or_else(|| "Mode/default".into()),
        decision
            .rule_index
            .map(|index| format!("#{}", index + 1))
            .unwrap_or_default(),
    ));
    let timeout = Some(Duration::from_secs(60));
    let _ = client.stream.set_read_timeout(timeout);
    let _ = client.stream.set_write_timeout(timeout);
    crate::engine::outbound::relay_inbound(
        outbound.as_ref(),
        client,
        &TargetAddr::new_ip(original),
        tracker,
        tracked,
        None,
    )
}
