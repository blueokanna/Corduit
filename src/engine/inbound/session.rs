//! Inbound routing context shared by stream and datagram listeners.
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::outbound::{OutboundManager, TargetAddr};
use crate::engine::routing::{
    DatagramObservation, InboundContext, Network, RouteDecision, RouteRequest, Router,
};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct Session {
    pub(super) label: &'static str,
    pub(super) tag: String,
    pub(super) port: u16,
    pub(super) user: Option<String>,
    pub(super) peer: SocketAddr,
    pub(super) router: Arc<Router>,
    pub(super) outbounds: Arc<OutboundManager>,
}

impl Session {
    pub(super) fn route(&self, target: &TargetAddr, network: Network) -> RouteDecision {
        self.route_for_delivery(target, network, false, &DatagramObservation::default())
    }

    pub(super) fn route_for_delivery(
        &self,
        target: &TargetAddr,
        network: Network,
        require_ip_reply: bool,
        protocol: &DatagramObservation,
    ) -> RouteDecision {
        let (domain, dst_ip) = match target {
            TargetAddr::Ip(addr) => (None, Some(addr.ip())),
            TargetAddr::Domain(host, _) => (Some(host.as_str()), None),
        };
        self.router.route_observed(
            &RouteRequest {
                domain,
                dst_ip,
                dst_port: Some(target.port()),
                src_ip: Some(self.peer.ip()),
                src_port: Some(self.peer.port()),
                network,
                inbound: InboundContext {
                    name: Some(&self.tag),
                    inbound_type: Some(self.label),
                    user: self.user.as_deref(),
                    port: Some(self.port),
                },
                ..Default::default()
            },
            &self.outbounds,
            require_ip_reply,
            protocol,
        )
    }

    pub(super) fn record(
        &self,
        target: &TargetAddr,
        udp: bool,
        route: Option<&RouteDecision>,
    ) -> TrackedConnection {
        let ip = match target {
            TargetAddr::Ip(addr) => Some(addr.ip().to_string()),
            TargetAddr::Domain(_, _) => None,
        };
        TrackedConnection::new_with_ip(
            self.tag.clone(),
            route.map(|d| d.outbound.clone()).unwrap_or_default(),
            target.host(),
            ip,
            target.port(),
            self.label.into(),
            if udp { "udp" } else { "tcp" }.into(),
            route
                .and_then(|d| d.rule_type)
                .map(|r| format!("{r:?}"))
                .unwrap_or_default(),
            route
                .and_then(|d| d.rule_index)
                .map(|i| format!("#{}", i + 1))
                .unwrap_or_default(),
        )
    }
}
