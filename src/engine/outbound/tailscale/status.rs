//! Format a public snapshot only on demand. Each channel has one slot.
use super::*;
use nextjson::NsonSerialize;
use std::sync::mpsc::{SyncSender, sync_channel};

pub(super) type Reply = SyncSender<MeshStatus>;

#[derive(NsonSerialize)]
pub struct MeshStatus {
    pub public_key: String,
    pub listen_v4: Option<u16>,
    pub listen_v6: Option<u16>,
    pub mapped: Vec<String>,
    pub turn_relay: Option<String>,
    pub turn_ready: bool,
    pub derp_regions: Vec<relay::RegionStatus>,
    pub peers: Vec<DeviceStatus>,
}

#[derive(NsonSerialize)]
pub struct DeviceStatus {
    pub name: String,
    pub public_key: String,
    pub addresses: Vec<String>,
    pub direct_endpoint: Option<String>,
    pub last_ice_ms_ago: Option<u64>,
    pub selected_derp: Option<i64>,
    pub session_valid: bool,
}

impl TailscaleOutbound {
    /// Read the active private driver without opening a connection. A valid
    /// session is a key lifetime indication, not a guarantee of reachability.
    pub fn mesh_status(&self) -> Result<MeshStatus> {
        let Mode::Control(control) = &self.mode else {
            return Err(Error::config("not a private mesh"));
        };
        if !matches!(control.source, MapSource::Private(_)) {
            return Err(Error::config("not a private mesh"));
        }
        let link = control
            .link
            .try_lock_for(Duration::from_millis(100))
            .and_then(|slot| slot.as_ref().filter(|link| link.reusable()).cloned())
            .ok_or_else(|| Error::network("private mesh is inactive or starting"))?;
        let (tx, rx) = sync_channel(1);
        link.query
            .as_ref()
            .ok_or_else(|| Error::config("not a private mesh"))?
            .try_send(tx)
            .map_err(|_| Error::network("mesh status busy or disconnected"))?;
        rx.recv_timeout(Duration::from_secs(1))
            .map_err(|_| Error::network("mesh status timed out or disconnected"))
    }
}

impl DataDriver {
    pub(super) fn publish_status(&self) {
        let Some(reply) = self.requests.as_ref().and_then(|rx| rx.try_recv().ok()) else {
            return;
        };
        let mut peers = Vec::with_capacity(self.peers.len());
        for (key, peer) in &self.peers {
            let derp = peer.use_derp && self.derp.available();
            peers.push(DeviceStatus {
                name: peer.info.name.clone(),
                public_key: key::format_node_public(key),
                addresses: peer
                    .info
                    .allowed_ips
                    .iter()
                    .map(|a| a.addr.to_string())
                    .collect(),
                direct_endpoint: peer
                    .direct
                    .filter(|_| !derp && self.turn.is_none())
                    .map(|a| a.to_string()),
                last_ice_ms_ago: self.discovery.as_ref().and_then(|d| d.checked_age(key)),
                selected_derp: derp.then(|| self.derp.selected(peer)),
                session_valid: peer
                    .tunnel
                    .session
                    .as_ref()
                    .is_some_and(|session| !session.is_expired()),
            });
        }
        peers.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let port = |socket: &UdpSocket| socket.local_addr().ok().map(|a| a.port());
        let _ = reply.try_send(MeshStatus {
            public_key: key::format_node_public(&self.keys.node_public),
            listen_v4: port(&self.udp),
            listen_v6: self.udp_v6.as_ref().and_then(port),
            mapped: self
                .discovery
                .as_ref()
                .map_or_else(Vec::new, |d| d.mapped_addresses()),
            turn_relay: self
                .turn
                .as_ref()
                .and_then(|t| t.relayed())
                .map(|a| a.to_string()),
            turn_ready: self.turn.as_ref().is_some_and(|t| t.ready()),
            derp_regions: self.derp.status(),
            peers,
        });
    }
}
