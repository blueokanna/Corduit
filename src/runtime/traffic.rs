//! Process API views of the default engine's live relays and byte counters.
use super::with_instance_or;
use crate::engine::connection_tracker::{ConnectionTracker, TrackedConnection, global_tracker};
use crate::error::Result;
use crate::types::{
    ActiveConnection, ConnectionDto, ConnectionInfo, TrafficStats, TrafficStatsDto,
};

pub fn get_traffic_stats_dto() -> std::result::Result<TrafficStatsDto, String> {
    let tracker = global_tracker();
    tracker.update_speed();
    snapshot(&tracker)
}

/// Subscribers must leave the rate window used by polling clients intact.
pub(crate) fn traffic_snapshot() -> std::result::Result<TrafficStatsDto, String> {
    snapshot(&global_tracker())
}

fn snapshot(tracker: &ConnectionTracker) -> std::result::Result<TrafficStatsDto, String> {
    #[cfg(target_os = "android")]
    if let Some(processor) = super::handles::get_android_vpn_processor() {
        let vpn = processor.get_traffic_stats();
        return Ok(totals(tracker, vpn.bytes_received, vpn.bytes_sent, 0));
    }
    let uptime =
        with_instance_or(0, |engine| Ok(engine.uptime_secs())).map_err(|e| e.to_string())?;
    Ok(totals(
        tracker,
        tracker.total_upload(),
        tracker.total_download(),
        uptime,
    ))
}

fn totals(
    tracker: &ConnectionTracker,
    upload: u64,
    download: u64,
    uptime_secs: u64,
) -> TrafficStatsDto {
    TrafficStatsDto {
        upload,
        download,
        total_upload: upload,
        total_download: download,
        connection_count: tracker.active_count() as u32,
        uptime_secs,
    }
}

pub fn get_traffic_stats() -> Result<TrafficStats> {
    let tracker = global_tracker();
    tracker.update_speed();
    Ok(TrafficStats {
        upload: tracker.total_upload(),
        download: tracker.total_download(),
        upload_speed: tracker.upload_speed(),
        download_speed: tracker.download_speed(),
    })
}

pub fn get_connection_stats() -> Result<(u64, u64, u64, u64)> {
    let tracker = global_tracker();
    Ok((
        tracker.total_count(),
        tracker.total_upload(),
        tracker.total_download(),
        tracker.active_count() as u64,
    ))
}

// TUN flows use the same tracked inbounds. Counting packet mappings here
// would duplicate live connections and include half-open handshakes.
fn connections<T>(view: impl Fn(&TrackedConnection) -> T) -> Vec<T> {
    global_tracker().get_all().iter().map(|c| view(c)).collect()
}

pub fn get_connections_dto() -> std::result::Result<Vec<ConnectionDto>, String> {
    Ok(connections(ConnectionDto::from_tracked_connection))
}

pub fn get_connections() -> Result<Vec<ConnectionInfo>> {
    Ok(connections(|conn| ConnectionInfo {
        id: conn.id.clone(),
        host: conn.host.clone(),
        destination: match conn.destination_ip().as_deref() {
            Some(ip) => format!("{ip}:{}", conn.destination_port),
            None => format!("{}:{}", conn.host, conn.destination_port),
        },
        upload: conn.get_upload(),
        download: conn.get_download(),
        start_time: conn.start_timestamp,
        rule: conn.rule.clone(),
        chains: vec![conn.outbound_tag.clone()],
    }))
}

pub fn get_active_connections() -> Result<Vec<ActiveConnection>> {
    Ok(connections(|conn| ActiveConnection {
        id: conn.id.clone(),
        inbound_tag: conn.inbound_tag.clone(),
        outbound_tag: conn.outbound_tag.clone(),
        host: conn.host.clone(),
        destination_ip: conn.destination_ip(),
        destination_port: conn.destination_port,
        protocol: conn.protocol.clone(),
        network: conn.network.clone(),
        upload_bytes: conn.get_upload(),
        download_bytes: conn.get_download(),
        start_time: conn.start_timestamp,
        rule: conn.rule.clone(),
        rule_payload: conn.rule_payload.clone(),
        process_name: conn.process_name.clone(),
    }))
}

pub fn close_active_connection(connection_id: String) -> Result<bool> {
    Ok(global_tracker().close_connection(&connection_id))
}

/// Idempotent close. Use [`close_active_connection`] for the removal result.
pub fn close_connection(connection_id: String) -> Result<()> {
    close_active_connection(connection_id).map(|_| ())
}

pub fn close_connection_by_id(id: String) -> std::result::Result<(), String> {
    if global_tracker().close_connection(&id) {
        tracing::info!("Connection {} closed", id);
        Ok(())
    } else {
        Err(format!("Connection {} not found", id))
    }
}

pub fn close_all_connections() -> Result<()> {
    global_tracker().close_all();
    Ok(())
}

pub fn close_all_connections_dto() -> std::result::Result<(), String> {
    close_all_connections().map_err(|e| e.to_string())?;
    tracing::info!("All connections closed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_telemetry_reads_preserve_totals_and_the_rate_window() {
        let tracker = ConnectionTracker::new();
        tracker.add_direct_upload(15);
        tracker.add_global_upload(24);
        tracker.add_direct_download(5);
        tracker.add_global_download(60);
        let rates = (tracker.upload_speed(), tracker.download_speed());
        for _ in 0..3 {
            let dto = snapshot(&tracker).unwrap();
            assert_eq!((dto.upload, dto.total_upload), (39, 39));
            assert_eq!((dto.download, dto.total_download), (65, 65));
            assert_eq!(dto.connection_count, 0);
            assert_eq!((tracker.upload_speed(), tracker.download_speed()), rates);
        }
    }
}
