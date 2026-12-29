//! Network diagnostics. Release the instance lock before waiting on a driver,
//! resolving a domain or running a transfer.
use super::{Args, HandlerResult, call, runtime, value};

pub(super) fn measure_speed(args: Args<'_>) -> HandlerResult {
    let path = args.string("path")?;
    let tag = args.opt_string("tag")?;
    let outbound = match (path.as_str(), tag.as_deref()) {
        ("direct", None) => None,
        ("proxy", Some(tag)) => Some(tag),
        _ => return Err("select direct without a tag or proxy with an outbound tag".into()),
    };
    call(runtime::measure_speed(
        outbound,
        &crate::common::CancellationToken::new(),
    ))
}

pub(super) fn explain_route(args: Args<'_>) -> HandlerResult {
    use crate::engine::routing::{Network, RouteRequest};
    let domain = args.opt_string("domain")?;
    let ip = args
        .opt_string("ip")?
        .map(|s| s.parse().map_err(|_| "invalid destination IP"))
        .transpose()?;
    let process = args.opt_string("process_name")?;
    let path = args.opt_string("process_path")?;
    let port = args.u16("port")?;
    let network = match args.opt_string("network")?.as_deref() {
        None | Some("tcp") => Network::Tcp,
        Some("udp") => Network::Udp,
        _ => return Err("expected tcp or udp".into()),
    };
    if port == 0
        || (domain.is_none() && ip.is_none())
        || domain
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 253 || s.contains(char::is_whitespace))
        || [&domain, &process, &path]
            .into_iter()
            .flatten()
            .any(|s| s.len() > 4096 || s.contains(char::is_control))
    {
        return Err("invalid route metadata".into());
    }
    let manager =
        runtime::with_instance(|engine| Ok(engine.proxy_manager())).map_err(|e| e.to_string())?;
    value(&manager.router().explain(
        &RouteRequest {
            domain: domain.as_deref(),
            dst_ip: ip,
            dst_port: Some(port),
            network,
            process_name: process.as_deref(),
            process_path: path.as_deref(),
            ..Default::default()
        },
        manager.outbound_manager(),
    ))
}

#[cfg(feature = "tailscale")]
pub(super) fn generate_mesh_key(args: Args<'_>) -> HandlerResult {
    use crate::protocol::tailscale::key;
    args.only(&[])?;
    let private = zeroize::Zeroizing::new(key::generate_private_key().map_err(|e| e.to_string())?);
    let public = key::public_from_private(&private);
    Ok(
        nextjson::json!({"node_key":key::format_private(&private),"public_key":key::format_node_public(&public)}),
    )
}

#[cfg(feature = "tailscale")]
pub(super) fn mesh_status(args: Args<'_>) -> HandlerResult {
    args.only(&["tag"])?;
    let tag = args.string("tag")?;
    let proxy = runtime::with_instance(|engine| {
        Ok(engine.proxy_manager().outbound_manager().get_proxy(&tag))
    })
    .map_err(|e| e.to_string())?
    .ok_or("unknown mesh outbound")?;
    call(
        proxy
            .as_tailscale()
            .ok_or("not a mesh outbound")?
            .mesh_status(),
    )
}

#[cfg(test)]
mod tests {
    use crate::rpc::dispatch;
    use nextjson::Value;
    #[test]
    fn host_network_settings_and_private_mesh_are_in_process_only() {
        for name in [
            "generate_mesh_key",
            "mesh_status",
            "enable_system_proxy",
            "disable_system_proxy",
            "is_system_proxy_enabled",
        ] {
            assert!(
                dispatch(name, &Value::Null)
                    .unwrap_err()
                    .contains("in-process")
            );
        }
    }
    #[cfg(feature = "tailscale")]
    #[test]
    fn mesh_key_pair_has_distinct_private_and_public_encodings() {
        use crate::{protocol::tailscale::key, rpc::dispatch_trusted};
        let pair = dispatch_trusted("generate_mesh_key", &Value::Null).unwrap();
        let private =
            key::parse_private_key(pair.get("node_key").unwrap().as_str().unwrap()).unwrap();
        let public =
            key::parse_public_key(pair.get("public_key").unwrap().as_str().unwrap()).unwrap();
        assert_eq!(key::public_from_private(&private), public);
    }
}
