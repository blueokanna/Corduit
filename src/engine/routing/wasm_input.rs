//! Encode connection metadata only for the ABI requested by the predicate.
use super::{MatchContext, Network};
use std::net::IpAddr;

#[derive(nextjson::NsonSerialize)]
struct Metadata<'a> {
    version: u8,
    network: &'static str,
    mode: &'static str,
    domain: Option<&'a str>,
    dst_ip: Option<String>,
    src_ip: Option<String>,
    dst_port: Option<u16>,
    src_port: Option<u16>,
    inbound_name: Option<&'a str>,
    inbound_type: Option<&'a str>,
    inbound_user: Option<&'a str>,
    inbound_port: Option<u16>,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    rematch_name: Option<&'a str>,
    uid: Option<u32>,
    dscp: Option<u8>,
    method: Option<&'a str>,
    url: Option<&'a str>,
    user_agent: Option<&'a str>,
}

/// No packet bodies, authentication headers or implicit DNS lookups.
pub(super) fn json(ctx: &MatchContext<'_>) -> Option<String> {
    const LIMIT: usize = 64 * 1024;
    let method = ctx.http.map(|h| h.method);
    let url = ctx.http.and_then(|h| h.url);
    let user_agent = ctx.http.and_then(|h| h.user_agent);
    // Embedders can supply strings larger than a parsed HTTP head. Check the
    // combined size before encoding and the wire size after JSON escaping.
    [
        ctx.domain,
        ctx.process_name,
        ctx.process_path,
        ctx.rematch_name,
        ctx.inbound.name,
        ctx.inbound.user,
        ctx.inbound.inbound_type,
        method,
        url,
        user_agent,
    ]
    .into_iter()
    .flatten()
    .try_fold(LIMIT, |left, value| left.checked_sub(value.len()))?;
    let doc = Metadata {
        version: 1,
        network: if ctx.network == Network::Tcp {
            "tcp"
        } else {
            "udp"
        },
        mode: ctx.mode.as_str(),
        domain: ctx.domain,
        dst_ip: ctx.dst_ip.map(|ip| ip.to_string()),
        src_ip: ctx.src_ip.map(|ip| ip.to_string()),
        dst_port: ctx.dst_port,
        src_port: ctx.src_port,
        inbound_name: ctx.inbound.name,
        inbound_type: ctx.inbound.inbound_type,
        inbound_user: ctx.inbound.user,
        inbound_port: ctx.inbound.port,
        process_name: ctx.process_name,
        process_path: ctx.process_path,
        rematch_name: ctx.rematch_name,
        uid: ctx.uid,
        dscp: ctx.dscp,
        method,
        url,
        user_agent,
    };
    nextjson::to_string(&doc)
        .ok()
        .filter(|text| text.len() <= LIMIT)
}

pub(super) fn parameters(context: &MatchContext<'_>) -> [u32; 14] {
    let mut args = [0; 14];
    args[0] = match context.network {
        Network::Tcp => 6,
        Network::Udp => 17,
    };
    args[1] = context.dst_port.unwrap_or_default().into();
    args[2] = context.src_port.unwrap_or_default().into();
    args[3] = context.inbound.port.unwrap_or_default().into();
    for (i, addr) in [context.dst_ip, context.src_ip].into_iter().enumerate() {
        let base = 6 + 4 * i;
        match addr {
            None => (),
            Some(IpAddr::V4(ip)) => {
                args[4 + i] = 4;
                args[base] = u32::from(ip);
            }
            Some(IpAddr::V6(ip)) => {
                args[4 + i] = 6;
                for (j, word) in ip.octets().as_chunks::<4>().0.iter().enumerate() {
                    args[base + j] = u32::from_be_bytes(*word);
                }
            }
        }
    }
    args
}

#[test]
fn ipv4_ipv6_and_absent_metadata_have_distinct_inputs() {
    use crate::engine::config::Mode;
    let ctx = MatchContext {
        mode: Mode::Rule,
        domain: None,
        domain_is_hint: false,
        observed: None,
        dst_ip: Some("2001:db8::1".parse().unwrap()),
        resolved: None,
        uid: None,
        pid: None,
        dscp: None,
        rematch_name: None,
        dst_port: Some(53),
        src_port: Some(50984),
        src_ip: Some("192.0.2.1".parse().unwrap()),
        network: Network::Udp,
        process_name: None,
        process_path: None,
        inbound: Default::default(),
        http: None,
        observed_url: None,
        protocol: None,
    };
    assert_eq!(
        parameters(&ctx),
        [
            17, 53, 50984, 0, 6, 4, 0x20010db8, 0, 0, 1, 0xc0000201, 0, 0, 0
        ]
    );
    let doc: nextjson::Value = nextjson::from_str(&json(&ctx).unwrap()).unwrap();
    assert_eq!(doc["dst_ip"].as_str(), Some("2001:db8::1"));
    assert_eq!(doc["network"].as_str(), Some("udp"));
    assert!(doc["uid"].is_null());
    let present = MatchContext {
        uid: Some(0),
        dscp: Some(0),
        process_name: Some("test\"\nπ"),
        ..ctx
    };
    let doc: nextjson::Value = nextjson::from_str(&json(&present).unwrap()).unwrap();
    assert_eq!(doc["uid"].as_u64(), Some(0));
    assert_eq!(doc["dscp"].as_u64(), Some(0));
    assert_eq!(doc["process_name"].as_str(), present.process_name);
}
