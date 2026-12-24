//! Encode connection metadata for the fixed WASM predicate ABI.
use super::{MatchContext, Network};
use std::net::IpAddr;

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
        dst_ip: Some("2001:db8::1".parse().unwrap()),
        resolved: None,
        uid: None,
        dscp: None,
        rematch_name: None,
        dst_port: Some(53),
        src_port: Some(50984),
        src_ip: Some("192.0.2.1".parse().unwrap()),
        network: Network::Udp,
        process_name: None,
        process_path: None,
        inbound: Default::default(),
    };
    assert_eq!(
        parameters(&ctx),
        [
            17, 53, 50984, 0, 6, 4, 0x20010db8, 0, 0, 1, 0xc0000201, 0, 0, 0
        ]
    );
}
