//! Measure address formatting and one complete UDP message in each relay.
use crate::engine::outbound::{TargetAddr, hysteria, hysteria2};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

include!("allocation_counter.rs");

#[test]
fn datagram_allocations() {
    let payload = [0xab; 800];
    for (label, target) in [
        ("ipv4", TargetAddr::Ip("127.0.0.1:53".parse().unwrap())),
        ("ipv6", TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap())),
        ("name", TargetAddr::Domain("example.com".into(), 443)),
        ("long", TargetAddr::Domain("a".repeat(255), 65535)),
    ] {
        // Independent wire layouts for association 42, no fragmentation.
        let host = target.host();
        let mut v1 = vec![0, 0, 0, 42, 0, host.len() as u8];
        v1.extend_from_slice(host.as_bytes());
        v1.extend_from_slice(&target.port().to_be_bytes());
        v1.extend_from_slice(&[0, 0, 0, 1, 3, 32]);
        v1.extend_from_slice(&payload);
        measure(&format!("h1-{label}"), || {
            let mut emitted = 0;
            hysteria::udp::encode(42, black_box(&target), black_box(&payload), 1, |frame| {
                assert_eq!(frame, v1);
                emitted += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(emitted, 1);
        });

        let address = target.to_string();
        let mut v2 = vec![0, 0, 0, 42, 0, 0, 0, 1];
        if address.len() < 64 {
            v2.push(address.len() as u8);
        } else {
            v2.extend_from_slice(&(0x4000 | address.len() as u16).to_be_bytes());
        }
        v2.extend_from_slice(address.as_bytes());
        v2.extend_from_slice(&payload);
        measure(&format!("h2-{label}"), || {
            let target = black_box(&target);
            let data = black_box(&payload);
            let frame = revision!(
                {
                    let addr = hysteria2::encode_address(target);
                    hysteria2::write_udp_message(42, 0, 0, 1, &addr, data)
                },
                {
                    let mut buf = [0; hysteria2::UDP_ADDRESS];
                    let addr =
                        crate::engine::outbound::quic_relay::format_address(&mut buf, target)
                            .unwrap();
                    hysteria2::write_udp_message(42, 0, 0, 1, addr, data)
                }
            );
            assert_eq!(frame, v2);
        });
    }
}
