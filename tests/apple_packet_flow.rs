//! Exercise the extension's C ABI without an entitlement or a native tunnel.
#![cfg(all(feature = "std", any(target_os = "ios", target_os = "macos")))]

use corduit::ffi::vpn::*;
use corduit::ffi::{corduit_call, corduit_init, corduit_string_free};
use corduit::netstack::solidtcp::packet::{build_ipv4_udp, build_ipv6_udp};
use std::net::TcpListener;

#[test]
fn shared_desktop_profile_uses_only_the_host_flow() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let profile = format!(
        r#"
socks-port: {port}
ipv6: true
tun:
  enable: true
hosts:
  tunnel.test: 192.0.2.99
rules:
  - MATCH,DIRECT
"#
    );
    corduit_init();
    // SAFETY: All borrowed buffers live through the calls and have the stated sizes.
    unsafe {
        assert_eq!(
            corduit_packet_flow_start_proxy(profile.as_ptr(), profile.len()),
            0
        );
        assert!(!corduit::api::get_tun_status().unwrap().enabled);
        assert_eq!(
            corduit_packet_flow_start_proxy(profile.as_ptr(), profile.len()),
            -1
        );
        assert!(corduit::api::is_proxy_running().unwrap());
        assert_eq!(corduit_packet_flow_start(0, 1279), 0);
        let old = corduit_packet_flow_start(0, 1400);
        assert_ne!(old, 0);
        assert_eq!(corduit_packet_flow_stop(old), 0);
        let id = corduit_packet_flow_start(0, 1400);
        assert_ne!(id, 0);
        assert_ne!(id, old);
        assert_eq!(corduit_packet_flow_stop(old), -1);
        let query = b"\x37\x91\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06tunnel\x04test\x00\x00\x01\x00\x01";
        let v4 = build_ipv4_udp(
            "198.18.0.1".parse().unwrap(),
            "198.18.0.2".parse().unwrap(),
            50001,
            53,
            query,
        );
        let v6 = build_ipv6_udp(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            50002,
            53,
            query,
        );
        let mut reply = vec![0; u16::MAX as usize];
        for packet in [v4, v6] {
            assert_eq!(
                corduit_packet_flow_submit(old, packet.as_ptr(), packet.len()),
                -1
            );
            assert_eq!(
                corduit_packet_flow_submit(id, packet.as_ptr(), packet.len()),
                1
            );
            let n = corduit_packet_flow_read(id, reply.as_mut_ptr(), reply.len(), 1000);
            assert!(n > 0);
            assert_eq!(reply[0] >> 4, packet[0] >> 4);
            assert!(reply[..n as usize].ends_with(&[192, 0, 2, 99]));
        }
        assert_eq!(corduit_packet_flow_stop(id), 0);
        let response = corduit_call(c"stop_proxy".as_ptr(), std::ptr::null());
        corduit_string_free(response.data);
        assert_eq!(response.code, 0);
    }
}
