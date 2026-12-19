//! Exercise the extension's C ABI without an entitlement or a native tunnel.
#![cfg(all(feature = "std", any(target_os = "ios", target_os = "macos")))]

use corduit::ffi::vpn::*;
use corduit::ffi::{corduit_call, corduit_init, corduit_string_free};
use corduit::netstack::solidtcp::packet::{
    TcpFlags, TransportInfo, build_ipv4_udp, build_ipv6_udp, build_tcp, parse_packet,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Instant;

mod tun_peer;

fn tcp_round_trip(id: u64, upstream: &TcpListener, client: SocketAddr, target: SocketAddr) {
    let send = |seq, ack, flags, bytes: &[u8]| {
        let packet = build_tcp(
            client.ip(),
            target.ip(),
            client.port(),
            target.port(),
            seq,
            ack,
            flags,
            8192,
            bytes,
            Some(1200),
        )
        .unwrap();
        // SAFETY: The packet remains readable until submit returns.
        let result = unsafe { corduit_packet_flow_submit(id, packet.as_ptr(), packet.len()) };
        assert_eq!(result, 1);
    };
    let mut buffer = vec![0; u16::MAX as usize];
    let deadline = Instant::now() + tun_peer::TIMEOUT;
    let mut receive = || {
        loop {
            assert!(Instant::now() < deadline, "no reply from {target}");
            // SAFETY: The full output buffer is exclusively borrowed for this call.
            let n = unsafe { corduit_packet_flow_read(id, buffer.as_mut_ptr(), buffer.len(), 250) };
            assert!(n >= 0);
            if n == 0 {
                continue;
            }
            let packet = &buffer[..n as usize];
            let parsed = parse_packet(packet).unwrap();
            if parsed.dst_socket() != Some(client) {
                continue;
            }
            assert_eq!(parsed.src_socket(), Some(target));
            let TransportInfo::Tcp(tcp) = parsed.transport else {
                panic!("expected TCP")
            };
            assert!(!tcp.flags.rst && tcp.flags.ack);
            let payload = packet[packet.len() - tcp.payload_len..].to_vec();
            return (tcp, payload);
        }
    };
    send(1000, 0, TcpFlags::syn_only(), &[]);
    let (syn, _) = receive();
    assert!(syn.flags.syn && syn.ack == 1001);
    let mut ack = syn.seq.wrapping_add(1);
    send(1001, ack, TcpFlags::ack_only(), &[]);
    send(1001, ack, TcpFlags::psh_ack(), b"request");
    let mut peer = tun_peer::accept(upstream, target);
    let mut request = [0; 7];
    peer.read_exact(&mut request).unwrap();
    assert_eq!(&request, b"request");
    peer.write_all(b"response").unwrap();
    let mut response = Vec::new();
    while response.len() < 8 {
        let (tcp, data) = receive();
        assert_eq!(tcp.ack, 1008);
        assert!(!tcp.flags.fin);
        if !data.is_empty() {
            assert_eq!(tcp.seq, ack);
            response.extend_from_slice(&data);
            ack = ack.wrapping_add(data.len() as u32);
            send(1008, ack, TcpFlags::ack_only(), &[]);
        }
    }
    assert_eq!(response, b"response");
    send(1008, ack, TcpFlags::rst_ack(), &[]);
}

#[test]
fn shared_desktop_profile_uses_only_the_host_flow() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = upstream.local_addr().unwrap().port();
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
proxies:
  - {{name: upstream, type: socks5, server: 127.0.0.1, port: {peer}}}
rules:
  - DOMAIN,tunnel.test,upstream
  - DST-PORT,4443,upstream
  - MATCH,REJECT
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
        corduit::api::set_proxy_mode(2).unwrap();
        let id = corduit_packet_flow_start(3, 1400);
        assert_ne!(id, 0);
        assert_eq!(corduit::api::get_proxy_mode().unwrap(), 3);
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
        // IPv4 needs the DNS observation above. IPv6 matches only the port rule.
        for (client, target) in [
            ("198.18.0.1:40123", "192.0.2.99:443"),
            ("[fd00::1]:40124", "[2001:db8:2::9]:4443"),
        ] {
            tcp_round_trip(
                id,
                &upstream,
                client.parse().unwrap(),
                target.parse().unwrap(),
            );
        }
        assert_eq!(corduit_packet_flow_stop(id), 0);
        assert_eq!(corduit::api::get_proxy_mode().unwrap(), 2);
        assert_eq!(
            corduit_packet_flow_read(id, reply.as_mut_ptr(), reply.len(), 0),
            -1
        );
        let response = corduit_call(c"stop_proxy".as_ptr(), std::ptr::null());
        corduit_string_free(response.data);
        assert_eq!(response.code, 0);
    }
}
