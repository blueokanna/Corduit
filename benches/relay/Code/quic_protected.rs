//! Injected into the transport tests of each archived revision. Precompute
//! unique protected packets so the counter covers the receive path only.
use super::*;
use courierust::courierust_quic::protection::TLS_AES_128_GCM_SHA256;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

include!("allocation_counter.rs");

#[test]
fn datagram_allocations() {
    for (name, prefix, size, suffix) in [
        ("empty", &[0x31, 0][..], 0, &[][..]),
        ("implicit", &[0x30], 1024, &[]),
        ("short", &[0x31, 63], 63, &[]),
        ("explicit", &[0x31, 0x44, 0], 1024, &[]),
        ("wide", &[0x31, 0x80, 0, 4, 0], 1024, &[]),
        ("full", &[0x31, 0x44, 0x90], 1168, &[]),
        ("trailing-ping", &[0x31, 0x44, 0], 1024, &[1]),
        ("leading-ping", &[1, 0x30], 1024, &[]),
    ] {
        let conn = prepared(false);
        let mut st = conn.lock();
        let key = PacketKey::from_secret(TLS_AES_128_GCM_SHA256, &[1; 32]).unwrap();
        let app = PnSpace::Application.index();
        st.spaces[app].key = Some(key.clone());
        let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut plaintext = prefix.to_vec();
        plaintext.extend_from_slice(&data);
        plaintext.extend_from_slice(suffix);
        let mut packets = (0..(WARMUP + RUNS) as u64)
            .map(|pn| {
                let mut wire = packet::encode_short(&st.scid, pn, 4, false).unwrap();
                let body = key.seal(pn, &wire, &plaintext).unwrap();
                wire.extend_from_slice(&body);
                key.protect_header(&mut wire, 1 + st.scid.len(), false)
                    .unwrap();
                assert!(wire.len() <= 1200);
                wire
            })
            .collect::<Vec<_>>()
            .into_iter()
            .enumerate();
        measure(name, || {
            let (n, mut wire) = packets.next().unwrap();
            st.spaces[app].ack_pending = false;
            conn.process_inbound(&mut st, &mut wire).unwrap();
            assert!(st.spaces[app].ack_pending);
            assert_eq!(st.spaces[app].largest_recv_pn, n as u64);
            let packet = conn.pop_datagram(&mut st).unwrap();
            assert_eq!(&*packet, &data);
            assert!(conn.pop_datagram(&mut st).is_none());
        });
        assert!(packets.next().is_none());
    }
}
