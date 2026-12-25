//! Compiled as a private test module in each archived relay by
//! scripts/compare_quic_datagrams.py. The revision! macro selects the API.
use super::*;
use crate::engine::outbound::{hysteria, hysteria2, tuic};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

const WARMUP: usize = 32;
const RUNS: usize = 4096;

thread_local! {
    static TOTAL: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

fn record(size: usize) {
    // No allocation or unwinding inside GlobalAlloc, including during TLS teardown.
    let _ = TOTAL.try_with(|total| {
        let (calls, bytes) = total.get();
        total.set((calls.wrapping_add(1), bytes.wrapping_add(size)));
    });
}

#[global_allocator]
static HEAP: Counter = Counter;
struct Counter;

// SAFETY: System receives every pointer, layout and size unchanged. The counter
// never reads the allocation and never changes the result of an operation.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn measure(name: &str, mut operation: impl FnMut()) {
    for _ in 0..WARMUP {
        operation();
    }
    TOTAL.set((0, 0));
    for _ in 0..RUNS {
        operation();
    }
    let (calls, bytes) = TOTAL.get();
    println!("MEASURE {name} {RUNS} {calls} {bytes}");
}

// Fixed IPv4 source 127.0.0.1:53, association 42 and packet 1. Build the
// wire input independently so the encoder cannot validate its own output.
fn frame(protocol: &str, index: u8, count: u8, data: &[u8]) -> Vec<u8> {
    let [hi, lo] = u16::try_from(data.len()).unwrap().to_be_bytes();
    let mut wire = match protocol {
        "v4" => vec![4, 2, 0, 0, 0, 42, hi, lo, 1, 127, 0, 0, 1, 0, 53],
        "v5" => {
            let mut header = vec![5, 2, 0, 42, 0, 1, count, index, hi, lo];
            if index == 0 {
                header.extend_from_slice(&[1, 127, 0, 0, 1, 0, 53]);
            } else {
                header.push(0xff);
            }
            header
        }
        "h1" => {
            let mut header = vec![0, 0, 0, 42, 0, 9];
            header.extend_from_slice(b"127.0.0.1");
            header.extend_from_slice(&[0, 53, 0, 1, index, count, hi, lo]);
            header
        }
        "h2" => {
            let mut header = vec![0, 0, 0, 42, 0, 1, index, count, 12];
            header.extend_from_slice(b"127.0.0.1:53");
            header
        }
        _ => unreachable!(),
    };
    wire.extend_from_slice(data);
    wire
}

fn encode_v5(target: &TargetAddr, bytes: &[u8]) -> Vec<u8> {
    revision!(
        {
            let address = tuic::encode_address_bytes(target).unwrap();
            tuic::build_udp_message(42, 1, 1, 0, &address, bytes).unwrap()
        },
        {
            let mut storage = [0; tuic::MAX_ADDRESS];
            let address = tuic::encode_address_bytes(target, &mut storage).unwrap();
            tuic::build_udp_message(42, 1, 1, 0, address, bytes).unwrap()
        }
    )
}

fn trial(protocol: &str, size: usize) {
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    let bytes: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
    let frames = if size == 1024 {
        vec![frame(protocol, 0, 1, &bytes)]
    } else {
        [2, 0, 1]
            .into_iter()
            .map(|i| frame(protocol, i as u8, 3, &bytes[i * 800..i * 800 + 800]))
            .collect()
    };
    if protocol == "v5" && size == 1024 {
        measure("encode-v5-1024", || {
            let output = encode_v5(black_box(&target), black_box(&bytes));
            assert_eq!(black_box(&output), &frames[0]);
        });
    }
    let replies = Arc::new(AtomicUsize::new(0));
    let checked = replies.clone();
    let expected = target.clone();
    let sink = UdpReplySink::new(move |from, payload| {
        assert_eq!(*from, expected);
        assert_eq!(payload, bytes);
        checked.fetch_add(1, Ordering::Relaxed);
    });
    let mut table = Table::default();
    table.entries.insert(
        42,
        Association {
            target,
            recipient: Recipient::Many(Arc::as_ptr(&sink) as usize, SessionSink::new(&sink)),
            control: None,
            last: Instant::now(),
            closed: false,
        },
    );
    measure(&format!("dispatch-{protocol}-{size}"), || {
        for (index, input) in black_box(&frames).iter().enumerate() {
            let packet = match protocol {
                "v4" => tuic::udp::decode_v4(input).unwrap(),
                "v5" => tuic::parse_udp_packet(input).unwrap(),
                "h1" => hysteria::udp::decode(input).unwrap(),
                "h2" => revision!(
                    {
                        let (assoc_id, packet_id, frag_id, frag_total, source, payload) =
                            hysteria2::parse_udp_message(input).unwrap();
                        Packet {
                            assoc_id,
                            packet_id,
                            frag_id,
                            frag_total,
                            target: Some(source),
                            payload,
                        }
                    },
                    hysteria2::parse_udp_message(input).unwrap()
                ),
                _ => unreachable!(),
            };
            let delivery = table.receive(packet);
            assert_eq!(delivery.is_some(), index + 1 == frames.len());
            if let Some((callback, source, payload)) = delivery {
                revision!(
                    callback.deliver(&source, &payload),
                    assert!(callback.deliver_shared(&source, &payload))
                );
            }
        }
    });
    assert_eq!(replies.load(Ordering::Relaxed), WARMUP + RUNS);
}

#[test]
fn datagram_allocations() {
    for protocol in ["v4", "v5", "h1", "h2"] {
        trial(protocol, 1024);
        if protocol != "v4" {
            trial(protocol, 2400);
        }
    }
}
