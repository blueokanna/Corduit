//! Compiled under naive::input by scripts/measure_naive.py. The memory cases
//! exercise H2Tunnel::read, including window updates, with a fixed read limit.
use super::super::{H2Tunnel, tests};
use super::{MAX_FRAME_SIZE, frame};
use crate::common::stream::SyncStream;
use crate::engine::outbound::{TargetAddr, test_peer};
use crate::protocol::naive::{Padding, RECORDS};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod allocations {
    use super::*;
    include!("allocation_counter.rs");

    pub(super) fn reset() {
        TOTAL.set((0, 0));
    }
    pub(super) fn counts() -> (usize, usize) {
        TOTAL.get()
    }
}

thread_local! {
    static READS: Cell<usize> = const { Cell::new(0) };
}

struct Source {
    wire: Arc<[u8]>,
    offset: usize,
    chunk: usize,
}

impl Read for Source {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let n = dst.len().min(self.chunk).min(self.wire.len() - self.offset);
        dst[..n].copy_from_slice(&self.wire[self.offset..self.offset + n]);
        self.offset += n;
        READS.set(READS.get() + 1);
        Ok(n)
    }
}

impl Write for Source {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        assert_eq!(src.len(), 26);
        assert_eq!(src[3], frame::kind::WINDOW_UPDATE);
        assert_eq!(src[16], frame::kind::WINDOW_UPDATE);
        Ok(src.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for Source {
    fn shutdown(&self, _: Shutdown) -> io::Result<()> {
        Ok(())
    }
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8) ^ (i >> 17)) as u8).collect()
}

// Construct the wire independently of the production encoder. For a large
// transfer each of the first eight records crosses multiple HTTP/2 frames.
fn wire(data: &[u8], size: usize, padded: bool) -> Arc<[u8]> {
    let mut body = Vec::new();
    let mut rest = data;
    if padded {
        for pad in [0u8, 1, 255, 17, 4, 90, 9, 127] {
            if rest.is_empty() {
                break;
            }
            let n = rest.len().min(65535);
            let pad = if n < 65535 { 255 } else { pad };
            body.extend_from_slice(&(n as u16).to_be_bytes());
            body.push(pad);
            body.extend_from_slice(&rest[..n]);
            body.resize(body.len() + pad as usize, 0xee);
            rest = &rest[n..];
        }
    }
    body.extend_from_slice(rest);
    let mut wire = Vec::new();
    let mut frames = body.chunks(size);
    while let Some(part) = frames.next() {
        let mut flags = if frames.len() == 0 {
            frame::flag::END_STREAM
        } else {
            0
        };
        let len = part.len() + if padded { 4 } else { 0 };
        assert!(len <= MAX_FRAME_SIZE);
        if padded {
            flags |= frame::flag::PADDED;
        }
        wire.extend_from_slice(&[0, (len >> 8) as u8, len as u8, 0, flags, 0, 0, 0, 1]);
        if padded {
            wire.push(3);
        }
        wire.extend_from_slice(part);
        if padded {
            wire.extend_from_slice(&[0; 3]);
        }
    }
    wire.into()
}

fn memory(name: &str, len: usize, size: usize, chunk: usize, room: usize, padded: bool) {
    let data = payload(len);
    let wire = wire(&data, size, padded);
    let mut output = vec![0; data.len()];
    let mut times = Vec::new();
    let mut stats = None;
    for round in 0..10 {
        let source = Source {
            wire: wire.clone(),
            offset: 0,
            chunk,
        };
        let mut tunnel = H2Tunnel::bare(Box::new(source));
        tunnel.status = Some(200);
        tunnel.padding = Padding::negotiate(None, padded, [0; RECORDS]).unwrap();
        output.fill(0xaa);
        READS.set(0);
        allocations::reset();
        let mut offset = 0;
        let start = Instant::now();
        while offset < output.len() {
            let end = (offset + room).min(output.len());
            let n = tunnel.read(&mut output[offset..end]).unwrap();
            assert_ne!(n, 0);
            offset += n;
        }
        assert_eq!(tunnel.read(&mut [0]).unwrap(), 0);
        let elapsed = start.elapsed();
        let (calls, bytes) = allocations::counts();
        let sample = (
            calls,
            bytes,
            READS.get(),
            tunnel.incoming.bytes.capacity(),
            tunnel.ready.capacity(),
        );
        assert_eq!(*stats.get_or_insert(sample), sample);
        assert!(data == output);
        if round > 0 {
            times.push(elapsed);
        }
    }
    times.sort_unstable();
    let (calls, bytes, reads, input, queue) = stats.unwrap();
    assert_eq!(queue, 0, "{name} allocated a decoded data queue");
    let median = times[4];
    println!(
        "memory {name} bytes={len} frame={size} chunk={chunk} dst={room} allocs={calls} requested={bytes} reads={reads} input={input} queue={queue} median_us={} MiB/s={:.1}",
        median.as_micros(),
        len as f64 / (1 << 20) as f64 / median.as_secs_f64()
    );
}

fn loopback(quic: bool) {
    const WAIT: Duration = Duration::from_secs(20);
    let dir = tempfile::tempdir().unwrap();
    let (_peer, echo, addr) = tests::reference_peer(dir.path(), quic);
    let _diagnostics = test_peer::Diagnostics(dir.path());
    let client = tests::reference_client(addr, quic, true, tests::EC_PIN);
    let target = TargetAddr::Ip(([192, 0, 2, 7], echo.local_addr().unwrap().port()).into());
    let mut tunnel = client.open_tunnel(&target, WAIT).unwrap();
    tunnel.set_read_timeout(Some(WAIT)).unwrap();
    tunnel.set_write_timeout(Some(WAIT)).unwrap();
    let mut origin = test_peer::accept(&echo, WAIT);
    origin.set_nodelay(true).unwrap();
    let mut latencies = Vec::new();
    for i in 0..144 {
        let ping = [i as u8; 64];
        let mut reply = [0; 64];
        let start = Instant::now();
        tunnel.write_all(&ping).unwrap();
        origin.read_exact(&mut reply).unwrap();
        origin.write_all(&reply).unwrap();
        let mut received = [0; 64];
        tunnel.read_exact(&mut received).unwrap();
        let time = start.elapsed();
        assert_eq!(received, ping);
        if i >= 16 {
            latencies.push(time);
        }
    }
    latencies.sort_unstable();
    let data = payload(8 << 20);
    let mut output = vec![0; data.len()];
    let mut times = Vec::new();
    std::thread::scope(|scope| {
        let (trigger, next) = std::sync::mpsc::sync_channel(0);
        let data = &data;
        let writer = scope.spawn(move || {
            for () in next {
                origin.write_all(data).unwrap();
            }
        });
        for i in 0..6 {
            output.fill(0xaa);
            let start = Instant::now();
            trigger.send(()).unwrap();
            for block in output.chunks_mut(MAX_FRAME_SIZE) {
                tunnel.read_exact(block).unwrap();
            }
            let time = start.elapsed();
            assert!(&output == data);
            if i > 0 {
                times.push(time);
            }
        }
        drop(trigger);
        writer.join().unwrap();
    });
    times.sort_unstable();
    println!(
        "loopback h{} rtt_p50_us={} rtt_p95_us={} download_MiB/s={:.1}",
        if quic { 3 } else { 2 },
        latencies[63].as_micros(),
        latencies[121].as_micros(),
        8.0 / times[2].as_secs_f64()
    );
}

#[test]
fn receive() {
    println!();
    memory("tiny", 8 << 20, 8, 17, 16, false);
    memory("coalesced", 8 << 20, 128, 16384, 16384, false);
    memory("full", 8 << 20, 16384, 16384, 16384, false);
    memory("fragmented", 8 << 20, 16384, 1200, 16384, false);
    memory("short", 8 << 20, 16384, 1200, 257, false);
    memory("padded", 8 << 20, 16380, 1200, 257, true);
    // FIN while still using Naive padding, with one-byte application reads.
    memory("padded-fin", 1024, 16380, 1200, 1, true);
    if std::env::var_os("CORDUIT_MEASURE_LOOPBACK").is_some() {
        loopback(false);
        loopback(true);
    }
}
