//! Built by scripts/compare_quic_receive.py against both queue implementations.
//! Frame allocation and byte validation are timed for both. Sample retained
//! capacity separately, after closing all holes and again after draining.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::time::Instant;

mod receive;

const MAX_RECV_BUFFER: u64 = 16 * 1024 * 1024;

trait Queue: Default {
    fn put(&mut self, read: u64, offset: u64, data: Vec<u8>);
    fn get(&mut self, buf: &mut [u8]) -> usize;
    fn capacity_bytes(&self) -> usize;
}

// The recorder extracts the private queue operations from the pinned source.
#[derive(Default)]
struct StreamState {
    recv_contig: u64,
    recv_prefix: VecDeque<u8>,
    recv_gaps: BTreeMap<u64, Vec<u8>>,
}

include!("gaps.rs");

impl Queue for StreamState {
    fn put(&mut self, read: u64, offset: u64, data: Vec<u8>) {
        let s = self;
        s.recv_contig = read;
        let end = offset.saturating_add(data.len() as u64);
        include!("put.rs");
    }

    fn get(&mut self, buf: &mut [u8]) -> usize {
        let s = self;
        include!("get.rs")
    }

    fn capacity_bytes(&self) -> usize {
        assert!(self.recv_gaps.is_empty());
        self.recv_prefix.capacity()
    }
}

impl Queue for receive::ReceiveQueue {
    fn put(&mut self, read: u64, offset: u64, data: Vec<u8>) {
        let end = offset.saturating_add(data.len() as u64);
        assert!(end.saturating_sub(read) <= MAX_RECV_BUFFER && self.insert(read, offset, data));
    }

    fn get(&mut self, buf: &mut [u8]) -> usize {
        self.read(buf)
    }

    fn capacity_bytes(&self) -> usize {
        self.ready_capacity()
    }
}

struct Batch {
    input: Vec<u8>,
    frame: usize,
    reverse: bool,
}

impl Batch {
    fn fill(&self, queue: &mut impl Queue, read: u64) {
        let count = self.input.len() / self.frame;
        for i in 0..count {
            let index = if self.reverse { count - 1 - i } else { i };
            let pos = index * self.frame;
            let bytes = self.input[pos..pos + self.frame].to_vec();
            queue.put(read, read + pos as u64, black_box(bytes));
        }
    }

    #[inline(never)]
    fn run<Q: Queue>(&self, repeats: usize) -> u128 {
        let mut output = vec![0; self.input.len()];
        let mut queue = Q::default();
        let mut read = 0;
        let start = Instant::now();
        for _ in 0..repeats {
            self.fill(&mut queue, read);
            for out in output.chunks_mut(16384) {
                assert_eq!(queue.get(black_box(out)), out.len());
                read += out.len() as u64;
            }
            assert!(black_box(output.as_slice()) == self.input);
        }
        assert_eq!(queue.get(&mut output), 0);
        start.elapsed().as_nanos()
    }

    fn capacity<Q: Queue>(&self) -> (usize, usize) {
        let mut queue = Q::default();
        self.fill(&mut queue, 0);
        let loaded = queue.capacity_bytes();
        let mut output = vec![0; self.input.len()];
        for part in output.chunks_mut(16384) {
            assert_eq!(queue.get(part), part.len());
        }
        assert!(output == self.input);
        (loaded, queue.capacity_bytes())
    }
}

fn main() {
    for (name, frame, count, repeats) in [
        ("single", 1152, 1, 65536),
        ("burst", 1152, 32, 2048),
        ("reverse", 1152, 512, 8),
        ("small", 64, 64, 4096),
        ("tiny", 1, 512, 512),
    ] {
        let batch = Batch {
            input: (0..frame * count)
                .map(|i| ((i ^ (i >> 8) ^ (i >> 16)) % 251) as u8)
                .collect(),
            frame,
            reverse: name == "reverse",
        };
        let (loaded_old, empty_old) = batch.capacity::<StreamState>();
        let (loaded_new, empty_new) = batch.capacity::<receive::ReceiveQueue>();
        println!("capacity {name} {loaded_old} {empty_old} {loaded_new} {empty_new}");
        for pair in 0..=12 {
            let old = || batch.run::<StreamState>(repeats);
            let new = || batch.run::<receive::ReceiveQueue>(repeats);
            let (a, b) = if pair % 2 == 0 {
                let b = new();
                (old(), b)
            } else {
                (old(), new())
            };
            println!("time_ns {name} {pair} {} {a} {b}", frame * count * repeats);
        }
    }
}
