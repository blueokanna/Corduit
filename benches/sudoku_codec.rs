//! Measure the portable codecs with caller-owned storage, without AEAD or I/O.
//! cargo bench --locked --no-default-features --features sudoku-core --bench sudoku_codec
use corduit::protocol::sudoku::{ClassicEncoder, Decoder, Layout, PackedEncoder, Table};
use std::hint::black_box;
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod allocations {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    include!("relay/Code/allocation_counter.rs");

    pub(super) fn counts() -> (usize, usize) {
        TOTAL.get()
    }
}

const RECORD: usize = 16_384 + 30;
const RECORDS: usize = 64;
const RUNS: usize = if cfg!(debug_assertions) { 1 } else { 11 };

fn run(
    layout: Layout,
    table: Option<&Table>,
    input: &[u8],
    capacity: usize,
    encode: impl Fn(&[u8], u64, &mut [u8]) -> Option<usize>,
) {
    let mut wire = vec![0; capacity * RECORDS];
    let mut output = vec![0; input.len() + 1];
    let mut sizes = [0usize; RECORDS];
    let mut encoding = [Duration::ZERO; RUNS];
    let mut decoding = [Duration::ZERO; RUNS];
    let mut expected = None;
    for round in 0..=RUNS {
        output.fill(0xff);
        let before = allocations::counts();
        let start = Instant::now();
        let mut len = 0;
        for (i, part) in black_box(input).as_chunks::<RECORD>().0.iter().enumerate() {
            let seed = 0xac59_720e_7482_24c9u64.wrapping_mul(1 + i as u64);
            sizes[i] = encode(part, seed, &mut wire[len..len + capacity]).unwrap();
            len += sizes[i];
        }
        let elapsed = start.elapsed();
        let mut decoder = Decoder::default();
        let start = Instant::now();
        // Present the entire continuous wire stream. The decoder must find
        // alignment markers without knowing the individual write lengths.
        let counts = decoder
            .decode_into(layout, table, black_box(&wire[..len]), &mut output)
            .unwrap();
        let decoded = start.elapsed();
        assert_eq!(allocations::counts(), before, "heap use in codec loop");
        assert_eq!(counts, (len, input.len()));
        assert!(!decoder.incomplete());
        assert!(input == &output[..input.len()]);
        assert_eq!(*expected.get_or_insert(sizes), sizes);
        if round > 0 {
            encoding[round - 1] = elapsed;
            decoding[round - 1] = decoded;
        }
    }
    encoding.sort_unstable();
    decoding.sort_unstable();
    let mib = input.len() as f64 / (1 << 20) as f64;
    println!(
        "wire_bytes={} max_record={} encode_MiB/s={:.1} decode_MiB/s={:.1} allocs=0",
        sizes.iter().sum::<usize>(),
        sizes.iter().max().unwrap(),
        mib / encoding[RUNS / 2].as_secs_f64(),
        mib / decoding[RUNS / 2].as_secs_f64()
    );
}

fn main() {
    let table = Table::new("fixed benchmark permutation");
    let input: Vec<_> = (0..RECORD * RECORDS)
        .map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect();
    println!(
        "records={RECORDS} record_bytes={RECORD} runs={RUNS} table_bytes={} classic_bytes={} packed_bytes={}",
        size_of::<Table>(),
        size_of::<ClassicEncoder>(),
        size_of::<PackedEncoder>()
    );
    for (name, layout) in [
        ("ascii", Layout::Ascii),
        ("entropy", Layout::Entropy),
        ("xpxvvpvv", Layout::custom("xpxvvpvv").unwrap()),
    ] {
        for percent in [0, 10] {
            let classic = ClassicEncoder::new(layout, percent, percent, 0).unwrap();
            let packed = PackedEncoder::new(layout, percent, percent, 0).unwrap();
            print!("classic {name} pad={percent} ");
            run(
                layout,
                Some(&table),
                &input,
                classic.capacity(RECORD).unwrap(),
                |data, seed, buf| classic.encode_into(&table, data, seed, buf),
            );
            print!("packed {name} pad={percent} ");
            run(
                layout,
                None,
                &input,
                packed.capacity(RECORD).unwrap(),
                |data, seed, buf| packed.encode_into(data, seed, buf),
            );
        }
    }
}
