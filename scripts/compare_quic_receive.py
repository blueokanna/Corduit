#!/usr/bin/env python3
"""Record or check alternating QUIC receive queue trials against 4a4aeb9."""

import argparse
from hashlib import sha256
from pathlib import Path
import re
from statistics import median
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
BASE = '4a4aeb9c424d7961d0f752416d04a9a51fab4c9e'
BASE_HASH = '08f911f4a78457794e2907b5791b4448e93c43951786c407a32a61eaa83643e6'
DRIVER = ROOT / 'benches/relay/Code/quic_receive.rs'
QUEUE = ROOT / 'src/protocol/quic/transport/receive.rs'
CASES = {'single': (1152, 1, 65536), 'burst': (1152, 32, 2048),
         'reverse': (1152, 512, 8), 'small': (64, 64, 4096), 'tiny': (1, 512, 512)}
PAIRS = 12


def prepare(directory):
    # Keep the old queue private. Use its actual insertion, promotion and read
    # loops, with the same external read offset and failure path for both.
    raw = subprocess.check_output(['git', 'show', f'{BASE}:src/protocol/quic/transport.rs'], cwd=ROOT)
    if sha256(raw).hexdigest() != BASE_HASH:
        raise ValueError('unexpected baseline source')
    source = raw.decode('utf-8')

    def section(start, stop):
        i = source.index(start)
        return source[i:source.index(stop, i)]

    gaps = section('/// Promote out-of-order gaps', "/// Bump the peer's send credit")
    put = section('        let prefix_end = s.recv_contig', '        s.recv_notify.notify_waiters();')
    put = put.replace('return Err(QuicError::Protocol("receive buffer overflow".into()));', 'panic!();')
    get = section('            let n = buf.len().min(s.recv_prefix.len());', '            s.recv_contig +=')
    for name, text in [('gaps', gaps), ('put', '{\n' + put + '}'), ('get', '{\n' + get + 'n}')]:
        (directory / f'{name}.rs').write_bytes(text.encode())

    driver = DRIVER.read_text(encoding='utf-8')
    queue = QUEUE.read_text(encoding='utf-8')
    (directory / 'driver.rs').write_bytes(driver.encode())
    # This accessor is compiled only into the benchmark. All out-of-order
    # data must have been promoted before either capacity sample.
    accessor = '''
impl ReceiveQueue {
    pub(super) fn ready_capacity(&self) -> usize {
        assert!(self.gaps.0.is_empty());
        assert_eq!(self.is_empty(), self.ready.is_empty());
        self.ready.capacity() * size_of::<Vec<u8>>()
            + self.ready.iter().map(Vec::capacity).sum::<usize>()
    }
}
'''
    (directory / 'receive.rs').write_bytes((queue + accessor).encode())
    return [sha256(text.encode()).hexdigest() for text in (driver, queue)]


def record():
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        hashes = prepare(directory)
        exe = directory / 'receive-bench.exe'
        subprocess.run(['rustc', '--edition=2024', '-O', '-Dwarnings', 'driver.rs', '-o', exe],
                       cwd=directory, check=True)
        hashes.append(sha256(exe.read_bytes()).hexdigest())
        rows = subprocess.check_output([exe], text=True, timeout=180).splitlines()
    return [' '.join(['sha256', BASE_HASH, *hashes]), *rows]


def parse(lines):
    if len(lines) != 1 + len(CASES) * (PAIRS + 2):
        raise ValueError('incomplete trial count')
    if (not re.fullmatch(rf'sha256 {BASE_HASH}( [0-9a-f]{{64}}){{3}}', lines[0])
            or len(set(lines[0].split()[1:])) != 4):
        raise ValueError('unexpected baseline or missing digests')
    if any(not re.fullmatch(r'[a-z_]+ [a-z]+( [0-9]+){4}', line) for line in lines[1:]):
        raise ValueError('unexpected measurement fields')
    rows = iter(lines[1:])
    result = {}
    for name, (frame, count, repeats) in CASES.items():
        tag, case, *numbers = next(rows).split()
        capacity = tuple(map(int, numbers))
        if (tag != 'capacity' or case != name or capacity[1] > capacity[0] or capacity[3] > capacity[2]
                or min(capacity[0], capacity[2]) < frame * count):
            raise ValueError(f'invalid capacity for {name}')
        times = []
        for index in range(PAIRS + 1):
            tag, case, pair, size, old, new = next(rows).split()
            if (tag != 'time_ns' or case != name or int(pair) != index
                    or int(size) != frame * count * repeats or min(int(old), int(new)) <= 0):
                raise ValueError(f'invalid {name} pair {index}')
            if index:
                times.append((int(old), int(new)))
        result[name] = (capacity, times)
    return result


def report(results):
    print('case old_ms new_ms change wins old_full_B old_drained_B new_full_B new_drained_B')
    for name, (capacity, times) in results.items():
        old, new = (median(column) / 1e6 for column in zip(*times, strict=True))
        wins = sum(b < a for a, b in times)
        print(name, f'{old:.5f} {new:.5f} {new / old - 1:+.2%} {wins}/{PAIRS}', *capacity)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--record', action='store_true', help='build and run with local Git history and rustc')
    args = parser.parse_args()
    try:
        if args.record:
            if args.log.exists():
                parser.error('choose a new log path')
            lines = record()
            results = parse(lines)
            with args.log.open('x', encoding='utf-8', newline='\n') as log:
                log.write('\n'.join(lines) + '\n')
        else:
            results = parse(args.log.read_text(encoding='utf-8').splitlines())
        report(results)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
