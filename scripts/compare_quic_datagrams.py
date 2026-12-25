#!/usr/bin/env python3
"""Measure allocations in the TUIC and Hysteria relays from two pinned Git archives."""

import argparse
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / 'benches/relay/quic_datagrams.rs'
BASE = 'b5ea29b2abb4e15a45718b5aac882cc7d3284091'
CANDIDATE = '82101409246ade9384c457ea15994cf3dfcbd2e0'
TEST = 'engine::outbound::quic_relay::associations::allocations::datagram_allocations'
CASES = ('dispatch-v4-1024', 'encode-v5-1024', 'dispatch-v5-1024', 'dispatch-v5-2400',
         'dispatch-h1-1024', 'dispatch-h1-2400', 'dispatch-h2-1024', 'dispatch-h2-2400')


def driver_hash():
    return sha256(DRIVER.read_text(encoding='utf-8').encode()).hexdigest()


def prepare(directory, rev):
    archive = subprocess.check_output(['git', 'archive', '--format=zip', rev], cwd=ROOT)
    with ZipFile(BytesIO(archive)) as tree:
        tree.extractall(directory)
    # Only the private test copy exposes the original parsers and encoder.
    outbound = directory / 'src/engine/outbound'
    declarations = {
        'tuic.rs': ['mod udp;', 'fn encode_address_bytes', 'fn parse_udp_packet', 'fn build_udp_message'],
        'tuic/udp.rs': ['fn decode_v4('],
        'hysteria.rs': ['mod udp;'],
        'hysteria/udp.rs': ['fn decode('],
        'hysteria2.rs': ['fn parse_udp_message('],
    }
    if rev == CANDIDATE:
        declarations['tuic.rs'].append('const MAX_ADDRESS:')
    for name, items in declarations.items():
        path = outbound / name
        source = path.read_text(encoding='utf-8')
        for item in items:
            if source.count('\n' + item) != 1:
                raise ValueError(f'unexpected declaration in {name}: {item}')
            source = source.replace('\n' + item, '\npub(in crate::engine::outbound) ' + item)
        path.write_text(source, encoding='utf-8')
    module = outbound / 'quic_relay/associations'
    module.mkdir(exist_ok=True)
    (module / 'allocations.rs').write_bytes(DRIVER.read_bytes())
    selected = '$old' if rev == BASE else '$new'
    with module.with_suffix('.rs').open('a', encoding='utf-8') as source:
        source.write('\nmacro_rules! revision { ($old:expr, $new:expr) => { ' + selected + ' }; }\n')
        source.write('#[cfg(test)]\nmod allocations;\n')


def record():
    compiler = subprocess.check_output(['rustc', '-Vv'], text=True).splitlines()
    lines = [compiler[0], next(line for line in compiler if line.startswith('host: ')), driver_hash()]
    with TemporaryDirectory() as temp:
        # Share compiled dependencies, keeping the two source paths distinct.
        target = Path(os.environ.get('CARGO_TARGET_DIR', Path(temp) / 'target')).resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_TEST_DEBUG='0', CARGO_PROFILE_DEV_DEBUG='0')
        for rev in (BASE, CANDIDATE):
            project = Path(temp) / rev[:7]
            prepare(project, rev)
            command = ['cargo', 'test', '--locked', '--offline', '--all-features', '--lib', '--',
                       '--exact', '--nocapture', '--test-threads=1', '--color=never', TEST]
            output = subprocess.check_output(command, cwd=project, env=env, encoding='utf-8')
            if 'test result: ok. 1 passed; 0 failed;' not in output:
                raise ValueError(f'missing allocation test in {rev}')
            lines.append(rev)
            lines.extend(line.split('MEASURE ', 1)[1] for line in output.splitlines() if 'MEASURE ' in line)
    return lines


def parse(lines):
    if (len(lines) != 3 + 2 * (1 + len(CASES)) or not lines[0].startswith('rustc ')
            or not re.fullmatch(r'host: [\w.-]+', lines[1]) or lines[2] != driver_hash()):
        raise ValueError('incomplete results or wrong allocation driver')
    rows = iter(lines[3:])
    results = {case: [] for case in CASES}
    for rev in (BASE, CANDIDATE):
        if next(rows) != rev:
            raise ValueError('unexpected relay revision')
        for case in CASES:
            match = re.fullmatch(rf'{case} 4096 ([0-9]+) ([0-9]+)', next(rows))
            if not match:
                raise ValueError(f'invalid measurement for {case}')
            calls, size = map(int, match.groups())
            if (calls == 0) != (size == 0) or size < calls:
                raise ValueError(f'inconsistent allocation count for {case}')
            results[case].append((calls / 4096, size / 4096))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--record', action='store_true', help='requires both commits and cached Cargo dependencies')
    args = parser.parse_args()
    try:
        if args.record and args.log.exists():
            parser.error('choose a new log path')
        data = record() if args.record else args.log.read_text(encoding='utf-8').splitlines()
        results = parse(data)
        if args.record:
            with args.log.open('x', encoding='utf-8', newline='\n') as log:
                log.write('\n'.join(data) + '\n')
        print('case old_calls new_calls old_bytes new_bytes')
        for case, ((a, b), (c, d)) in results.items():
            print(f'{case} {a:g} {c:g} {b:g} {d:g}')
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
