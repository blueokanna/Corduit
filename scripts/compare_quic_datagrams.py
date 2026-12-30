#!/usr/bin/env python3
"""Measure QUIC packet or relay allocations from pinned Git archives."""

import argparse
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / 'benches/relay/Code'


class Workload(NamedTuple):
    revisions: tuple[str, str]
    driver: str
    test: str
    cases: tuple[str, ...]

    def source(self):
        # Hash the exact expanded source compiled in both archives. Inlining
        # preserves the original relay benchmark byte for byte.
        source = (BENCH / self.driver).read_text(encoding='utf-8')
        counter = (BENCH / 'allocation_counter.rs').read_text(encoding='utf-8')
        return source.replace('include!("allocation_counter.rs");', counter.rstrip('\n')).encode()


RELAY = Workload(
    ('b5ea29b2abb4e15a45718b5aac882cc7d3284091', '82101409246ade9384c457ea15994cf3dfcbd2e0'),
    'quic_datagrams.rs', 'engine::outbound::quic_relay::associations::allocations::datagram_allocations',
    ('dispatch-v4-1024', 'encode-v5-1024', 'dispatch-v5-1024', 'dispatch-v5-2400',
     'dispatch-h1-1024', 'dispatch-h1-2400', 'dispatch-h2-1024', 'dispatch-h2-2400'))
PROTECTED = Workload(
    ('eaed7ccc0d1f0dff328419fa56f58994990c07b5', '1c7e1520db4c8d89f6aa725cd9c4cb4d7194b1c8'),
    'quic_protected.rs', 'protocol::quic::transport::tests::allocations::datagram_allocations',
    ('empty', 'implicit', 'short', 'explicit', 'wide', 'full', 'trailing-ping', 'leading-ping'))
ADDRESSES = Workload(
    ('1c7e1520db4c8d89f6aa725cd9c4cb4d7194b1c8', 'f130576b22bf3ca3d90c64c17d9010f4d98b1a3c'),
    'hysteria_addresses.rs', RELAY.test,
    tuple(f'{protocol}-{name}' for name in ('ipv4', 'ipv6', 'name', 'long') for protocol in ('h1', 'h2')))


def declarations_for(workload, rev):
    if workload == ADDRESSES:
        v2 = 'fn encode_address(' if rev == workload.revisions[0] else 'const UDP_ADDRESS:'
        return {'hysteria.rs': ['mod udp;'], 'hysteria/udp.rs': ['fn encode('],
                'hysteria2.rs': ['fn write_udp_message(', v2]}
    items = {
        'tuic.rs': ['mod udp;', 'fn encode_address_bytes', 'fn parse_udp_packet', 'fn build_udp_message'],
        'tuic/udp.rs': ['fn decode_v4('],
        'hysteria.rs': ['mod udp;'],
        'hysteria/udp.rs': ['fn decode('],
        'hysteria2.rs': ['fn parse_udp_message('],
    }
    if rev == workload.revisions[1]:
        items['tuic.rs'].append('const MAX_ADDRESS:')
    return items


def prepare(directory, rev, workload, driver):
    archive = subprocess.check_output(['git', 'archive', '--format=zip', rev], cwd=ROOT)
    with ZipFile(BytesIO(archive)) as tree:
        tree.extractall(directory)
    if workload == PROTECTED:
        path = directory / 'src/protocol/quic/transport.rs'
        source = path.read_text(encoding='utf-8')
        if source.count('\nmod tests {') != 1:
            raise ValueError('unexpected transport tests module')
        path.write_text(source.replace('\nmod tests {', '\nmod tests {\n    mod allocations;'), encoding='utf-8')
        module = path.with_suffix('') / 'tests'
        module.mkdir(exist_ok=True)
        (module / 'allocations.rs').write_bytes(driver)
        return
    # Only the private test copy exposes the original parsers and encoder.
    outbound = directory / 'src/engine/outbound'
    for name, items in declarations_for(workload, rev).items():
        path = outbound / name
        source = path.read_text(encoding='utf-8')
        for item in items:
            if source.count('\n' + item) != 1:
                raise ValueError(f'unexpected declaration in {name}: {item}')
            source = source.replace('\n' + item, '\npub(in crate::engine::outbound) ' + item)
        path.write_text(source, encoding='utf-8')
    module = outbound / 'quic_relay/associations'
    module.mkdir(exist_ok=True)
    (module / 'allocations.rs').write_bytes(driver)
    selected = '$old' if rev == workload.revisions[0] else '$new'
    with module.with_suffix('.rs').open('a', encoding='utf-8') as source:
        source.write('\nmacro_rules! revision { ($old:expr, $new:expr) => { ' + selected + ' }; }\n')
        source.write('#[cfg(test)]\nmod allocations;\n')


def record(workload=RELAY):
    compiler = subprocess.check_output(['rustc', '-Vv'], text=True).splitlines()
    driver = workload.source()
    lines = [compiler[0], next(line for line in compiler if line.startswith('host: ')), sha256(driver).hexdigest()]
    with TemporaryDirectory() as temp:
        # Share compiled dependencies, keeping the two source paths distinct.
        target = Path(os.environ.get('CARGO_TARGET_DIR', Path(temp) / 'target')).resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0',
                   CARGO_PROFILE_TEST_DEBUG='0', CARGO_PROFILE_DEV_DEBUG='0')
        for rev in workload.revisions:
            project = Path(temp) / rev[:7]
            prepare(project, rev, workload, driver)
            command = ['cargo', 'test', '--locked', '--offline', '--all-features', '--lib', '--',
                       '--exact', '--nocapture', '--test-threads=1', '--color=never', workload.test]
            output = subprocess.check_output(command, cwd=project, env=env, encoding='utf-8')
            if 'test result: ok. 1 passed; 0 failed;' not in output:
                raise ValueError(f'missing allocation test in {rev}')
            lines.append(rev)
            lines.extend(line.split('MEASURE ', 1)[1] for line in output.splitlines() if 'MEASURE ' in line)
    return lines


def parse(lines, workload=RELAY):
    if (len(lines) != 3 + 2 * (1 + len(workload.cases)) or not lines[0].startswith('rustc ')
            or not re.fullmatch(r'host: [\w.-]+', lines[1]) or lines[2] != sha256(workload.source()).hexdigest()):
        raise ValueError('incomplete results or wrong allocation driver')
    rows = iter(lines[3:])
    results = {case: [] for case in workload.cases}
    for rev in workload.revisions:
        if next(rows) != rev:
            raise ValueError('unexpected source revision')
        for case in workload.cases:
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--protected', action='store_const', dest='workload', const=PROTECTED,
                      help='measure protected QUIC packets through dequeue')
    mode.add_argument('--addresses', action='store_const', dest='workload', const=ADDRESSES,
                      help='measure Hysteria v1 and v2 UDP address and message encoding')
    parser.set_defaults(workload=RELAY)
    parser.add_argument('--record', action='store_true', help='requires both commits and cached Cargo dependencies')
    args = parser.parse_args()
    try:
        if args.record and args.log.exists():
            parser.error('choose a new log path')
        workload = args.workload
        data = record(workload) if args.record else args.log.read_text(encoding='utf-8').splitlines()
        results = parse(data, workload)
        if args.record:
            with args.log.open('x', encoding='utf-8', newline='\n') as log:
                log.write('\n'.join(data) + '\n')
        print('case old_calls new_calls old_bytes new_bytes')
        for case, ((a, b), (c, d)) in results.items():
            print(f'{case} {a:.15g} {c:.15g} {b:.15g} {d:.15g}')
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
