#!/usr/bin/env python3
"""Verify an alternating Corduit/Concord trial log and print paired measurements."""

import argparse
import math
from pathlib import Path
import re
from statistics import median


WORKLOAD = {
    'tcp': dict(connections=128, parallel_downloads=8),
    'udp': dict(clients=8, destinations=2, payload=256, batches=512, requests=4096, replies=8192),
    'route': dict(warmup=32, echoes=256, rejected=1),
}
METRICS = {
    'tcp': ('upload_MiB_s', 'download_MiB_s', 'duplex_MiB_s', 'parallel_MiB_s',
            'rtt_p50_us', 'rtt_p95_us', 'rtt_p99_us', 'cpu_ms_per_GiB', 'idle_private', 'loaded_rss'),
    'udp': ('requests_s', 'batch_p50_us', 'batch_p95_us', 'batch_p99_us', 'cpu_ms', 'loaded_rss'),
    'route': ('connect_p50_us', 'connect_p95_us', 'connect_p99_us', 'cpu_ms', 'loaded_rss'),
}
ENGINES = ('corduit', 'concord')
CASES = [(engine, policy) for engine in ENGINES for policy in ('native', 'script')]


def parse(lines, rounds, require_routes=False):
    series = {}
    release = None
    driver = None
    for index, line in enumerate(lines, 1):
        if line.startswith('Corduit server and shared client driver SHA-256:'):
            digest = line.split(':', 1)[1].strip().lower()
            if not re.fullmatch('[a-f0-9]{64}', digest) or driver and driver != digest:
                raise ValueError(f'invalid or inconsistent driver at line {index}')
            driver = digest
        elif header := re.fullmatch(r'Concord (v\S+) SHA-256: [a-fA-F0-9]{64}', line):
            if not driver:
                raise ValueError(f'missing driver before release at line {index}')
            release = header[1]
            if release in series:
                raise ValueError(f'duplicate release at line {index}')
            series[release] = {'tcp': [], 'udp': []}
        elif line.startswith('protocol='):
            fields = line.split()
            row = dict(field.split('=', 1) for field in fields)
            protocol = row['protocol']
            if not release or protocol not in WORKLOAD:
                raise ValueError(f'missing release or invalid protocol at line {index}')
            samples = series[release].setdefault(protocol, [])
            if protocol == 'route':
                pair, position = divmod(len(samples), 4)
                expected = CASES[(pair + (0, 1, 3, 2)[position]) % 4]
            else:
                pair, position = divmod(len(samples), 2)
                expected = (ENGINES[(pair + position) % 2], None)
            if (len(row) != len(fields) or (row['name'], row.get('policy')) != expected
                    or int(row['round']) != pair + 1
                    or any(int(row[k]) != v for k, v in WORKLOAD[protocol].items())):
                raise ValueError(f'unexpected fields, order or workload at line {index}')
            values = {k: float(row[k]) for k in METRICS[protocol]}
            if any(not math.isfinite(v) or v < 0 for v in values.values()):
                raise ValueError(f'invalid measurement at line {index}')
            prefix = {'route': 'connect', 'tcp': 'rtt', 'udp': 'batch'}[protocol]
            p50, p95, p99 = (values[f'{prefix}_p{p}_us'] for p in (50, 95, 99))
            if not p50 <= p95 <= p99:
                raise ValueError(f'inconsistent percentiles at line {index}')
            samples.append((*expected, values))
        elif line.startswith(('Concord v', 'round=')):
            raise ValueError(f'malformed header or trial at line {index}')
    if rounds < 1 or not driver or not series:
        raise ValueError('missing driver, releases or rounds')
    require_routes |= any('route' in group for group in series.values())
    for group in series.values():
        if require_routes and 'route' not in group:
            raise ValueError('missing routing trials')
        for protocol, rows in group.items():
            if len(rows) != (4 if protocol == 'route' else 2) * rounds:
                raise ValueError(f'expected {rounds} complete {protocol} rounds per release')
    return series


def paired(version, workload, label, a, b):
    delta = [x - y for x, y in zip(a, b, strict=True)]
    print(f'| {version} | {workload} | {label} | {median(a):,.2f} | {median(b):,.2f} '
          f'| {median(delta):+,.2f} | {min(delta):+,.2f} | {max(delta):+,.2f} |')


def report(series):
    print('| Release | Workload | Metric | Corduit | Concord | Median delta | Min delta | Max delta |')
    print('|---|---|---|---:|---:|---:|---:|---:|')
    for version, group in series.items():
        for protocol, samples in group.items():
            for key in METRICS[protocol]:
                scale = 2**20 if key in ('idle_private', 'loaded_rss') else 1
                label = key + ('_MiB' if scale > 1 else '')
                def values(policy):
                    return [[row[key] / scale for engine, kind, row in samples
                             if engine == name and kind == policy] for name in ENGINES]

                if protocol != 'route':
                    paired(version, protocol, label, *values(None))
                    continue
                native, script = values('native'), values('script')
                paired(version, 'native', label, *native)
                paired(version, 'script', label, *script)
                overhead = [[x - y for x, y in zip(a, b, strict=True)]
                            for a, b in zip(script, native, strict=True)]
                paired(version, 'script - native', label, *overhead)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--rounds', type=int, default=8)
    parser.add_argument('--require-routes', action='store_true',
                        help='require native and script trials for both engines in every round')
    args = parser.parse_args()
    try:
        report(parse(args.log.read_text(encoding='utf-8-sig').splitlines(), args.rounds,
                     args.require_routes))
    except (OSError, ValueError, KeyError) as error:
        parser.error(f'invalid relay log ({error})')
