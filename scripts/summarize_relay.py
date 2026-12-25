#!/usr/bin/env python3
"""Verify loopback relay trials and print medians and paired measurements."""

import argparse
import math
import operator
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
    'udp': ('requests_s', 'batch_p50_us', 'batch_p95_us', 'batch_p99_us', 'cpu_ms',
            'loaded_rss', 'loaded_private'),
    'route': ('connect_p50_us', 'connect_p95_us', 'connect_p99_us', 'cpu_ms', 'loaded_rss'),
}
ENGINES = ('corduit', 'concord')
TCP_ENGINES = (*ENGINES, 'mihomo', 'sing-box')
TCP_ENGINES_WITH_V2RAY = (*TCP_ENGINES, 'v2ray')
ROTATION = (0, 1, 3, 2)
CASES = [(engine, policy) for engine in ENGINES for policy in ('native', 'script')]
UDP_ORDER = ('baseline corduit concord', 'corduit concord baseline', 'concord baseline corduit',
             'concord corduit baseline', 'baseline concord corduit', 'corduit baseline concord')


def check_samples(row, protocol, index):
    # Memory samples come from the Windows proxy process, in bytes. Check the
    # snapshots and signed deltas even when the report omits a column.
    phases = {'route': ('loaded',), 'udp': ('warm', 'loaded', 'closed'),
              'tcp': ('warm', 'idle', 'loaded', 'closed')}[protocol]
    units = ('rss',) if protocol == 'route' else ('rss', 'private')
    expected = {*WORKLOAD[protocol], *METRICS[protocol], 'cpu_ms'}
    expected.update(f'{phase}_{unit}' for phase in phases for unit in units)
    if protocol == 'tcp':
        expected.update(('delta_bytes', 'delta_private'))
    if row.keys() != expected:
        raise ValueError(f'unexpected measurement fields at line {index}')
    for unit in units:
        samples = {phase: int(row[f'{phase}_{unit}']) for phase in phases}
        if min(samples.values()) <= 0:
            raise ValueError(f'invalid {unit} sample at line {index}')
        if protocol == 'tcp':
            field = 'delta_bytes' if unit == 'rss' else 'delta_private'
            if int(row[field]) != samples['idle'] - samples['warm']:
                raise ValueError(f'inconsistent {field} at line {index}')
    cpu = int(row['cpu_ms'])
    # The driver transfers 256 MiB in each of five directions or phases.
    if cpu < 0 or cpu >= 2**64 or (protocol == 'tcp' and float(row['cpu_ms_per_GiB']) != cpu / 1.25):
        raise ValueError(f'inconsistent CPU time at line {index}')
    if any(int(row[k]) != v for k, v in WORKLOAD[protocol].items()):
        raise ValueError(f'unexpected workload at line {index}')
    values = {k: float(row[k]) for k in METRICS[protocol]}
    if any(not math.isfinite(v) or v < 0 or (v == 0 and k.endswith('_s'))
           for k, v in values.items()):
        raise ValueError(f'invalid measurement at line {index}')
    prefix = {'route': 'connect', 'tcp': 'rtt', 'udp': 'batch'}[protocol]
    p50, p95, p99 = (values[f'{prefix}_p{p}_us'] for p in (50, 95, 99))
    if not p50 <= p95 <= p99:
        raise ValueError(f'inconsistent percentiles at line {index}')
    return values


def parse(lines, rounds, require_routes=False, udp_baseline=False):
    series = {}
    peers = set()
    release = None
    driver = None
    baseline = None
    for index, line in enumerate(lines, 1):
        if line.startswith('Corduit server and shared client driver SHA-256:'):
            digest = line.split(':', 1)[1].strip().lower()
            if not re.fullmatch('[a-f0-9]{64}', digest) or driver and driver != digest:
                raise ValueError(f'invalid or inconsistent driver at line {index}')
            driver = digest
        elif line.startswith('Corduit baseline'):
            digest = line.removeprefix('Corduit baseline SHA-256: ').lower()
            if (not udp_baseline or not driver or release or baseline
                    or not re.fullmatch('[a-f0-9]{64}', digest) or digest == driver):
                raise ValueError(f'invalid or unexpected UDP baseline at line {index}')
            baseline = digest
        elif header := re.fullmatch(r'Concord (v\S+) SHA-256: ([a-fA-F0-9]{64})', line):
            if not driver:
                raise ValueError(f'missing driver before release at line {index}')
            digest = header[2].lower()
            if digest in (driver, baseline) or digest in peers:
                raise ValueError(f'reused executable at line {index}')
            peers.add(digest)
            release = header[1]
            if release in series or udp_baseline and series:
                raise ValueError(f'duplicate release at line {index}')
            series[release] = {'udp': []} if udp_baseline else {'tcp': [], 'udp': []}
        elif line.startswith('protocol='):
            fields = line.split()
            row = dict(field.split('=', 1) for field in fields)
            count = len(row)
            protocol = row.pop('protocol', None)
            if not release or protocol not in WORKLOAD:
                raise ValueError(f'missing release or invalid protocol at line {index}')
            if any(key.endswith('_ns') for key in row):
                raise ValueError(f'diagnostic sample in formal trials at line {index}')
            samples = series[release].setdefault(protocol, [])
            if udp_baseline:
                if not baseline or protocol != 'udp':
                    raise ValueError(f'expected a three-way UDP trial at line {index}')
                pair, position = divmod(len(samples), 3)
                expected = (UDP_ORDER[pair % len(UDP_ORDER)].split()[position], None)
            elif protocol == 'route':
                pair, position = divmod(len(samples), 4)
                expected = CASES[(pair + ROTATION[position]) % 4]
            else:
                pair, position = divmod(len(samples), 2)
                expected = (ENGINES[(pair + position) % 2], None)
            try:
                identity = (row.pop('name'), row.pop('policy', None))
                if count != len(fields) or identity != expected or int(row.pop('round')) != pair + 1:
                    raise ValueError(f'unexpected fields or order at line {index}')
                values = check_samples(row, protocol, index)
            except KeyError as error:
                raise ValueError(f'missing {error.args[0]} at line {index}') from error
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
            width = 3 if udp_baseline else (4 if protocol == 'route' else 2)
            if len(rows) != width * rounds:
                raise ValueError(f'expected {rounds} complete {protocol} rounds per release')
    return series


def parse_four_tcp(lines, rounds):
    """Read the four-engine output of compare-relay.ps1 in complete cycles."""
    if rounds <= 0 or rounds % 4:
        raise ValueError('four-way TCP comparisons require a multiple of four rounds')
    return parse_balanced_tcp(lines, rounds, TCP_ENGINES)


def parse_five_tcp(lines, rounds):
    """Read the five-engine output, including the reverse order block."""
    if rounds <= 0 or rounds % 10:
        raise ValueError('five-way TCP comparisons require a multiple of ten rounds')
    headers = {
        'corduit': r'Corduit server and shared client driver',
        'concord': r'Concord v\S+',
        'mihomo': r'mihomo v\S+',
        'sing-box': r'sing-box v\S+',
        'v2ray': r'V2Ray v\S+',
    }
    digests = set()
    for engine, header in headers.items():
        matches = [match[1].lower() for line in lines
                   if (match := re.fullmatch(header + r' SHA-256: ([0-9a-fA-F]{64})', line))]
        if len(matches) != 1 or matches[0] in digests:
            raise ValueError(f'missing or repeated executable digest for {engine}')
        digests.add(matches[0])
    return parse_balanced_tcp(lines, rounds, TCP_ENGINES_WITH_V2RAY)


def parse_balanced_tcp(lines, rounds, engines):
    series = {name: [] for name in engines}
    width = len(engines)
    count = 0
    for index, line in enumerate(lines, 1):
        # The archive includes the command and input file hashes. Some peers
        # also write startup messages to the same output stream as the runner.
        if not count and (line.startswith('powershell.exe ') or re.fullmatch(r'[a-f0-9]{64} \S+', line)):
            continue
        if line == '[INFO] started' or re.fullmatch(r'time="[^"]+" level=info msg="[^"]*"', line):
            continue
        if width == 5 and not line.startswith('round='):
            # The runner emits release digests and peer startup banners between trials.
            continue
        fields = line.split()
        row = dict(field.split('=', 1) for field in fields)
        round_index, position = divmod(count, width)
        rotation = ROTATION
        if width == 5:
            rotation = (0, 1, 4, 2, 3) if round_index % 10 < 5 else (3, 2, 4, 1, 0)
        engine = engines[(round_index + rotation[position]) % width]
        if (len(row) != len(fields) or row.pop('name', None) != engine
                or row.pop('round', None) != str(round_index + 1)):
            raise ValueError(f'unexpected TCP engine or round at line {index}')
        series[engine].append(check_samples(row, 'tcp', index))
        count += 1
    if count != width * rounds:
        raise ValueError(f'expected {rounds} complete TCP rounds for {width} engines')
    return series


def report_tcp(series):
    names = [dict(corduit='Corduit', concord='Concord', v2ray='V2Ray').get(name, name) for name in series]
    print('| Metric | ' + ' | '.join(names) + ' | Corduit wins vs ' + ' / '.join(names[1:]) + ' |')
    print('|---|' + '---:|' * (len(names) + 1))
    for key in METRICS['tcp']:
        scale = 2**20 if key.endswith(('_private', '_rss')) else 1
        label = key + ('_MiB' if scale > 1 else '')
        values = [[trial[key] / scale for trial in rows] for rows in series.values()]
        medians = ' | '.join(f'{median(column):,.2f}' for column in values)
        better = operator.gt if key.endswith('_MiB_s') else operator.lt
        wins = [sum(map(better, values[0], peer)) for peer in values[1:]]
        print(f'| {label} | {medians} | {" / ".join(map(str, wins))} |')


def paired(version, workload, label, a, b):
    delta = [x - y for x, y in zip(a, b, strict=True)]
    print(f'| {version} | {workload} | {label} | {median(a):,.2f} | {median(b):,.2f} '
          f'| {median(delta):+,.2f} | {min(delta):+,.2f} | {max(delta):+,.2f} |')


def report(series, udp_baseline=False):
    reference = 'Reference' if udp_baseline else 'Concord'
    print(f'| Release | Workload | Metric | Corduit | {reference} | Median delta | Min delta | Max delta |')
    print('|---|---|---|---:|---:|---:|---:|---:|')
    for version, group in series.items():
        for protocol, samples in group.items():
            for key in METRICS[protocol]:
                scale = 2**20 if key.endswith(('_private', '_rss')) else 1
                label = key + ('_MiB' if scale > 1 else '')
                def values(policy, peer='concord'):
                    return [[row[key] / scale for engine, kind, row in samples
                             if engine == name and kind == policy] for name in ('corduit', peer)]

                if protocol != 'route':
                    if udp_baseline:
                        paired('baseline', protocol, label, *values(None, 'baseline'))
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
    parser.add_argument('--rounds', type=int, help='expected rounds per release (8, or 12 with --udp-baseline)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--require-routes', action='store_true',
                      help='require native and script trials for both engines in every round')
    mode.add_argument('--udp-baseline', action='store_true',
                      help='verify three-way UDP rounds against a previous build and Concord')
    mode.add_argument('--four-tcp', action='store_true',
                      help='verify balanced TCP rounds against Concord, mihomo and sing-box')
    mode.add_argument('--five-tcp', action='store_true',
                      help='verify balanced TCP rounds including V2Ray')
    args = parser.parse_args()
    if args.rounds is None:
        args.rounds = 12 if args.udp_baseline else (10 if args.five_tcp else 8)
    try:
        lines = args.log.read_text(encoding='utf-8-sig').splitlines()
        if args.five_tcp:
            report_tcp(parse_five_tcp(lines, args.rounds))
        elif args.four_tcp:
            report_tcp(parse_four_tcp(lines, args.rounds))
        else:
            report(parse(lines, args.rounds, args.require_routes, args.udp_baseline), args.udp_baseline)
    except (OSError, ValueError, KeyError) as error:
        parser.error(f'invalid relay log ({error})')
