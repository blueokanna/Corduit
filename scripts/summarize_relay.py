#!/usr/bin/env python3
"""Verify loopback relay trials and print medians and paired measurements."""

import argparse
from datetime import datetime
import json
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
PARALLEL_FIELDS = {'parallel_first', 'parallel_bytes', 'parallel_ns'}
TCP_MIB = {'upload': 256, 'download': 256, 'duplex': 512, 'parallel': 256}
TCP_TIMES = {f'{phase}_ns' for phase in TCP_MIB}
SINGLE_TIMES = TCP_TIMES - {'parallel_ns'}
SHADOWSOCKS_IDLE_METRICS = ('threads', 'cpu_ms', 'cpu_core_pct', 'idle_rss',
                           'idle_private', 'closed_threads', 'rtt_p50_us', 'rtt_p95_us', 'rtt_p99_us')
RECOVERY_WORKLOAD = dict(resets=32, recovered=32, half_closes=8, reply_bytes=16 * 2**20)
RECOVERY_TIMES = ('reset_median_ns', 'reset_max_ns', 'reconnect_median_ns', 'reconnect_max_ns')
BUILD_PROCESSES = {'cargo', 'rustc', 'clang', 'clang++', 'link', 'ld.lld', 'cl'}
VM_PROCESSES = {'qemu-system-x86_64'}
TRIAL_PROCESSES = BUILD_PROCESSES | VM_PROCESSES
ROTATION = (0, 1, 3, 2)
CASES = [(engine, policy) for engine in ENGINES for policy in ('native', 'script')]
UDP_ORDER = ('baseline corduit concord', 'corduit concord baseline', 'concord baseline corduit',
             'concord corduit baseline', 'baseline concord corduit', 'corduit baseline concord')


def check_parallel(row, index):
    if not PARALLEL_FIELDS.intersection(row):
        return None  # Older drivers only reported the rounded rate.
    if (not PARALLEL_FIELDS.issubset(row) or row['parallel_first'] not in ('0', '1')
            or int(row['parallel_bytes']) != 256 * 2**20):
        raise ValueError(f'invalid parallel workload at line {index}')
    return row['parallel_first']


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
        if check_parallel(row, index) is not None:
            expected.update(PARALLEL_FIELDS)
            if SINGLE_TIMES.intersection(row):
                expected.update(SINGLE_TIMES)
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
    if protocol == 'tcp':
        # Keep the private commit samples used by paired comparisons even
        # when the compact report only shows idle commit and loaded RSS.
        for field in ('loaded_private', 'closed_private'):
            values[field] = int(row[field])
        for phase, size in TCP_MIB.items():
            field = phase + '_ns'
            if field not in row:
                continue
            elapsed = int(row[field])
            if (not 0 < elapsed < 2**64
                    or not math.isclose(values[phase + '_MiB_s'], size * 1e9 / elapsed,
                                        rel_tol=0, abs_tol=0.050000001)):
                raise ValueError(f'inconsistent {phase} throughput at line {index}')
            values[field] = elapsed
    return values


def parse(lines, rounds, require_routes=False, udp_baseline=False, *, route_only=False):
    series = {}
    peers = set()
    release = None
    driver = None
    baseline = None
    first_tunnel = None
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
            if route_only:
                series[release] = {'route': []}
            elif udp_baseline:
                series[release] = {'udp': []}
            else:
                series[release] = {'tcp': [], 'udp': []}
        elif line.startswith('protocol='):
            fields = line.split()
            row = dict(field.split('=', 1) for field in fields)
            count = len(row)
            protocol = row.pop('protocol', None)
            if not release or protocol not in WORKLOAD or (route_only and protocol != 'route'):
                raise ValueError(f'missing release or invalid protocol at line {index}')
            if any(key.endswith('_ns') and key not in TCP_TIMES for key in row):
                raise ValueError(f'diagnostic sample in formal trials at line {index}')
            samples = series[release].setdefault(protocol, [])
            if protocol == 'tcp':
                if not samples:
                    first_tunnel = (row.get('parallel_first'), 'upload_ns' in row)
                elif (row.get('parallel_first'), 'upload_ns' in row) != first_tunnel:
                    raise ValueError(f'mixed parallel workloads at line {index}')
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


def parse_four_tcp(lines, rounds, recovery=False):
    return parse_four_peers(lines, rounds, 'tcp', recovery)


def parse_four_peers(lines, rounds, protocol, recovery=False):
    """Read the four-engine output of compare-relay.ps1 in complete cycles."""
    if protocol not in ('tcp', 'udp') or recovery and protocol != 'tcp':
        raise ValueError('invalid four-way relay mode')
    if rounds <= 0 or rounds % 4:
        raise ValueError(f'four-way {protocol.upper()} comparisons require a multiple of four rounds')
    if recovery or protocol == 'udp':
        check_executables(lines, {'corduit': 'Corduit driver', 'concord': r'Concord v\S+',
                                  'mihomo': r'mihomo v\S+', 'sing-box': r'sing-box v\S+'})
        check_masks(lines, 'driver')
    return parse_balanced_transfers(lines, rounds, TCP_ENGINES, recovery=recovery, protocol=protocol)


def check_relay_io(text, fresh, index):
    def unique(pairs):
        row = dict(pairs)
        if len(row) != len(pairs):
            raise ValueError(f'repeated I/O counter at line {index}')
        return row

    io = json.loads(text, object_pairs_hook=unique)
    expected = {'read_calls', 'write_calls', 'written_bytes', 'short_writes', 'blocked_writes',
                'bulk_buffer_misses', 'ready_samples', 'ready_total_ns', 'ready_max_ns', 'backlog_drained',
                'backlog_total_ns', 'backlog_max_ns', 'poll_waits', 'notification_waits'}
    # Each verified tunnel sends a byte each way. The separate RTT tunnel
    # carries another 32 warmups and 512 measured one-byte round trips.
    tunnels = WORKLOAD['tcp']['connections'] + (3 if fresh else 0)
    payload = sum(TCP_MIB.values()) * 2**20 + 2 * (tunnels + 32 + 512)
    if (type(io) is not dict or io.keys() != expected
            or any(type(v) is not int or not 0 <= v < 2**64 for v in io.values())
            or io['written_bytes'] != payload or not io['read_calls']
            or io['short_writes'] + io['blocked_writes'] >= io['write_calls']
            or io['bulk_buffer_misses'] > io['read_calls']
            or io['backlog_drained'] > io['write_calls']
            or not io['poll_waits'] + io['notification_waits']
            or any(not io[key + '_max_ns'] <= io[key + '_total_ns'] <= io[key + '_max_ns'] * io[count]
                   for key, count in [('backlog', 'backlog_drained'), ('ready', 'ready_samples')])):
        raise ValueError(f'inconsistent I/O counters at line {index}')
    return io


def parse_parallel_trace(lines, rounds):
    """Keep instrumented TCP trials separate from throughput measurements."""
    try:
        return parse_trace_rows(lines, rounds)
    except KeyError as error:
        raise ValueError(f'missing trace field {error.args[0]}') from error


def parse_trace_rows(lines, rounds):
    paired = bool(lines and lines[0].startswith('mode=proxy-pair '))
    engines = ('reference', 'candidate') if paired else ENGINES
    if paired:
        check_pair_header(lines)
        mode = re.search(r' reference_mode=(fresh|reused) candidate_mode=\1$', lines[0])
        reference, candidate, driver = (line.split()[-1].lower() for line in lines[1:4])
        if not mode or reference == candidate or candidate != driver:
            raise ValueError('expected matching transfer modes and the candidate as the shared driver')
        lines = lines[4:]
    else:
        check_executables(lines, {'corduit': 'Corduit', 'concord': r'Concord v\S+'})
    series = {name: [] for name in engines}
    count = 0
    first_tunnel = None
    awaiting_io = False
    for index, line in enumerate(lines, 5 if paired else 1):
        if awaiting_io:
            prefix = f'diagnostic={len(series["candidate"])} name=candidate relay_io='
            if not line.startswith(prefix):
                raise ValueError(f'missing candidate I/O counters at line {index}')
            series['candidate'][-1]['relay_io'] = check_relay_io(line[len(prefix):], mode[1] == 'fresh', index)
            awaiting_io = False
            continue
        if not line.startswith('round='):
            if paired or line.startswith('diagnostic='):
                raise ValueError(f'unexpected paired trace at line {index}')
            continue
        fields = line.split()
        row = dict(item.split('=', 1) for item in fields)
        turn, pos = divmod(count, 2)
        name = engines[(turn + pos) % 2]
        if (len(fields) != len(row) or row.pop('round') != str(turn + 1) or row.pop('name') != name):
            raise ValueError(f'invalid trace order at line {index}')
        if not count:
            first_tunnel = row.get('parallel_first')
            timed = 'upload_ns' in row
            single = 'upload_read_start_ns' in row
            if paired and (not single or not timed or first_tunnel != '1'):
                raise ValueError('expected single-transfer timings and eight dedicated download tunnels')
        elif (first_tunnel != row.get('parallel_first') or timed != ('upload_ns' in row)
              or single != ('upload_read_start_ns' in row)):
            raise ValueError(f'mixed parallel workloads at line {index}')
        stages = {}
        if single:
            for phase in ('upload', 'download'):
                for op in ('write', 'read'):
                    prefix = f'{phase}_{op}'
                    start, end, longest, chunk = (int(row.pop(prefix + suffix)) for suffix in
                                                   ('_start_ns', '_done_ns', '_max_ns', '_max_chunk'))
                    if not (0 <= start < end <= int(row[phase + '_ns']) and 0 < longest <= end - start
                            and 0 <= chunk < 4096):
                        raise ValueError(f'inconsistent {prefix} timing at line {index}')
                    stages[prefix + '_max_ns'] = longest
        times = []
        for lane in range(WORKLOAD['tcp']['parallel_downloads']):
            prefix = f'stream_{lane}_'
            done = int(row.pop(prefix + 'ns'))
            if not 0 < done < 2**64:
                raise ValueError(f'invalid stream completion at line {index}')
            times.append(done)
            if first_tunnel is not None:
                for op, end in [('read', done), ('write', int(row.pop(prefix + 'write_ns')))]:
                    field = prefix + op
                    start = int(row.pop(field + '_start_ns'))
                    longest = int(row.pop(field + '_max_ns'))
                    chunk = int(row.pop(field + '_max_chunk'))
                    if not (0 <= start < end < 2**64 and 0 <= longest <= end - start and 0 <= chunk < 512):
                        raise ValueError(f'inconsistent {op} timing at line {index}')
        if first_tunnel is not None and max(times) != int(row['parallel_ns']):
            raise ValueError(f'inconsistent last stream at line {index}')
        values = check_samples(row, 'tcp', index)
        values.update(stages)
        if not math.isclose(values['parallel_MiB_s'], 256e9 / max(times), rel_tol=0, abs_tol=0.050000001):
            raise ValueError(f'inconsistent trace throughput at line {index}')
        values['last_stream'] = times.index(max(times))
        values['first_ms'] = min(times) / 1e6
        values['last_ms'] = max(times) / 1e6
        values['last_gap_ms'] = (max(times) - sorted(times)[-2]) / 1e6
        series[name].append(values)
        awaiting_io = paired and name == 'candidate'
        count += 1
    if awaiting_io or rounds < 1 or count != 2 * rounds:
        raise ValueError(f'expected {rounds} complete trace pairs')
    return series


def report_parallel_trace(series):
    for name, rows in series.items():
        if 'upload_read_max_ns' in rows[0]:
            for phase in ('upload', 'download'):
                peaks = [median(r[f'{phase}_{op}_max_ns'] for r in rows) / 1e6 for op in ('read', 'write')]
                print(f'{name} {phase} median of longest reads {peaks[0]:.3f} ms, writes {peaks[1]:.3f} ms')
        if 'relay_io' in rows[0]:
            for key in ('short_writes', 'blocked_writes', 'bulk_buffer_misses', 'ready_max_ns', 'backlog_max_ns',
                        'poll_waits', 'notification_waits'):
                print(f'{name} {key} median {median(r["relay_io"][key] for r in rows):g}')
    print('| Round | Proxy | MiB/s | First (ms) | Last (ms) | Last stream | Gap to seventh (ms) |')
    print('|---:|---|---:|---:|---:|---:|---:|')
    for turn, pair in enumerate(zip(*series.values(), strict=True), 1):
        for name, row in zip(series, pair, strict=True):
            print(f"| {turn} | {name} | {row['parallel_MiB_s']:,.1f} | {row['first_ms']:.3f} | "
                  f"{row['last_ms']:.3f} | {row['last_stream']} | {row['last_gap_ms']:.3f} |")
    print()
    report_tcp(series, ('parallel_MiB_s',))


def parse_five_tcp(lines, rounds, baseline=False, recovery=False):
    """Read the five-engine output, including the reverse order block."""
    block = 5 if baseline else 10
    if rounds <= 0 or rounds % block:
        raise ValueError(f'five-way TCP comparisons require a multiple of {block} rounds')
    headers = {
        'corduit': r'Corduit driver' if baseline else r'Corduit server and shared client driver',
        'concord': r'Concord v\S+',
        'mihomo': r'mihomo v\S+',
        'sing-box': r'sing-box v\S+',
    }
    if baseline:
        headers['baseline'] = r'Corduit baseline'
    else:
        headers['v2ray'] = r'V2Ray v\S+'
    check_executables(lines, headers)
    if baseline:
        check_masks(lines, 'driver')
    return parse_balanced_transfers(lines, rounds, tuple(headers), recovery=recovery)


def check_executables(lines, headers):
    digests = set()
    for engine, header in headers.items():
        matches = [match[1].lower() for line in lines
                   if (match := re.fullmatch(header + r' SHA-256: ([0-9a-fA-F]{64})', line))]
        if len(matches) != 1 or matches[0] in digests:
            raise ValueError(f'missing or repeated executable digest for {engine}')
        digests.add(matches[0])


def check_masks(lines, driver):
    masks = [line for line in lines if line.startswith('Processor masks ')]
    if len(masks) != 1 or not re.fullmatch(rf'Processor masks proxy=\d+ {driver}=\d+', masks[0]):
        raise ValueError('missing or conflicting processor masks')


def check_process_samples(lines, samples, starts=None):
    """Match ordered boundary observations without excluding any trials."""
    trials = [trial for line in lines if (trial := line.removeprefix('protocol=udp ')).startswith('round=')]
    if not trials or len(samples) != len(trials) or starts is not None and len(starts) != len(trials):
        raise ValueError('expected one process sample per trial at each recorded boundary')
    busy = []
    previous = None
    for index, trial in enumerate(trials):
        boundaries = [('end', samples[index])]
        if starts is not None:
            boundaries.insert(0, ('start', starts[index]))
        observations = []
        for boundary, sample in boundaries:
            stamp, turn, engine, count, tools = sample.split(',')
            time = datetime.fromisoformat(stamp)
            names = tools.split()
            if (time.tzinfo is None or previous is not None and time < previous
                    or not trial.startswith(f'round={turn} name={engine} ') or count != str(len(names))
                    or any(name.lower() not in TRIAL_PROCESSES for name in names)):
                raise ValueError(f'inconsistent {boundary} process sample at line {index + 1}')
            previous = time
            if names:
                observations.append(f'{boundary} {tools}' if starts is not None else tools)
        if observations:
            busy.append((int(turn), engine, ', '.join(observations)))
    return busy


def check_shutdown_samples(lines, samples):
    """Match successful stdin-driven exits to the measured Corduit processes."""
    names = 'reference|candidate' if lines and lines[0].startswith('mode=proxy-pair ') else 'corduit|baseline'
    trials = [m.groups() for line in lines
              if (m := re.match(rf'round=(\d+) name=({names}) ', line.removeprefix('protocol=udp ')))]
    if not trials or len(samples) != len(trials):
        raise ValueError('expected one shutdown per Corduit trial')
    results = {}
    for index, ((turn, engine), sample) in enumerate(zip(trials, samples, strict=True), 1):
        match = re.fullmatch(rf'round={turn} name={engine} elapsed_ns=([1-9][0-9]*) exit=0', sample)
        if not match or int(match[1]) >= 2**64:
            raise ValueError(f'failed or inconsistent shutdown at line {index}')
        results.setdefault(engine, []).append(int(match[1]))
    return results


def report_process_sensitivity(series, busy, report=None):
    """Keep the primary comparison intact, then show the same rounds for every proxy."""
    if not busy:
        return
    # A VM can run throughout a campaign while compiler activity varies by
    # trial. Keep the two observations distinct and count each trial once.
    observed = [(n, set(tools.lower().replace(',', ' ').split())) for n, _, tools in busy]
    rounds = set(range(1, len(next(iter(series.values()))) + 1))
    shown = {frozenset(rounds)}
    for label, names in (('build or VM', TRIAL_PROCESSES), ('build', BUILD_PROCESSES), ('VM', VM_PROCESSES)):
        matches = [n for n, tools in observed if tools & names]
        keep = rounds.difference(matches)
        print(f'\n{label} observations in {len(matches)} trials across {len(set(matches))} rounds.')
        if not keep or frozenset(keep) in shown:
            continue
        shown.add(frozenset(keep))
        turns = sorted(keep)
        print('Sensitivity check using rounds ' + ', '.join(map(str, turns)) + '.')
        print(f'No {label} was sampled in these rounds. Other loads and start order may still differ.')
        subset = {name: [rows[n - 1] for n in turns] for name, rows in series.items()}
        if report is None:
            report_tcp(subset)
            report_parallel_pairs(subset)
        else:
            report(subset)


def startup_message(line):
    return line == '[INFO] started' or re.fullmatch(r'time="[^"]+" level=info msg="[^"]*"', line)


def parse_balanced_transfers(lines, rounds, engines, recovery=False, protocol='tcp'):
    series = {name: [] for name in engines}
    width = len(engines)
    count = 0
    first_tunnel = None
    for index, line in enumerate(lines, 1):
        # The archive includes the command and input file hashes. Some peers
        # also write startup messages to the same output stream as the runner.
        if index == 1 and protocol == 'tcp' and line in ('tcp_mode=fresh', 'tcp_mode=reused', 'tcp_mode=recovery'):
            if (line == 'tcp_mode=recovery') != recovery:
                raise ValueError('TCP log mode differs from the requested validation')
            continue
        if not count and (line.startswith('powershell.exe ') or re.fullmatch(r'[a-f0-9]{64} \S+', line)):
            continue
        if startup_message(line):
            continue
        if not count and (re.fullmatch(r'Processor masks proxy=\d+ driver=\d+', line)
                          or re.fullmatch(r'(Corduit driver|(?:Concord|mihomo|sing-box) v\S+) SHA-256: [a-fA-F0-9]{64}', line)
                          or 'baseline' in engines and re.fullmatch(r'Corduit baseline SHA-256: [a-fA-F0-9]{64}', line)):
            continue
        if 'v2ray' in engines and not line.startswith('round='):
            # Historical V2Ray trials include the command, release notes and banners.
            continue
        trial, _, failure = line.partition(' reason=') if recovery else (line, '', '')
        fields = trial.split()
        row = dict(field.split('=', 1) for field in fields)
        round_index, position = divmod(count, width)
        rotation = ROTATION
        if width == 5:
            rotation = (0, 1, 4, 2, 3) if round_index % 10 < 5 else (3, 2, 4, 1, 0)
        engine = engines[(round_index + rotation[position]) % width]
        if (not trial.startswith(f'round={round_index + 1} name={engine} ')
                or len(row) != len(fields) or row.pop('name', None) != engine
                or row.pop('round', None) != str(round_index + 1)):
            raise ValueError(f'unexpected {protocol.upper()} engine or round at line {index}')
        if recovery:
            values = check_recovery(row, failure, index)
        elif protocol == 'udp':
            values = check_samples(row, protocol, index)
        else:
            if not count:
                first_tunnel = (row.get('parallel_first'), 'upload_ns' in row)
            elif (row.get('parallel_first'), 'upload_ns' in row) != first_tunnel:
                raise ValueError(f'mixed parallel workloads at line {index}')
            values = check_samples(row, 'tcp', index)
        series[engine].append(values)
        count += 1
    if count != width * rounds:
        raise ValueError(f'expected {rounds} complete {protocol.upper()} rounds for {width} engines')
    return series


def check_recovery(row, failure, index):
    if failure and row == {'failed': '1'}:
        return {'failure': failure}
    if failure or row.keys() != {*RECOVERY_WORKLOAD, *RECOVERY_TIMES}:
        raise ValueError(f'unexpected TCP recovery fields at line {index}')
    if any(int(row[key]) != expected for key, expected in RECOVERY_WORKLOAD.items()):
        raise ValueError(f'incomplete TCP recovery workload at line {index}')
    values = {key: int(row[key]) for key in RECOVERY_TIMES}
    for stage in ('reset', 'reconnect'):
        if not 0 < values[f'{stage}_median_ns'] <= values[f'{stage}_max_ns'] < 2**64:
            raise ValueError(f'inconsistent TCP {stage} timings at line {index}')
    return values


def report_recovery(series):
    print('| Proxy | Complete rounds | Reset median µs | Worst reset µs | Reconnect median µs | Worst reconnect µs |')
    print('|---|---:|---:|---:|---:|---:|')
    for name, trials in series.items():
        complete = [trial for trial in trials if 'failure' not in trial]
        stats = (median, max, median, max)
        times = [f'{stat(trial[key] for trial in complete) / 1e3:,.2f}' if complete else '—'
                 for stat, key in zip(stats, RECOVERY_TIMES, strict=True)]
        print(f'| {name} | {len(complete)}/{len(trials)} | ' + ' | '.join(times) + ' |')
    for name, trials in series.items():
        for turn, trial in enumerate(trials, 1):
            if 'failure' in trial:
                print(f"\n{name}, round {turn}: {trial['failure']}")


def check_pair_header(lines):
    if len(lines) < 4 or not re.fullmatch(
        r'mode=proxy-pair proxy_mask=\d+ driver_mask=\d+ reference_mode=\S* candidate_mode=\S*', lines[0]
    ):
        raise ValueError('missing TCP pair header')
    for engine, line in zip(('reference', 'candidate', 'driver'), lines[1:4], strict=True):
        if not re.fullmatch(engine + r' SHA-256: [a-fA-F0-9]{64}', line):
            raise ValueError(f'missing or invalid executable digest for {engine}')


def parse_tcp_pair(lines, rounds):
    if rounds < 1:
        raise ValueError('expected at least one complete TCP pair')
    check_pair_header(lines)
    trials = lines[4:]
    if any('parallel_first=1' not in line.split() for line in trials):
        raise ValueError('TCP pairs must use the eight tunnels reserved for parallel download')
    series = parse_balanced_transfers(trials, rounds, ('reference', 'candidate'))
    return {name: series[name] for name in ('candidate', 'reference')}


def parse_shadowsocks_idle(lines, rounds):
    headers = {'corduit': 'Corduit driver', 'concord': r'Concord v\S+', 'mihomo': r'mihomo v\S+',
               'sing-box': r'sing-box v\S+'}
    if any(line.startswith('Baseline SHA-256:') for line in lines):
        headers['baseline'] = 'Baseline'
    check_executables(lines, headers)
    check_masks(lines, 'driver_and_server')
    methods = [line for line in lines if line.startswith('Shadowsocks ')]
    method = re.fullmatch(r'Shadowsocks (?:2022-blake3-)?aes-128-gcm outbound via sing-box (\S+)',
                          methods[0], re.IGNORECASE) if len(methods) == 1 else None
    if not method or not any(line.startswith(f'sing-box v{method[1]} SHA-256: ') for line in lines):
        raise ValueError('missing or conflicting Shadowsocks workload')
    engines = tuple(headers)
    expected = {*SHADOWSOCKS_IDLE_METRICS, 'idle_seconds', 'idle_threads_start',
                'warm_rss', 'warm_private', 'closed_rss', 'closed_private'}
    series = {engine: [] for engine in engines}
    count = 0
    for index, line in enumerate(lines, 1):
        if not line.startswith('round='):
            if startup_message(line) or line.startswith('Rounds 4-5 repeated with identical settings '):
                continue
            if not count and (line == methods[0]
                              or re.fullmatch(r'Processor masks proxy=\d+ driver_and_server=\d+', line)
                              or any(re.fullmatch(h + r' SHA-256: [a-fA-F0-9]{64}', line) for h in headers.values())):
                continue
            raise ValueError(f'unexpected Shadowsocks output at line {index}')
        fields = line.split()
        row = dict(field.split('=', 1) for field in fields)
        turn, position = divmod(count, len(engines))
        engine = engines[(turn + position) % len(engines)]
        if (len(row) != len(fields) or row.pop('name', None) != engine or row.pop('round', None) != str(turn + 1)
                or row.pop('verified_connections', None) != '400'
                or row.pop('destination', None) != 'corduit-relay-bench.invalid'):
            raise ValueError(f'unexpected Shadowsocks engine, round, connection count or destination at line {index}')
        if row.keys() != expected:
            raise ValueError(f'unexpected Shadowsocks measurement fields at line {index}')
        for key in ('threads', 'idle_threads_start', 'closed_threads', 'cpu_ms',
                    'warm_rss', 'idle_rss', 'closed_rss', 'warm_private', 'idle_private', 'closed_private'):
            if not (0 if key == 'cpu_ms' else 1) <= int(row[key]) < 2**64:
                raise ValueError(f'invalid {key} sample at line {index}')
        values = {key: float(value) for key, value in row.items()}
        if any(not math.isfinite(value) or value < 0 for value in values.values()):
            raise ValueError(f'invalid measurement at line {index}')
        elapsed = values['idle_seconds']
        if elapsed < 7.99 or abs(values['cpu_core_pct'] - values['cpu_ms'] / elapsed / 10) > 0.03:
            raise ValueError(f'inconsistent idle interval or CPU time at line {index}')
        if not values['rtt_p50_us'] <= values['rtt_p95_us'] <= values['rtt_p99_us']:
            raise ValueError(f'inconsistent percentiles at line {index}')
        series[engine].append({key: values[key] for key in SHADOWSOCKS_IDLE_METRICS})
        count += 1
    if rounds < 1 or count != rounds * len(engines):
        raise ValueError(f'expected {rounds} complete Shadowsocks rounds for {len(engines)} engines')
    return series


def report_tcp(series, metrics=METRICS['tcp']):
    labels = dict(corduit='Corduit', concord='Concord', v2ray='V2Ray', baseline='Corduit baseline',
                  candidate='Candidate', reference='Reference')
    names = [labels.get(name, name) for name in series]
    primary, *peers = series.values()
    print('| Metric | ' + ' | '.join(names) + f' | {names[0]} wins vs ' + ' / '.join(names[1:]) + ' |')
    print('|---|' + '---:|' * (len(names) + 1))
    for key in metrics:
        scale = 2**20 if key.endswith(('_private', '_rss')) else 1
        label = key + ('_MiB' if scale > 1 else '')
        values = [[trial[key] / scale for trial in rows] for rows in series.values()]
        medians = ' | '.join(f'{median(column):,.2f}' for column in values)
        wins = [sum(winning_rounds(primary, peer, key)) for peer in peers]
        print(f'| {label} | {medians} | {" / ".join(map(str, wins))} |')


def winning_rounds(primary, peer, key):
    # Distinct transfer times can round to the same displayed rate.
    if key.endswith('_MiB_s'):
        timer = key.removesuffix('_MiB_s') + '_ns'
        if timer in primary[0]:
            key = timer
    better = operator.gt if key.endswith('_MiB_s') or key == 'requests_s' else operator.lt
    return [better(a[key], b[key]) for a, b in zip(primary, peer, strict=True)]


def report_launch_order(series, lines, metrics=(*METRICS['tcp'][:4], 'rtt_p99_us', 'cpu_ms_per_GiB')):
    """Count each same-round win under the observed relative launch order."""
    positions = {name: [] for name in series}
    for position, line in enumerate(lines):
        if match := re.match(r'round=\d+ name=(\S+) ', line):
            positions[match[1]].append(position)
    primary, *peers = series
    print(f'\n| Peer | Metric | {primary.title()} started earlier | {primary.title()} started later |')
    print('|---|---|---:|---:|')
    for peer in peers:
        earlier = [a < b for a, b in zip(positions[primary], positions[peer], strict=True)]
        for metric in metrics:
            wins = winning_rounds(series[primary], series[peer], metric)
            counts = []
            for order in (True, False):
                group = [won for first, won in zip(earlier, wins, strict=True) if first == order]
                counts.append(f'{sum(group)}/{len(group)}' if group else '-')
            print(f'| {peer} | {metric} | {counts[0]} | {counts[1]} |')


def report_round_sensitivity(series):
    """Check how much one paired round can change the aggregate throughput comparison."""
    primary, *peers = series
    rows = series[primary]
    if len(rows) < 3 or 'parallel_ns' not in rows[0]:
        return
    print(f'\n| {primary.title()} vs peer | Phase | All rounds | Lowest with one round omitted | Highest with one round omitted |')
    print('|---|---|---:|---:|---:|')
    for phase in TCP_MIB:
        key = phase + '_ns'
        if key not in rows[0]:
            continue
        times = [row[key] for row in rows]
        total = sum(times)
        for peer in peers:
            other = [row[key] for row in series[peer]]
            other_total = sum(other)
            # Both proxies transferred the same bytes. Always omit the same
            # round from both totals, even when only one proxy was slow.
            changes = [(other_total - b) / (total - a) - 1 for a, b in zip(times, other, strict=True)]
            print(f'| {peer} | {phase} | {other_total / total - 1:+.2%} | '
                  f'{min(changes):+.2%} | {max(changes):+.2%} |')


def report_parallel_pairs(series):
    primary = next(iter(series))
    print(f'\n| Eight-stream download (MiB/s) | {primary.title()} | Peer | Median difference | Minimum | Maximum |')
    print('|---|---:|---:|---:|---:|---:|')
    rates = {name: [row['parallel_MiB_s'] for row in rows] for name, rows in series.items()}
    for name, values in rates.items():
        if name == primary:
            continue
        delta = [a - b for a, b in zip(rates[primary], values, strict=True)]
        print(f"| {name} | {median(rates[primary]):,.2f} | {median(values):,.2f} | "
              f"{median(delta):+,.2f} | {min(delta):+,.2f} | {max(delta):+,.2f} |")
    if 'parallel_ns' not in series[primary][0]:
        return
    print('\n| Phase | Proxy | Total MiB | Total time (ms) | Total MiB/s | Slowest round (ms) |')
    print('|---|---|---:|---:|---:|---:|')
    for phase, size in TCP_MIB.items():
        field = phase + '_ns'
        if field not in series[primary][0]:
            continue
        for name, rows in series.items():
            times = [row[field] for row in rows]
            total = size * len(times)
            print(f'| {phase} | {name} | {total:,} | {sum(times) / 1e6:,.3f} | '
                  f'{total * 1e9 / sum(times):,.2f} | {max(times) / 1e6:,.3f} |')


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
    parser.add_argument('--process-log', type=Path, help='check the optional end-of-trial process samples')
    parser.add_argument('--start-process-log', type=Path, help='also check pre-launch samples against --process-log')
    parser.add_argument('--shutdown-log', type=Path, help='check clean Corduit exits after closing stdin')
    parser.add_argument('--rounds', type=int, help='expected rounds per release (8, or 12 with --udp-baseline)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--require-routes', action='store_true',
                      help='require native and script trials for both engines in every round')
    mode.add_argument('--route-only', action='store_true',
                      help='verify a standalone balanced comparison of native and script rules')
    mode.add_argument('--udp-baseline', action='store_true',
                      help='verify three-way UDP rounds against a previous build and Concord')
    mode.add_argument('--four-tcp', action='store_true',
                      help='verify balanced TCP rounds against Concord, mihomo and sing-box')
    mode.add_argument('--four-udp', action='store_true',
                      help='verify -Socks5Udp -AllUdpPeers samples for all four engines')
    mode.add_argument('--five-tcp', action='store_true',
                      help='verify balanced TCP rounds including V2Ray')
    mode.add_argument('--tcp-baseline', action='store_true',
                      help='verify balanced TCP rounds including a previous Corduit build')
    mode.add_argument('--tcp-pair', action='store_true', help='verify paired TCP trials of an isolated candidate')
    mode.add_argument('--tcp-recovery', action='store_true', help='verify TCP reset and half-close trials')
    mode.add_argument('--parallel-trace', action='store_true',
                      help='verify separate -TraceStages diagnostics with -ConcordOnly or -TcpPair')
    mode.add_argument('--shadowsocks-idle', action='store_true',
                      help='verify Windows trials with 400 idle Shadowsocks connections')
    args = parser.parse_args()
    if args.start_process_log and not args.process_log:
        parser.error('--start-process-log requires --process-log')
    try:
        lines = args.log.read_text(encoding='utf-8-sig').splitlines()
        busy = []
        if args.shutdown_log:
            samples = args.shutdown_log.read_text(encoding='utf-8-sig').splitlines()
            for engine, times in check_shutdown_samples(lines, samples).items():
                print(f'{engine} completed {len(times)} clean exits. Median {median(times) / 1e6:.3f} ms, '
                      f'worst {max(times) / 1e6:.3f} ms from stdin close to process exit.')
            print()
        if args.process_log:
            samples = args.process_log.read_text(encoding='utf-8-sig').splitlines()
            starts = args.start_process_log.read_text(encoding='utf-8-sig').splitlines() if args.start_process_log else None
            busy = check_process_samples(lines, samples, starts)
            boundary = 'at launch or exit' if starts is not None else 'at exit'
            print(f'Build or VM processes observed {boundary} in {len(busy)}/{len(samples)} trials.')
            for turn, engine, tools in busy:
                print(f'Round {turn}, {engine}, {tools}')
            print()
        if args.rounds is None:
            if args.udp_baseline:
                args.rounds = 12
            elif args.five_tcp or args.tcp_baseline:
                args.rounds = 10
            elif args.tcp_recovery:
                args.rounds = 10 if any(line.startswith('Corduit baseline SHA-256:') for line in lines) else 4
            elif args.shadowsocks_idle:
                args.rounds = 5 if any(line.startswith('Baseline SHA-256:') for line in lines) else 4
            else:
                args.rounds = 8
        if args.tcp_baseline or args.tcp_pair:
            series = (parse_tcp_pair(lines, args.rounds) if args.tcp_pair
                      else parse_five_tcp(lines, args.rounds, baseline=True))
            report_tcp(series)
            report_parallel_pairs(series)
            report_launch_order(series, lines)
            report_round_sensitivity(series)
            report_process_sensitivity(series, busy)
        elif args.five_tcp:
            report_tcp(parse_five_tcp(lines, args.rounds))
        elif args.tcp_recovery:
            if any(line.startswith('Corduit baseline SHA-256:') for line in lines):
                series = parse_five_tcp(lines, args.rounds, baseline=True, recovery=True)
            else:
                series = parse_four_tcp(lines, args.rounds, recovery=True)
            report_recovery(series)
            if any('failure' in trial for trials in series.values() for trial in trials):
                parser.exit(1)
            report_launch_order(series, lines, RECOVERY_TIMES)
            report_process_sensitivity(series, busy, report_recovery)
        elif args.parallel_trace:
            report_parallel_trace(parse_parallel_trace(lines, args.rounds))
        elif args.four_tcp:
            report_tcp(parse_four_tcp(lines, args.rounds))
        elif args.four_udp:
            report_tcp(parse_four_peers(lines, args.rounds, 'udp'), METRICS['udp'])
        elif args.shadowsocks_idle:
            series = parse_shadowsocks_idle(lines, args.rounds)
            report_tcp(series, SHADOWSOCKS_IDLE_METRICS)
            report_launch_order(series, lines, ('rtt_p50_us', 'rtt_p95_us', 'rtt_p99_us', 'idle_private'))
            report_process_sensitivity(series, busy, lambda rows: report_tcp(rows, SHADOWSOCKS_IDLE_METRICS))
        else:
            report(parse(lines, args.rounds, args.require_routes, args.udp_baseline,
                         route_only=args.route_only), args.udp_baseline)
    except (OSError, ValueError, KeyError) as error:
        parser.error(f'invalid relay log ({error})')
