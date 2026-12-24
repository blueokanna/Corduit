#!/usr/bin/env python3
"""Record or verify paired Windows SolidTCP trials with alternating process order."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import re
from statistics import median
import subprocess


ENGINES = ('base', 'candidate')
MEMORY = tuple(f'{at}_{unit}' for unit in ('rss', 'private')
               for at in ('warm', 'idle', 'loaded', 'closed'))
FIELDS = (*MEMORY, 'delta_private', 'connections', 'echo_bytes_per_direction', 'elapsed_ms', 'cpu_ms')


def order(rounds):
    for i in range(rounds):
        for name in ENGINES if i % 2 == 0 else reversed(ENGINES):
            yield i + 1, name


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate field {key}')
        result[key] = value
    return result


def parse(lines, rounds):
    if rounds < 1 or len(lines) != 1 + 2 * rounds:
        raise ValueError(f'expected {rounds} complete pairs')
    hashes, *rows = [json.loads(line, object_pairs_hook=unique) for line in lines]
    if (not isinstance(hashes, dict) or set(hashes) != set(ENGINES)
            or not all(isinstance(h, str) and re.fullmatch('[a-f0-9]{64}', h) for h in hashes.values())
            or hashes['base'] == hashes['candidate']):
        raise ValueError('expected two distinct SHA-256 digests')
    samples = {name: [] for name in ENGINES}
    for (number, engine), row in zip(order(rounds), rows, strict=True):
        if (not isinstance(row, dict) or set(row) != {'engine', 'round', *FIELDS}
                or row['engine'] != engine or type(row['round']) is not int or row['round'] != number):
            raise ValueError(f'unexpected fields or order in round {number}')
        if any(not isinstance(row[k], str) or not re.fullmatch('-?[0-9]+', row[k]) for k in FIELDS):
            raise ValueError(f'non-integer measurement in round {number}')
        values = {k: int(row[k]) for k in FIELDS}
        if (values['connections'] != 128 or values['echo_bytes_per_direction'] != 16 * 1024**2
                or values['elapsed_ms'] <= 0 or values['cpu_ms'] < 0
                or min(values[k] for k in MEMORY) <= 0
                or values['delta_private'] != values['idle_private'] - values['warm_private']):
            raise ValueError(f'invalid workload or measurement in round {number}')
        samples[engine].append(values)
    return samples


def digest(path):
    with path.open('rb') as binary:
        return file_digest(binary, 'sha256').hexdigest()


def record(binaries, rounds):
    if rounds < 1:
        raise ValueError('expected at least one pair')
    hashes = {name: digest(path) for name, path in binaries.items()}
    if hashes['base'] == hashes['candidate']:
        raise ValueError('identical executables')
    lines = [json.dumps(hashes)]
    for number, name in order(rounds):
        output = subprocess.check_output([binaries[name], '--solidtcp'], text=True, timeout=120)
        line, = [s for s in output.splitlines() if 'connections=' in s]
        fields = unique(field.split('=', 1) for field in line.split())
        if fields.keys() != set(FIELDS):
            raise ValueError(f'unexpected driver output in round {number}')
        lines.append(json.dumps(dict(engine=name, round=number, **fields)))
    if hashes != {name: digest(path) for name, path in binaries.items()}:
        raise ValueError('an executable changed during the run')
    return lines


def report(samples):
    print('| Metric | Base | Candidate | Median paired delta | Min delta | Max delta |')
    print('|---|---:|---:|---:|---:|---:|')
    for key in ('elapsed_ms', 'cpu_ms', *MEMORY, 'delta_private'):
        base, candidate = [[row[key] for row in samples[name]] for name in ENGINES]
        delta = [b - a for a, b in zip(base, candidate, strict=True)]
        print(f'| {key} | {median(base):,.1f} | {median(candidate):,.1f} | '
              f'{median(delta):+,.1f} | {min(delta):+,} | {max(delta):+,} |')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--rounds', type=int, default=8)
    parser.add_argument('--record', nargs=2, type=Path, metavar=('BASE', 'CANDIDATE'),
                        help='run two relay executables and create a new log')
    args = parser.parse_args()
    try:
        if args.record:
            if args.log.exists():
                parser.error('choose a new log path')
            lines = record(dict(zip(ENGINES, (p.resolve() for p in args.record), strict=True)), args.rounds)
            samples = parse(lines, args.rounds)
            with args.log.open('x', encoding='utf-8', newline='\n') as log:
                log.write('\n'.join(lines) + '\n')
        else:
            samples = parse(args.log.read_text(encoding='utf-8-sig').splitlines(), args.rounds)
        report(samples)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
