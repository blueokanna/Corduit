#!/usr/bin/env python3
"""Count TCP reads for fully queued SOCKS5 requests and Shadowsocks records."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from benchmark_records import historical_relay

ROOT = Path(__file__).resolve().parents[1]
MODULE = Path(__file__).with_name('relay_read_counts.rs')
BUILDS = ('guarded', 'framing')
CASES = ('ipv4', 'ipv6', 'domain', 'aead2017', 'sip022')
SAMPLES = 128


def digest(root):
    paths = ['Cargo.toml', 'Cargo.lock'] + sorted(
        p.relative_to(root).as_posix() for folder in ('src', 'benches') for p in (root / folder).rglob('*.rs'))
    manifest = ''.join(f'{sha256((root / name).read_bytes()).hexdigest()}  {name}\n' for name in paths)
    return sha256(manifest.encode()).hexdigest()


def module():
    return MODULE.read_text(encoding='utf-8').encode()


def prepare(project, name):
    # Apply each historical patch independently to a disposable source copy.
    project.mkdir()
    for directory in ('src', 'examples', 'tests', 'include'):
        shutil.copytree(ROOT / directory, project / directory)
    for file in ('Cargo.toml', 'Cargo.lock', 'README.md', 'README.zh-CN.md', 'LICENSE'):
        shutil.copyfile(ROOT / file, project / file)
    for path in (ROOT / 'benches').rglob('*.rs'):
        dest = project / path.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
    if name != 'current':
        if name not in BUILDS:
            raise ValueError('unknown relay build')
        patch = historical_relay() / f'2026-12-28-{name}-flow-control.patch'
        # The archived patches use LF. A Windows checkout may have converted
        # those source files to CRLF. Normalize only their disposable copies.
        touched = set(re.findall(r'^--- a/(.+)$', patch.read_text(encoding='utf-8'), re.M))
        for src in [project / 'Cargo.lock', *(project / 'src').rglob('*.rs')]:
            if src.relative_to(project).as_posix() in touched:
                src.write_bytes(src.read_bytes().replace(b'\r\n', b'\n'))
        subprocess.run(['git', '-c', 'core.autocrlf=false', 'apply', patch], cwd=project, check=True)
    before = digest(project)
    inbound = project / 'src/engine/inbound'
    with (inbound / 'socks5.rs').open('ab') as stream:
        stream.write(b'\n#[cfg(test)]\n#[path = "relay_read_counts.rs"]\nmod relay_read_counts;\n')
    with (inbound / MODULE.name).open('xb') as stream:
        stream.write(module())
    return before, digest(project)


def record(builds=BUILDS):
    lines = [f'module_sha256={sha256(module()).hexdigest()}']
    with TemporaryDirectory() as temp:
        for name in builds:
            project = Path(temp) / name
            before, after = prepare(project, name)
            env = dict(os.environ, CARGO_TARGET_DIR=str(project / 'target'), CARGO_INCREMENTAL='0',
                       CARGO_PROFILE_TEST_DEBUG='0', CARGO_PROFILE_DEV_DEBUG='0', RUST_MIN_STACK='16777216',
                       RUSTFLAGS='-D warnings')
            command = ['cargo', 'test', '--offline', '--locked', '--lib', '--all-features', '--',
                       'relay_read_counts::', '--nocapture', '--test-threads=1', '--color=never']
            text = subprocess.check_output(command, cwd=project, env=env, encoding='utf-8')
            if 'test result: ok. 2 passed; 0 failed;' not in text or digest(project) != after:
                raise ValueError(f'incomplete measurement or changed sources for {name}')
            lines.append(f'program={name} original_sha256={before} instrumented_sha256={after}')
            lines.extend(re.findall(r'path=\w+ samples=\d+ reads=\d+', text))
    return lines


def parse(lines, builds=BUILDS):
    if (len(lines) != 1 + (1 + len(CASES)) * len(builds)
            or lines[0] != f'module_sha256={sha256(module()).hexdigest()}'):
        raise ValueError('incomplete comparison or changed test module')
    rows = iter(lines[1:])
    results = {case: [] for case in CASES}
    sources = set()
    for name in builds:
        header = re.fullmatch(rf'program={name} original_sha256=([a-f0-9]{{64}}) instrumented_sha256=([a-f0-9]{{64}})',
                              next(rows))
        if not header or len(sources.union(header.groups())) != len(sources) + 2:
            raise ValueError(f'invalid or repeated source identity for {name}')
        sources.update(header.groups())
        pending = set(CASES)
        for _ in CASES:
            row = re.fullmatch(rf'path=(\w+) samples={SAMPLES} reads=([1-9]\d*)', next(rows))
            if not row or row[1] not in pending or not SAMPLES <= int(row[2]) < 2**64:
                raise ValueError(f'invalid or repeated read count for {name}')
            pending.remove(row[1])
            results[row[1]].append(int(row[2]))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--record', action='store_true', help='requires cached locked dependencies')
    parser.add_argument('--current', action='store_true', help='use the current source without a restoration patch')
    args = parser.parse_args()
    builds = ('current',) if args.current else BUILDS
    try:
        if args.record and args.log.exists():
            parser.error('choose a new log path')
        data = record(builds) if args.record else args.log.read_text(encoding='utf-8').splitlines()
        counts = parse(data, builds)
        if args.record:
            with args.log.open('x', encoding='utf-8', newline='\n') as output:
                output.write('\n'.join(data) + '\n')
        print('case samples', *(f'{name}_reads' for name in builds))
        for case, pair in counts.items():
            print(case, SAMPLES, *pair)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
