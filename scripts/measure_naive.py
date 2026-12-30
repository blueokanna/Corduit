#!/usr/bin/env python3
"""Measure the current NaiveProxy receive path in a private release test build."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DRIVERS = ROOT / 'benches/relay/Code'


def stage(project):
    # Keep the counting allocator and access to internal buffers out of the
    # normal library and its tests. Include uncommitted sources in this run.
    for name in ('Cargo.toml', 'Cargo.lock', 'README.md', 'README.zh-CN.md'):
        shutil.copyfile(ROOT / name, project / name)
    for name in ('src', 'examples'):
        shutil.copytree(ROOT / name, project / name)
    (project / 'benches').mkdir()
    for bench in (ROOT / 'benches').glob('*.rs'):
        shutil.copyfile(bench, project / 'benches' / bench.name)
    source = project / 'src/engine/outbound/naive/input.rs'
    with source.open('a', encoding='utf-8') as output:
        output.write('\n#[cfg(test)]\nmod measurements;\n')
    module = source.with_suffix('')
    module.mkdir(exist_ok=True)
    shutil.copyfile(DRIVERS / 'naive_receive.rs', module / 'measurements.rs')
    shutil.copyfile(DRIVERS / 'allocation_counter.rs', module / 'allocation_counter.rs')
    digest = hashlib.sha256()
    for path in sorted(project.rglob('*')):
        if path.is_file() and 'benches' not in path.relative_to(project).parts:
            digest.update(path.relative_to(project).as_posix().encode() + b'\0')
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--loopback', action='store_true', help='also use CORDUIT_SING_BOX for TLS and QUIC')
    args = parser.parse_args()
    env = dict(os.environ, CARGO_INCREMENTAL='0')
    target = Path(env.get('CARGO_TARGET_DIR', ROOT / 'target/naive-measurements')).resolve()
    env['CARGO_TARGET_DIR'] = str(target)
    env.setdefault('CARGO_BUILD_JOBS', '1')
    env.pop('CORDUIT_MEASURE_LOOPBACK', None)
    if args.loopback:
        peer = Path(env.get('CORDUIT_SING_BOX', ''))
        if not peer.is_file():
            parser.error('set CORDUIT_SING_BOX to a local sing-box executable with Naive support')
        env['CORDUIT_SING_BOX'] = str(peer.resolve())
        env['CORDUIT_MEASURE_LOOPBACK'] = '1'
        subprocess.run([str(peer.resolve()), 'version'], check=True)
    subprocess.run(['rustc', '-Vv'], check=True)
    (ROOT / 'target').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='naive-', dir=ROOT / 'target') as tmp:
        project = Path(tmp)
        print('source_sha256', stage(project), flush=True)
        test = 'engine::outbound::naive::input::measurements::receive'
        command = ['cargo', 'test', '--release', '--locked', '--no-default-features', '--features',
                   'quic', '--lib', '--', '--exact', test, '--nocapture', '--test-threads=1']
        result = subprocess.run(command, cwd=project, env=env, stdout=subprocess.PIPE, encoding='utf-8')
        print(result.stdout, end='')
        result.check_returncode()
        if 'test result: ok. 1 passed;' not in result.stdout:
            parser.error('the receive benchmark did not run')


if __name__ == '__main__':
    main()
