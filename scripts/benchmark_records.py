#!/usr/bin/env python3
"""Replay the published benchmark checks against the original records."""

from functools import cache
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory, TemporaryFile


ROOT = Path(__file__).resolve().parents[1]
HISTORY = 'f08fd6d11a11d13a25adf496866370d4129021fa'
RECOVERY = ROOT / 'benches' / 'records' / '2026-12-30-recovery'
HISTORY_DIRECTORY = 'CORDUIT_BENCHMARK_HISTORY'
_directory = None


@cache
def historical_relay():
    if directory := os.environ.get(HISTORY_DIRECTORY):
        return Path(directory).resolve(strict=True)

    global _directory
    _directory = TemporaryDirectory(prefix='corduit-benchmark-history-')
    with TemporaryFile() as stream:
        subprocess.run(['git', 'archive', '--format=tar', HISTORY, 'benches/relay'],
                       cwd=ROOT, stdout=stream, check=True)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            archive.extractall(_directory.name, filter='data')
    return Path(_directory.name) / 'benches' / 'relay'


def main():
    history = historical_relay()
    env = dict(os.environ, **{HISTORY_DIRECTORY: str(history)})
    subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts', '-p', 'test_*.py'],
                   cwd=ROOT, env=env, check=True)

    def summarize(record, mode, rounds, boundaries=False):
        path = history / record
        args = [str(path.with_suffix('.txt')), mode, '--rounds', str(rounds)]
        if boundaries:
            for name, flag in (('starts', '--start-process-log'), ('processes', '--process-log'),
                               ('shutdown', '--shutdown-log')):
                args += [flag, str(path.with_name(f'{path.name}-{name}.txt'))]
        subprocess.run([sys.executable, 'scripts/summarize_relay.py', *args], cwd=ROOT, check=True)

    prefix = 'windows-x64-2026-12-'
    summarize(prefix + '27-relay-followup-tcp', '--tcp-baseline', 5)
    summarize(prefix + '27-relay-followup-shadowsocks', '--shadowsocks-idle', 5)
    summarize(prefix + '28-prefix-index-tcp', '--tcp-baseline', 5, boundaries=True)
    summarize(prefix + '28-prefix-index-udp', '--udp-baseline', 6)
    for name in ('tcp', 'tcp-repeat'):
        summarize(prefix + f'28-tun-dns-{name}', '--tcp-baseline', 5, boundaries=True)
    summarize(prefix + '28-tun-dns-udp', '--udp-baseline', 6, boundaries=True)


if __name__ == '__main__':
    main()
