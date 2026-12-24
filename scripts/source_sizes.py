#!/usr/bin/env python3
"""Report physical Rust source lines for a review, including in-file tests."""

import argparse
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def baseline(ref):
    commit = git('rev-parse', '--verify', '--end-of-options', ref + '^{commit}').strip().decode('ascii')
    entries = git('grep', '-c', '-I', '-z', '--full-name', '-e', '^', commit, '--', 'src/*.rs')
    counts = {}
    while entries:
        path, _, rest = entries.partition(b'\0')
        count, _, entries = rest.partition(b'\n')
        counts[path.split(b':', 1)[1]] = int(count)
    return counts


def working_tree():
    names = git('ls-files', '-co', '--exclude-standard', '-z', '--', 'src/*.rs')
    counts = {}
    for name in names.split(b'\0'):
        path = ROOT / name.decode('utf-8', 'surrogateescape')
        if not name or path.is_symlink() or not path.is_file():
            continue
        with path.open('rb') as source:
            counts[name] = sum(1 for _ in source)
    return counts


def report(before, after):
    total = sum(after.values())
    print('### Rust source size under `src/`\n')
    print(f'{len(after)} files, {total:,} physical lines ({total - sum(before.values()):+,}). '
          'Counts include comments, blank lines and tests.\n')
    print('| Largest files | Lines | Change |\n| --- | ---: | ---: |')
    for path, count in sorted(after.items(), key=lambda pair: (-pair[1], pair[0]))[:15]:
        # File names come from the reviewed change. Keep them out of Markdown syntax.
        label = re.sub(r'[^a-zA-Z0-9._/-]', '?', path.decode('utf-8', 'replace'))
        change = f'{count - before[path]:+,}' if path in before else 'new'
        print(f'| `{label}` | {count:,} | {change} |')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', default='HEAD', help='Git revision to compare with the working tree')
    report(baseline(parser.parse_args().base), working_tree())
