"""Exercise a real disposable profile worker, including loss of its parent."""

import argparse
import json
from pathlib import Path
import struct
import subprocess


# Identity guest exporting memory, alloc and transform. The loop variant never
# returns from transform. Both are self-contained and have no host imports.
IDENTITY = bytes.fromhex(
    '0061736d01000000010c0260017f017f60027f7f017e'
    '03030200010503010001071e03066d656d6f7279020005616c6c6f630000'
    '097472616e73666f726d00010a0c02040041000b05002001ad0b'
)
LOOP = IDENTITY[:-14] + bytes.fromhex('0a1002040041000b090003400c000b42000b')
PROFILE = {'rules': ['DOMAIN,example.org,REJECT', 'MATCH,DIRECT']}


def check(executable, module, profile, expected):
    source = json.dumps(profile).encode()
    command = [executable, '--reviewed-stdio-v1']
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as worker:
        try:
            worker.stdin.write(struct.pack('<II', len(module), len(source)) + module + source)
            worker.stdin.flush()
            if module == LOOP:
                try:
                    worker.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    worker.stdin.close()
                else:
                    raise RuntimeError('Unbounded worker exited before losing its parent')
            code = worker.wait(timeout=10)
            output = worker.stdout.read()
            if code != expected or worker.stderr.read():
                raise RuntimeError(f'Unexpected worker outcome, exit {code}, expected {expected}')
            if (code and output) or (not code and json.loads(output) != profile):
                raise RuntimeError('Worker emitted unexpected profile data')
        finally:
            if worker.poll() is None:
                worker.kill()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('worker', type=Path)
    path = parser.parse_args().worker.resolve(strict=True)
    check(path, IDENTITY, PROFILE, 0)
    check(path, IDENTITY, {'rules': ['MATCH,missing']}, 4)
    check(path, LOOP, PROFILE, 3)
    check(path, IDENTITY, PROFILE, 0)
    print('Worker preserved Clash JSON, rejected invalid output and stopped on parent EOF')
