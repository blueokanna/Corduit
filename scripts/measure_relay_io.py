#!/usr/bin/env python3
"""Compare Windows relay CPU cost and latency across five verified loopback stages."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import csv
import ctypes as ct
from datetime import datetime
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import socket
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
import time
from zipfile import ZipFile

from summarize_relay import TRIAL_PROCESSES


HOST = '127.0.0.1'
CONNECT_PENDING = {errno.EINPROGRESS, errno.EWOULDBLOCK, getattr(errno, 'WSAEWOULDBLOCK', 10035)}
CLIENT_CONNECT = 'winsock-select'
TARGET = 'corduit-relay-bench.invalid'
METHODS = {'direct': None, 'aes-128-gcm': 'corduit-bench-local',
           '2022-blake3-aes-128-gcm': 'AAECAwQFBgcICQoLDA0ODw=='}
SERVER = 'sing-box-1.14.11-windows-amd64'
SERVER_HASH = '221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6'
ARCHIVE_HASH = '8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405'
ENGINES = ('reference', 'candidate')
CONNECTIONS = 128
ECHOES = 1024
BLOCK = 64 * 1024
BLOCKS = 512
STAGES = ('connect', 'resume', 'echo', 'upload', 'download')
COUNTERS = ('cycles', 'cpu_ns')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def connect_loopback(port, timeout=10):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.setblocking(False)
        deadline = time.monotonic() + timeout
        error = client.connect_ex((HOST, port))
        if error in CONNECT_PENDING:
            remaining = max(0, deadline - time.monotonic())
            _, writable, failed = select.select([], [client], [client], remaining)
            if not (writable or failed):
                raise TimeoutError('loopback connect timed out')
            # Winsock reports a successful connect in writefds and a failure
            # in exceptfds. POSIX also reports failed connects as writable.
            if failed or os.name != 'nt':
                error = client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if failed and not error:
                    raise OSError('loopback connect failed without a socket error')
            else:
                error = 0
        if error:
            raise OSError(error, 'loopback connect failed')
        client.settimeout(timeout)
        return client
    except BaseException:
        client.close()
        raise


class Windows:
    """Read-only counters for the proxy. Only this launcher's affinity is changed."""

    def __init__(self):
        from ctypes.wintypes import BOOL, DWORD, HANDLE

        dll = ct.WinDLL('kernel32', use_last_error=True)

        def function(name, result, *args):
            f = getattr(dll, name)
            f.restype, f.argtypes = result, args

            def call(*values):
                value = f(*values)
                if not value:
                    raise ct.WinError(ct.get_last_error())
                return value
            return call

        mask = ct.POINTER(ct.c_size_t)
        self.open = function('OpenProcess', HANDLE, DWORD, BOOL, DWORD)
        self.close = function('CloseHandle', BOOL, HANDLE)
        self.cycles = function('QueryProcessCycleTime', BOOL, HANDLE, ct.POINTER(ct.c_uint64))
        self.times = function('GetProcessTimes', BOOL, HANDLE, *([ct.POINTER(ct.c_uint64)] * 4))
        self.get_mask = function('GetProcessAffinityMask', BOOL, HANDLE, mask, mask)
        self.set_mask = function('SetProcessAffinityMask', BOOL, HANDLE, ct.c_size_t)

    def mask(self, handle):
        current, system = ct.c_size_t(), ct.c_size_t()
        self.get_mask(handle, ct.byref(current), ct.byref(system))
        return current.value

    @contextmanager
    def affinity(self, mask):
        current = self.mask(-1)
        self.set_mask(-1, mask)
        try:
            require(self.mask(-1) == mask, 'unexpected parent affinity')
            yield
        finally:
            self.set_mask(-1, current)

    def sample(self, handle):
        # GetProcessIoCounters does not reliably count Winsock transfers. Keep
        # cycle counts separate from CPU time, which is reported in 100 ns ticks.
        cycles = ct.c_uint64()
        times = [ct.c_uint64() for _ in range(4)]
        self.cycles(handle, ct.byref(cycles))
        self.times(handle, *(ct.byref(t) for t in times))
        return [cycles.value, (times[2].value + times[3].value) * 100]


def listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(10)
        sock.bind((HOST, 0))
        sock.listen()
        return sock
    except BaseException:
        sock.close()
        raise


@contextmanager
def launch(win, exe, directory, mask, method, backend=None, *, server=False):
    with listener() as probe:
        port = probe.getsockname()[1]
    args = [exe, '--serve', str(port)]
    if method != 'direct':
        if server:
            profile = dict(log=dict(level='error'),
                           inbounds=[dict(type='shadowsocks', listen=HOST, listen_port=port,
                                          method=method, password=METHODS[method], network='tcp')],
                           outbounds=[dict(type='direct', tag='direct')],
                           route=dict(rules=[dict(domain=TARGET, action='route', outbound='direct',
                                                  override_address=HOST), dict(action='reject')]))
            args = [exe, 'run', '-c', 'bench.json']
        else:
            profile = dict(general=dict(mode='rule', log_level='warn'),
                           inbounds=[dict(type='socks5', tag='bench', listen=HOST, port=port)],
                           outbounds=[dict(type='direct', tag='DIRECT'),
                                      dict(type='shadowsocks', tag='ss', server=HOST, port=backend,
                                           cipher=method, password=METHODS[method], udp=False)],
                           rules=[dict(type='match', outbound='ss')])
            args = [exe, '--serve-profile', 'bench.json']
        (directory / 'bench.json').write_text(json.dumps(profile), encoding='ascii')
    env = dict(SystemRoot=os.environ['SystemRoot'], PATH=str(Path(os.environ['SystemRoot']) / 'System32'))
    env.update(dict.fromkeys(('USERPROFILE', 'HOME', 'TEMP', 'TMP', 'APPDATA', 'LOCALAPPDATA', 'XDG_CONFIG_HOME'),
                             str(directory)))
    child = None
    try:
        with win.affinity(mask):
            child = subprocess.Popen(args, env=env, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        handle = win.open(0x1000, False, child.pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        try:
            require(win.mask(handle) == mask, 'unexpected child affinity')
            end = time.monotonic() + 10
            while child.poll() is None:
                try:
                    with socket.create_connection((HOST, port), timeout=0.1):
                        break
                except OSError:
                    if time.monotonic() >= end:
                        raise TimeoutError('loopback listener startup timed out') from None
                    time.sleep(0.01)
            require(child.poll() is None, 'listener exited during startup')
            yield port, handle
            require(child.poll() is None, 'listener exited during measurements')
            if not server:
                child.stdin.close()
                require(child.wait(timeout=10) == 0, 'proxy shutdown failed')
        finally:
            win.close(handle)
    finally:
        if child is not None:
            child.stdin.close()
            if child.poll() is None:
                child.kill()
            child.wait()


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError('unexpected EOF in loopback trial')
        data.extend(part)
    return data


def echo(pair, marker):
    client, server = pair
    begin = time.perf_counter_ns()
    client.sendall(marker)
    require(receive(server, 1) == marker, 'incorrect uplink byte')
    server.sendall(marker)
    require(receive(client, 1) == marker, 'incorrect downlink byte')
    return time.perf_counter_ns() - begin


def tunnel(stack, proxy, destination, method):
    address = b'\x01\x7f\0\0\x01' if method == 'direct' else bytes([3, len(TARGET)]) + TARGET.encode('ascii')
    request = b'\x05\x01\0' + address + destination.getsockname()[1].to_bytes(2, 'big')
    begin = time.perf_counter_ns()
    client = stack.enter_context(connect_loopback(proxy))
    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    client.sendall(b'\x05\x01\0')
    require(receive(client, 2) == b'\x05\0', 'SOCKS5 negotiation failed')
    client.sendall(request)
    header = receive(client, 4)
    require(header[:3] == b'\x05\0\0' and header[3] in (1, 3, 4), 'SOCKS5 CONNECT failed')
    size = receive(client, 1)[0] if header[3] == 3 else {1: 4, 4: 16}[header[3]]
    receive(client, size + 2)
    # The remote server may wait for the first payload before connecting.
    client.sendall(b'\xa5')
    server = stack.enter_context(destination.accept()[0])
    server.settimeout(10)
    server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    require(receive(server, 1) == b'\xa5', 'wrong initial upload')
    server.sendall(b'\x5a')
    require(receive(client, 1) == b'\x5a', 'wrong initial download')
    return (client, server), time.perf_counter_ns() - begin


def bulk(sender, receiver, marker):
    def block(index):
        return index.to_bytes(4, 'little') + bytes([(index ^ marker) & 255]) * (BLOCK - 4)

    def send():
        for i in range(BLOCKS):
            sender.sendall(block(i))

    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(send)
        for i in range(BLOCKS):
            require(receive(receiver, BLOCK) == block(i), f'wrong payload at block {i}')
        pending.result()


def measure(win, handle, proxy, method):
    results = {}

    @contextmanager
    def stage(name):
        before = win.sample(handle)
        start = time.perf_counter_ns()
        samples = []
        yield samples
        elapsed = time.perf_counter_ns() - start
        after = win.sample(handle)
        results[name] = dict(elapsed_ns=elapsed, samples_ns=samples,
                             **{k: b - a for k, a, b in zip(COUNTERS, before, after, strict=True)})

    with ExitStack() as stack:
        dest = stack.enter_context(listener())
        pairs = []
        with stage('connect') as samples:
            for _ in range(CONNECTIONS):
                pair, elapsed = tunnel(stack, proxy, dest, method)
                pairs.append(pair)
                samples.append(elapsed)
        time.sleep(1)
        with stage('resume') as samples:
            for i, pair in enumerate(pairs):
                samples.append(echo(pair, bytes([i])))
        for i in range(32):
            echo(pairs[0], bytes([i]))
        with stage('echo') as samples:
            for i in range(ECHOES):
                samples.append(echo(pairs[0], bytes([i % 256])))
        with stage('upload'):
            bulk(*pairs[0], 0)
        with stage('download'):
            bulk(*reversed(pairs[0]), 255)
    return results


def observe():
    tasklist = Path(os.environ['SystemRoot']) / 'System32' / 'tasklist.exe'
    listing = subprocess.check_output([tasklist, '/NH', '/FO', 'CSV'], timeout=30)
    rows = csv.reader(listing.decode('mbcs', 'replace').splitlines())
    names = (row[0].lower().removesuffix('.exe') for row in rows if row)
    return dict(stamp=datetime.now().astimezone().isoformat(), tools=sorted(n for n in names if n in TRIAL_PROCESSES))


def order(rounds):
    for n in range(1, rounds + 1):
        for method in METHODS:
            for engine in ENGINES if n % 2 else reversed(ENGINES):
                yield n, method, engine


def record(args):
    win = Windows()
    with TemporaryDirectory() as root, args.log.open('x', encoding='utf-8', newline='\n') as log:
        def write(row):
            log.write(json.dumps(row, separators=(',', ':')) + '\n')
            log.flush()

        root = Path(root).resolve()
        programs = {}
        for name in ENGINES:
            programs[name] = root / (name + '.exe')
            data = getattr(args, name).read_bytes()
            programs[name].write_bytes(data)
            require(sha256(programs[name].read_bytes()).digest() == sha256(data).digest(), 'relay copy mismatch')
        hashes = {k: sha256(v.read_bytes()).hexdigest() for k, v in programs.items()}
        require(len(set(hashes.values())) == 2, 'identical relay builds')
        archive = args.assets / (SERVER + '.zip')
        peer = root / 'sing-box.exe'
        with archive.open('rb') as bundle:
            require(sha256(bundle.read()).hexdigest() == ARCHIVE_HASH, 'unexpected server archive')
            with ZipFile(bundle) as z:
                peer.write_bytes(z.read(SERVER + '/sing-box.exe'))
        require(sha256(peer.read_bytes()).hexdigest() == SERVER_HASH, 'unexpected server executable')
        write(dict(**hashes, server=SERVER_HASH, proxy_mask=args.proxy_mask, driver_mask=args.driver_mask,
                    connections=CONNECTIONS, echoes=ECHOES, bulk_bytes=BLOCK * BLOCKS,
                    client_connect=CLIENT_CONNECT))
        with win.affinity(args.driver_mask):
            for n, method, engine in order(args.rounds):
                trial = dict(round=n, method=method, engine=engine, start=observe())
                try:
                    with ExitStack() as stack:
                        backend = None
                        if method != 'direct':
                            directory = Path(stack.enter_context(TemporaryDirectory(dir=root)))
                            backend, _ = stack.enter_context(launch(win, peer, directory, args.driver_mask,
                                                                     method, server=True))
                        directory = Path(stack.enter_context(TemporaryDirectory(dir=root)))
                        port, handle = stack.enter_context(launch(win, programs[engine], directory,
                                                                  args.proxy_mask, method, backend))
                        trial['stages'] = measure(win, handle, port, method)
                    trial['exit'] = 0
                except BaseException as error:
                    trial['failure'] = type(error).__name__
                    raise
                finally:
                    trial['end'] = observe()
                    write(trial)
        for name, exe in programs.items():
            require(sha256(exe.read_bytes()).hexdigest() == hashes[name], 'relay changed during measurement')
        require(sha256(peer.read_bytes()).hexdigest() == SERVER_HASH, 'server changed during measurement')


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


def parse(lines, rounds):
    require(rounds >= 1 and len(lines) == 1 + 2 * len(METHODS) * rounds, 'incomplete comparison')
    header, *trials = [json.loads(line, object_pairs_hook=unique) for line in lines]
    fields = {*ENGINES, 'server', 'proxy_mask', 'driver_mask', 'connections', 'echoes', 'bulk_bytes'}
    require(isinstance(header, dict) and set(header) - {'client_connect'} == fields
            and ('client_connect' not in header or header['client_connect'] == CLIENT_CONNECT)
            and all(isinstance(header[k], str) and re.fullmatch('[0-9a-f]{64}', header[k]) for k in ENGINES)
            and header['reference'] != header['candidate'] and header['server'] == SERVER_HASH
            and header['connections'] == CONNECTIONS and header['echoes'] == ECHOES
            and header['bulk_bytes'] == BLOCK * BLOCKS, 'wrong driver workload or binaries')
    masks = [header[k] for k in ('proxy_mask', 'driver_mask')]
    require(all(type(m) is int and 0 < m < 2**64 for m in masks) and not masks[0] & masks[1], 'invalid masks')
    previous = None
    for (n, method, engine), row in zip(order(rounds), trials, strict=True):
        require(isinstance(row, dict) and set(row) == {'round', 'method', 'engine', 'start', 'end', 'stages', 'exit'}
                and type(row['round']) is int and type(row['exit']) is int and isinstance(row['stages'], dict)
                and (row['round'], row['method'], row['engine'], row['exit']) == (n, method, engine, 0)
                and set(row['stages']) == set(STAGES), 'invalid trial or launch order')
        for key in ('start', 'end'):
            boundary = row[key]
            require(isinstance(boundary, dict) and set(boundary) == {'stamp', 'tools'}
                    and isinstance(boundary['stamp'], str) and isinstance(boundary['tools'], list)
                    and all(isinstance(t, str) and t in TRIAL_PROCESSES for t in boundary['tools']),
                    'invalid process sample')
            stamp = datetime.fromisoformat(boundary['stamp'])
            require(stamp.tzinfo and (previous is None or stamp >= previous), 'invalid process sample time')
            previous = stamp
        for key, stage in row['stages'].items():
            count = {'connect': CONNECTIONS, 'resume': CONNECTIONS, 'echo': ECHOES}.get(key, 0)
            require(isinstance(stage, dict) and set(stage) == {*COUNTERS, 'elapsed_ns', 'samples_ns'}
                    and isinstance(stage['samples_ns'], list) and len(stage['samples_ns']) == count
                    and all(type(stage[k]) is int and 0 <= stage[k] < 2**64 for k in COUNTERS)
                    and type(stage['elapsed_ns']) is int and 0 < stage['elapsed_ns'] < 2**64
                    and all(type(t) is int and t > 0 for t in stage['samples_ns'])
                    and sum(stage['samples_ns']) <= stage['elapsed_ns'], f'inconsistent {key} sample')
    return header, trials


def percentile(stage, rank):
    values = sorted(stage['samples_ns'])
    return values[(len(values) * rank + 99) // 100 - 1]


def report(trials):
    for method in METHODS:
        group = [r for r in trials if r['method'] == method]
        busy = sum(bool(r['start']['tools'] or r['end']['tools']) for r in group)
        print(f'{method} with compiler or VM observations in {busy}/{len(group)} trials')
        for phase in STAGES:
            pairs = [[r['stages'][phase] for r in group if r['engine'] == e] for e in ENGINES]
            for name, column in zip(ENGINES, pairs, strict=True):
                cycles = median(v['cycles'] for v in column)
                cpu = median(v['cpu_ns'] for v in column) / 1e6
                if column[0]['samples_ns']:
                    q = [median(percentile(v, p) for v in column) / 1e3 for p in (50, 95, 99)]
                    result = 'P50/P95/P99 us ' + '/'.join(f'{t:.2f}' for t in q)
                else:
                    mib = BLOCK * BLOCKS / 2**20
                    ns = [v['elapsed_ns'] for v in column]
                    total = mib * len(ns) * 1e9 / sum(ns)
                    result = f'median/aggregate MiB/s {median(mib * 1e9 / t for t in ns):.2f}/{total:.2f}'
                print(f'  {phase} {name} cycles {cycles:,.0f} CPU ms {cpu:.2f} {result}')
            for key in ('cycles', 'p99' if pairs[0][0]['samples_ns'] else 'elapsed_ns'):
                values = [[percentile(v, 99) if key == 'p99' else v[key] for v in col] for col in pairs]
                wins = [a > b for a, b in zip(*values, strict=True)]
                print(f'  {phase} {key} candidate wins {sum(wins)}/{len(wins)} '
                      f'first {sum(wins[1::2])}/{len(wins[1::2])} second {sum(wins[::2])}/{len(wins[::2])}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--rounds', type=int, default=6)
    for key in (*ENGINES, 'assets'):
        parser.add_argument('--' + key, type=Path)
    parser.add_argument('--proxy-mask', type=int, default=255)
    parser.add_argument('--driver-mask', type=int, default=65280)
    args = parser.parse_args()
    inputs = [args.reference, args.candidate, args.assets]
    if any(inputs):
        if os.name != 'nt' or not all(inputs) or not 1 <= args.rounds <= 100:
            parser.error('recording requires Windows, two relay builds, release assets and 1 to 100 rounds')
        if not (0 < args.proxy_mask < 2**64 and 0 < args.driver_mask < 2**64 and not args.proxy_mask & args.driver_mask):
            parser.error('use disjoint non-zero processor masks')
        record(args)
    header, trials = parse(args.log.read_text(encoding='utf-8').splitlines(), args.rounds)
    print(f"Client connect method {header.get('client_connect', 'socket.create_connection')}")
    report(trials)


if __name__ == '__main__':
    main()
