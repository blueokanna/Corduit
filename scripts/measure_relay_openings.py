#!/usr/bin/env python3
"""Locate slow client opens on Windows loopback, with and without SOCKS5."""

import argparse
from contextlib import ExitStack
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import socket
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from measure_relay_io import (CONNECTIONS, CONNECT_PENDING, HOST, TRIAL_PROCESSES, Windows,
                              connect_loopback, launch, listener, observe, receive, require, unique)


ORDER = ('tcp', 'guarded', 'framing')
STAGES = ['connect', 'greeting', 'request', 'send', 'accept', 'receive', 'reply']
SPLIT = ['resolve', 'socket', *STAGES]
NONBLOCKING = ['resolve', 'socket', 'connect_ex', 'writable', 'status', *STAGES[1:]]
COMPLETION_SPLIT = [*NONBLOCKING[:4], 'so_error', 'getpeername', 'settimeout', *STAGES[1:]]
WINSOCK_SELECT = ['winsock_connect', *STAGES[1:]]


def order():
    for n, names in enumerate((ORDER, ORDER[::-1]), 1):
        for name in names:
            yield n, name


def finish_connect(client, address, times, split_status=False):
    result = client.connect_ex(address)
    times.append(perf_counter_ns())
    if result in CONNECT_PENDING:
        _, writable, failed = select.select([], [client], [client], 10)
        if not writable and not failed:
            raise TimeoutError('loopback connect timed out')
    elif result:
        raise OSError(result, 'loopback connect failed')
    times.append(perf_counter_ns())
    error = client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if error:
        raise OSError(error, 'loopback connect completion failed')
    if split_status:
        times.append(perf_counter_ns())
    require(client.getpeername() == address, 'wrong loopback peer')
    if split_status:
        times.append(perf_counter_ns())
    client.settimeout(10)


def opening(stack, proxy, target, marker, columns):
    port = target.getsockname()[1]
    request = b'\x05\x01\0\x01\x7f\0\0\x01' + port.to_bytes(2, 'big')
    endpoint = (HOST, proxy or port)
    times = [perf_counter_ns()]
    if columns == WINSOCK_SELECT:
        client = stack.enter_context(connect_loopback(endpoint[1]))
    elif columns != STAGES:
        nonblocking = columns in (NONBLOCKING, COMPLETION_SPLIT)
        # The same path as create_connection for a single numeric IPv4 destination.
        [(family, kind, proto, _, address)] = socket.getaddrinfo(*endpoint, 0, socket.SOCK_STREAM)
        times.append(perf_counter_ns())
        client = stack.enter_context(socket.socket(family, kind, proto))
        client.settimeout(0 if nonblocking else 10)
        times.append(perf_counter_ns())
        if nonblocking:
            finish_connect(client, address, times, split_status=columns == COMPLETION_SPLIT)
        else:
            client.connect(address)
    else:
        client = stack.enter_context(socket.create_connection(endpoint, timeout=10))
    times.append(perf_counter_ns())
    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if proxy:
        client.sendall(b'\x05\x01\0')
        require(receive(client, 2) == b'\x05\0', 'SOCKS5 negotiation failed')
    times.append(perf_counter_ns())
    if proxy:
        client.sendall(request)
        require(receive(client, 4) == b'\x05\0\0\x01', 'unexpected SOCKS5 reply')
        receive(client, 6)
    times.append(perf_counter_ns())
    client.sendall(bytes([marker]))
    times.append(perf_counter_ns())
    server = stack.enter_context(target.accept()[0])
    server.settimeout(10)
    server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    times.append(perf_counter_ns())
    require(receive(server, 1) == bytes([marker]), 'wrong first uplink byte')
    times.append(perf_counter_ns())
    server.sendall(bytes([255 - marker]))
    require(receive(client, 1) == bytes([255 - marker]), 'wrong first downlink byte')
    times.append(perf_counter_ns())
    return [b - a for a, b in zip(times[:-1], times[1:], strict=True)]


def record(path, programs, columns):
    win = Windows()
    hashes = {name: sha256(exe.read_bytes()).hexdigest() for name, exe in programs.items()}
    require(len(set(hashes.values())) == 2, 'identical comparison programs')
    with path.open('x', encoding='utf-8', newline='\n') as log, win.affinity(65280):
        def write(row):
            print(json.dumps(row, separators=(',', ':')), file=log, flush=True)

        write(dict(programs=hashes, proxy_mask=255, driver_mask=65280, columns=columns))
        for n, name in order():
            row = dict(round=n, name=name, start=observe())
            try:
                with ExitStack() as stack:
                    proxy = None
                    if name != 'tcp':
                        directory = Path(stack.enter_context(TemporaryDirectory()))
                        exe = programs[name]
                        require(sha256(exe.read_bytes()).hexdigest() == hashes[name], 'program changed before launch')
                        proxy, _ = stack.enter_context(launch(win, exe, directory, 255, 'direct'))
                    target = stack.enter_context(listener())
                    row['samples_ns'] = [opening(stack, proxy, target, i, columns) for i in range(CONNECTIONS)]
                if name != 'tcp':
                    require(sha256(exe.read_bytes()).hexdigest() == hashes[name], 'program changed during trial')
            except BaseException as error:
                row['failure'] = type(error).__name__
                raise
            finally:
                row['end'] = observe()
                write(row)


def parse(lines):
    require(len(lines) == 1 + 2 * len(ORDER), 'incomplete opening trials')
    header, *rows = (json.loads(line, object_pairs_hook=unique) for line in lines)
    require(isinstance(header, dict) and set(header) == {'programs', 'proxy_mask', 'driver_mask', 'columns'}
            and header['columns'] in (STAGES, SPLIT, NONBLOCKING, COMPLETION_SPLIT, WINSOCK_SELECT)
            and (header['proxy_mask'], header['driver_mask']) == (255, 65280)
            and isinstance(header['programs'], dict) and set(header['programs']) == set(ORDER[1:])
            and all(isinstance(v, str) and re.fullmatch('[a-f0-9]{64}', v) for v in header['programs'].values())
            and len(set(header['programs'].values())) == 2, 'invalid opening workload')
    previous = None
    for row, expected in zip(rows, order(), strict=True):
        require(isinstance(row, dict) and set(row) == {'round', 'name', 'start', 'end', 'samples_ns'}
                and type(row['round']) is int and (row['round'], row['name']) == expected, 'invalid launch order')
        for when in ('start', 'end'):
            item = row[when]
            require(isinstance(item, dict) and set(item) == {'tools', 'stamp'} and isinstance(item['stamp'], str)
                    and isinstance(item['tools'], list) and all(isinstance(tool, str) and tool in TRIAL_PROCESSES
                                                               for tool in item['tools']), 'invalid process sample')
            stamp = datetime.fromisoformat(item['stamp'])
            require(stamp.tzinfo and (previous is None or stamp >= previous), 'invalid boundary time')
            previous = stamp
        samples = row['samples_ns']
        require(isinstance(samples, list) and len(samples) == CONNECTIONS
                and all(isinstance(s, list) and len(s) == len(header['columns'])
                        and all(type(v) is int and 0 <= v < 2**64 for v in s) and sum(s) > 0 for s in samples),
                'invalid stage durations')
    return header, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--split', action='store_const', dest='columns', const=SPLIT,
                      help='time numeric lookup and socket setup separately')
    mode.add_argument('--nonblocking', action='store_const', dest='columns', const=NONBLOCKING,
                      help='separate connect_ex, select and completion checks')
    mode.add_argument('--split-completion', action='store_const', dest='columns', const=COMPLETION_SPLIT,
                      help='also time SO_ERROR, getpeername and timeout setup individually')
    mode.add_argument('--winsock-select', action='store_const', dest='columns', const=WINSOCK_SELECT,
                      help='open with the Windows relay driver and query SO_ERROR on failure')
    for name in ORDER[1:]:
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.guarded or args.framing or args.columns:
        if os.name != 'nt' or not (args.guarded and args.framing):
            parser.error('recording requires Windows and both proxy programs')
        record(args.log, {k: getattr(args, k).resolve() for k in ORDER[1:]}, args.columns or STAGES)
    header, rows = parse(args.log.read_text(encoding='utf-8').splitlines())
    print('round name stage median_us p99_us max_us over_10ms')
    for row in rows:
        samples = row['samples_ns']
        columns = [list(map(sum, samples)), *zip(*samples, strict=True)]
        for key, col in zip(['total', *header['columns']], columns, strict=True):
            print(row['round'], row['name'], key, median(col) / 1000, sorted(col)[126] / 1000,
                  max(col) / 1000, sum(t > 10_000_000 for t in col))


if __name__ == '__main__':
    main()
