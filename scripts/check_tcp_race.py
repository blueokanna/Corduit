#!/usr/bin/env python3
"""Verify that a successful IPv6 proxy dial releases unanswered IPv4 SYNs.

Windows loopback only. Fill two independent listen backlogs, leave an
official sing-box HTTP proxy reachable on ::1 and check this process's TCP
table while the engine is still running. Run each DLL in a fresh process.
"""

import argparse
from contextlib import ExitStack
from hashlib import file_digest
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

from check_ipv6_proxies import authority, tcp
from check_profile_paths import running
from check_tunnel_peers import TIMEOUT, corduit_api, port, process, require


BLOCKED = ['127.0.0.2', '127.0.0.3']
TRANSFERS = 24


def pending(destinations):
    pid = str(os.getpid())
    table = subprocess.check_output(['netstat.exe', '-ano', '-p', 'tcp'])
    counts = dict.fromkeys(destinations, 0)
    for row in table.decode('ascii', errors='replace').splitlines():
        fields = row.split()
        if len(fields) == 5 and fields[-1] == pid and fields[2] in counts and fields[3] == 'SYN_SENT':
            counts[fields[2]] += 1
    return list(counts.values())


def snapshot(destinations):
    # Take the TCP snapshot immediately, before starting the process sampler.
    syn_sent = pending(destinations)
    values = subprocess.check_output([
        'powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
        f'$p = Get-Process -Id {os.getpid()}\n$p.Threads.Count\n$p.PrivateMemorySize64',
    ]).split()
    threads, private = map(int, values)
    return dict(syn_sent=syn_sent, threads=threads, private_bytes=private)


def fill_backlogs(stack):
    checks = []
    destinations = []
    endpoint = 0
    for ip in BLOCKED:
        listener = stack.enter_context(socket.socket())
        listener.bind((ip, endpoint))
        endpoint = listener.getsockname()[1]
        listener.listen(1)
        stack.enter_context(socket.create_connection((ip, endpoint), TIMEOUT))
        probe = stack.enter_context(socket.socket())
        probe.setblocking(False)
        probe.connect_ex((ip, endpoint))
        checks.append(probe)
        destinations.append(f'{ip}:{endpoint}')
    # Establish the precondition before running the proxy. The OS table can
    # lag behind connect_ex. Never retry the post-transfer observation.
    deadline = time.monotonic() + 2
    while True:
        require(not any(select.select([], checks, checks, 0.05)), 'backlogs did not block TCP setup')
        control = pending(destinations)
        if control == [1] * len(BLOCKED):
            break
        require(time.monotonic() < deadline, f'could not observe the control SYNs: {control}')
    for probe in checks:
        probe.close()
    return endpoint, destinations, control


def check(library, sing_box, directory):
    call = corduit_api(library)
    with ExitStack() as stack:
        endpoint, destinations, control = fill_backlogs(stack)
        listener = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
        listener.bind(('::1', 0))
        listener.settimeout(TIMEOUT)
        listener.listen()
        config = dict(log=dict(level='warn'),
                      inbounds=[dict(type='http', tag='entry', listen='::1', listen_port=endpoint)],
                      outbounds=[dict(type='direct', tag='origin')],
                      route=dict(rules=[dict(domain=['origin.test'], port=listener.getsockname()[1],
                                             action='route', outbound='origin', override_address='::1'),
                                        dict(action='reject')]))
        (directory / 'peer.json').write_text(json.dumps(config), encoding='utf-8')
        peer = stack.enter_context(process([sing_box, 'run', '-c', 'peer.json'], directory, 'peer'))
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                with socket.create_connection(('::1', endpoint), 0.25):
                    break
            except OSError:
                require(time.monotonic() < deadline and peer.poll() is None, 'sing-box failed to start')
        ingress = port()
        dns, seen = stack.enter_context(authority())
        profile = {'socks-port': ingress, 'tcp-concurrent': True, 'log-level': 'warn', 'ipv6': True,
                   'dns': {'ipv6': True, 'proxy-server-nameserver': [dns], 'nameserver': [dns]},
                   'proxies': [dict(name='edge', type='http', server='dual.test', port=endpoint)],
                   'rules': ['MATCH,edge']}
        with running(call, json.dumps(profile)):
            before = snapshot(destinations)
            require(not any(before['syn_sent']), 'control SYNs remained open')
            started = time.monotonic()
            for _ in range(TRANSFERS):
                tcp(ingress, listener, 'origin.test')
            elapsed = round((time.monotonic() - started) * 1000)
            after = snapshot(destinations)
            require(seen == {('dual', 1), ('dual', 28)}, 'did not observe both A and AAAA lookups')
            print(json.dumps(dict(transfers=TRANSFERS, bytes_each_direction=32771, elapsed_ms=elapsed,
                                  control=control, before=before, after=after)), flush=True)
            require(not any(after['syn_sent']), 'losing IPv4 sockets remained open after IPv6 transfers')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--sing-box', type=Path, required=True)
    args = parser.parse_args()
    require(os.name == 'nt', 'requires Windows netstat and PowerShell')
    for program in (args.library, args.sing_box):
        with program.open('rb') as binary:
            print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    with tempfile.TemporaryDirectory() as temp:
        check(args.library.resolve(strict=True), args.sing_box.resolve(strict=True), Path(temp))
