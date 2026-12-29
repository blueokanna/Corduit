#!/usr/bin/env python3
"""Check DERP socket cleanup during shutdown and after a dual-stack race.

Run with sudo on Linux with Python 3.12+, iproute2 and nftables. The filter
lives in a new network namespace. The engine runs as the invoking user.
"""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import time

from check_tunnel_peers import corduit_api, port, require


PORT = 18444


def isolate():
    user = pwd.getpwuid(int(os.environ.get('SUDO_UID', os.getuid())))
    require(user.pw_uid != 0, 'invoke sudo from an unprivileged account')
    os.unshare(os.CLONE_NEWNET)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['nft', '-f', '-'], check=True, text=True, input=f'''
table inet corduit {{
    chain input {{
        type filter hook input priority 0; policy accept;
        tcp dport {PORT} tcp flags & (syn | ack) == syn counter drop
        ip6 daddr ::1 tcp dport {PORT + 4} tcp flags & (syn | ack) == syn counter drop
        ip daddr 127.0.0.1 tcp dport {PORT + 6} tcp flags & (syn | ack) == syn counter drop
    }}
}}
''')
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
        os.environ['HOME'] = user.pw_dir


def pending(destination=PORT):
    def count(table):
        rows = Path('/proc/net', table).read_text(encoding='ascii').splitlines()[1:]
        return sum(fields[2].endswith(f':{destination:04X}') and fields[3] == '02'
                   for fields in map(str.split, rows))

    return [count('tcp'), count('tcp6')]


def start(call, ipv4, ipv6, destination=PORT):
    relay = dict(host='relay.test', port=destination)
    if ipv4:
        relay['ipv4'] = '127.0.0.1'
    if ipv6:
        relay['ipv6'] = '::1'
    device = call('generate_mesh_key')
    peer = dict(name='remote', key=call('generate_mesh_key')['public_key'], addresses=['100.64.7.2'])
    peer['allow-services'] = ['tcp/8443']
    peer['home-derp'] = 1
    proxy = {'name': 'publisher', 'type': 'tailscale', 'node-key': device['node_key'],
             'mesh': dict(addresses=['100.64.7.1'], peers=[peer], derp=relay),
             'mesh-inbound': [dict(network='tcp', port=8443, target='127.0.0.1:8443')]}
    profile = {'socks-port': port(), 'tcp-concurrent': ipv4 and ipv6, 'log-level': 'warn',
               'proxies': [proxy], 'rules': ['MATCH,REJECT']}
    require(pending(destination) == [0, 0], 'unexpected sockets before start')
    call('start_proxy_from_yaml', dict(yaml_config=json.dumps(profile)))


def trial(call, ipv4, ipv6):
    start(call, ipv4, ipv6)
    try:
        end = time.monotonic() + 1.5
        expected = [int(ipv4), int(ipv6)]
        while (before := pending()) != expected:
            require(time.monotonic() < end, f'expected pending SYNs {expected}, observed {before}')
            time.sleep(0.01)
    finally:
        stopping = time.monotonic()
        call('stop_proxy')
    stopped = time.monotonic()
    after = pending()
    print(json.dumps(dict(syn_sent=before, stop_ms=round((stopped-stopping)*1000), remaining=after)), flush=True)
    require(stopped-stopping < 1, 'stop waited for the DERP connection deadline')
    require(after == [0, 0], 'pending DERP connect survived shutdown')


def race(call, family):
    # Only the winning family can reach this port. Read TLS on the winning
    # socket while the original publisher and its cancellation token are live.
    destination = PORT + family
    with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1' if family == 4 else '::1', destination))
        listener.listen()
        listener.settimeout(2)
        start(call, True, True, destination)
        peer = None
        try:
            peer, _ = listener.accept()
            peer.settimeout(2)
            require(peer.recv(1) == b'\x16', 'expected TLS handshake on the chosen socket')
            during_tls = pending(destination)
        finally:
            try:
                call('stop_proxy')
            finally:
                if peer is not None:
                    peer.close()
        after = pending(destination)
        print(json.dumps(dict(winner=family, syn_during_tls=during_tls, remaining=after)), flush=True)
        require(during_tls == [0, 0], 'losing socket survived into the TLS handshake')
        require(after == [0, 0], 'losing socket survived shutdown')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--case', choices=['stop', 'race', 'all'], default='all')
    args = parser.parse_args()
    library = args.library.resolve(strict=True)
    isolate()
    with library.open('rb') as binary:
        print(file_digest(binary, 'sha256').hexdigest(), library.name, flush=True)
    call = corduit_api(library)
    for _ in range(3):
        if args.case != 'race':
            for ipv4, ipv6 in [(True, False), (False, True), (True, True)]:
                trial(call, ipv4, ipv6)
        if args.case != 'stop':
            for family in (4, 6):
                race(call, family)


if __name__ == '__main__':
    main()
