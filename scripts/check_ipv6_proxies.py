#!/usr/bin/env python3
"""Exercise IPv6-only sing-box listeners through the public Corduit C ABI.

Loopback only. The DNS authority returns a refused IPv4 endpoint and/or ::1.
Only the external proxy can map the reserved destinations to the echo sockets.
"""

import argparse
from contextlib import contextmanager, ExitStack
from hashlib import file_digest
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
import socket
import struct
import tempfile
import threading
import time

from check_profile_paths import running
from check_tunnel_peers import HOST, TIMEOUT, address, corduit_api, port, process, receive, require, socks_request


@contextmanager
def authority():
    seen, errors = set(), []
    stop = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((HOST, 0))
        sock.settimeout(.1)

        def serve():
            while not stop.is_set():
                try:
                    data, source = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                try:
                    end = data.index(b'\0', 12) + 1
                    name = data[12:end].lower()
                    kind, cls = struct.unpack('!HH', data[end:end + 4])
                    require(kind in (1, 28) and cls == 1 and name in (b'\x04dual\x04test\0', b'\x04only\x04test\0'),
                            'unexpected DNS question')
                    seen.add((name[1:5].decode(), kind))
                    answers = ['::1'] if kind == 28 else ['127.0.0.2', '127.0.0.3'] if name.startswith(b'\x04dual') else []
                    reply = data[:2] + struct.pack('!5H', 0x8180, 1, len(answers), 0, 0) + data[12:end + 4]
                    for answer in answers:
                        raw = ip_address(answer).packed
                        reply += struct.pack('!HHHIH', 0xc00c, kind, 1, 30, len(raw)) + raw
                    sock.sendto(reply, source)
                except Exception as error:
                    errors.append(error)
                    return

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            yield f'{HOST}:{sock.getsockname()[1]}', seen
        finally:
            stop.set()
            worker.join()
            if errors:
                raise errors[0]


def tcp(ingress, listener, host):
    with socket.create_connection((HOST, ingress), TIMEOUT) as client:
        socks_request(client, 1, (host, listener.getsockname()[1]))
        with listener.accept()[0] as target:
            target.settimeout(TIMEOUT)
            data = secrets.token_bytes(32771)
            client.sendall(data)
            require(receive(target, len(data)) == data, 'incorrect TCP upload')
            target.sendall(data[::-1])
            require(receive(client, len(data)) == data[::-1], 'incorrect TCP download')


def udp(ingress, target):
    with socket.create_connection((HOST, ingress), TIMEOUT) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(TIMEOUT)
        client.connect(socks_request(control, 3, ('0.0.0.0', 0)))
        header = b'\0\0\0' + address(('2001:db8::b', target.getsockname()[1]))
        for length in (1, 1200):
            data = secrets.token_bytes(length)
            client.send(header + data)
            actual, source = target.recvfrom(2048)
            require(actual == data, 'incorrect UDP upload')
            target.sendto(data[::-1], source)
            require(client.recv(2048) == header + data[::-1], 'incorrect UDP return address or payload')


def check(library, sing_box, directory):
    call = corduit_api(library)
    methods = {'http': 'http', 'socks5': 'socks', 'ss': 'shadowsocks'}
    auth = dict(method='aes-128-gcm', password=secrets.token_urlsafe(24))
    with ExitStack() as stack:
        dns, seen = stack.enter_context(authority())
        listener, datagram = [stack.enter_context(socket.socket(socket.AF_INET6, kind))
                              for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        for sock in (listener, datagram):
            sock.bind(('::1', 0))
            sock.settimeout(TIMEOUT)
        listener.listen()
        with ExitStack() as reservations:
            endpoints = {}
            for tag in methods:
                sock = reservations.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
                sock.bind(('::1', 0))
                endpoints[tag] = sock.getsockname()[1]
        rules = [dict(domain=['origin.test'], port=listener.getsockname()[1]),
                 dict(ip_cidr=['2001:db8::b/128'], port=[s.getsockname()[1] for s in (listener, datagram)])]
        config = dict(log=dict(level='info'),
                      inbounds=[dict(type=method, tag=tag, listen='::1', listen_port=endpoints[tag],
                                     **(auth if tag == 'ss' else {})) for tag, method in methods.items()],
                      route=dict(rules=[dict(**rule, action='route', outbound='echo', override_address='::1')
                                        for rule in rules] + [dict(action='reject')]),
                      outbounds=[dict(type='direct', tag='echo')])
        (directory / 'peer.json').write_text(json.dumps(config), encoding='utf-8')
        peer = stack.enter_context(process([sing_box, 'run', '-c', 'peer.json'], directory, 'peer'))
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                with socket.create_connection(('::1', endpoints['http']), .2):
                    break
            except OSError:
                require(time.monotonic() < deadline and peer.poll() is None, 'IPv6 listener failed')
                time.sleep(.025)
        for method in methods:
            for host, concurrent, pinned in [
                ('::1', False, False), ('[::1]', False, False), ('only.test', False, False),
                ('dual.test', False, False), ('dual.test', True, False), ('dual.test', False, True),
            ]:
                seen.clear()
                ingress = port()
                outbound = dict(name='edge', type=method, server=host, port=endpoints[method])
                if method != 'http':
                    outbound['udp'] = True
                if method == 'ss':
                    outbound.update(cipher=auth['method'], password=auth['password'])
                profile = {'mixed-port': ingress, 'log-level': 'warn', 'tcp-concurrent': concurrent,
                           'dns': {'ipv6': True, 'proxy-server-nameserver': [dns], 'nameserver': [dns]},
                           'proxies': [outbound], 'rules': ['MATCH,edge']}
                if pinned:
                    profile['dns']['proxy-server-hosts'] = {host: '::1'}
                with running(call, json.dumps(profile)):
                    # SOCKS negotiates its relay on the control connection.
                    # Native SS can use a pinned endpoint before the first TCP
                    # dial. For unpinned A+AAAA it uses a recent TCP result.
                    cold = method == 'socks5' or (method == 'ss' and (host != 'dual.test' or pinned))
                    if cold:
                        udp(ingress, datagram)
                        if pinned:
                            require(not seen, 'pinned UDP endpoint leaked a DNS query')
                    tcp(ingress, listener, 'origin.test')
                    tcp(ingress, listener, '2001:db8::b')
                    if method != 'http' and not cold:
                        udp(ingress, datagram)
                expected = {(host[:4], t) for t in (1, 28)} if host.endswith('.test') and not pinned else set()
                require(seen == expected, f'expected {expected}, got {seen}')
                print(json.dumps(dict(proxy=method, server=host, concurrent=concurrent,
                                      dns=sorted(t for _, t in seen), tcp=2, udp=int(method != 'http') * 2,
                                      udp_first=cold, pinned=pinned)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--sing-box', type=Path, required=True)
    args = parser.parse_args()
    for program in (args.library, args.sing_box):
        with program.open('rb') as binary:
            print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    with tempfile.TemporaryDirectory() as temp:
        check(args.library.resolve(strict=True), args.sing_box.resolve(strict=True), Path(temp))
