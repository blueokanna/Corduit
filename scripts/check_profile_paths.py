#!/usr/bin/env python3
"""Verify local application routing through the shared library on Windows or Linux.

The optional sing-box check uses a SOCKS entry and two HTTP hops on loopback.
Each hop permits only its next endpoint. Only the exit maps the reserved test
names to the origin. No DNS server, Internet connection or host settings needed.
"""

import argparse
from contextlib import ExitStack, contextmanager
from hashlib import file_digest
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import secrets
from select import select
from shutil import copy
import socket
import subprocess
import sys
import tempfile

from check_tunnel_peers import HOST, TIMEOUT, address, corduit_api, port, process, receive, require, socks_request


@contextmanager
def running(call, profile):
    call('start_proxy_from_yaml', dict(yaml_config=profile))
    try:
        yield
    finally:
        call('stop_proxy')


def expect(call, outbound, domain, **metadata):
    result = call('explain_route', dict(domain=domain, port=443, **metadata))
    require(result['outbound'] == outbound and not result['truncated'] and result['steps'],
            f'expected {outbound} for {domain}, got {result}')


def check_files(call, directory):
    apps = call('profile_presets', {})['applications']
    names = [name for name, _, _ in apps]
    require('airlane' in names and len(names) == len(set(names)), 'missing or duplicate application')
    rows = ['DOMAIN,site.example,DIRECT', 'PROCESS-NAME,editor.exe,DIRECT']
    documents = dict(json=json.dumps(rows), yaml='rules:\n  - ' + '\n  - '.join(rows),
                     toml=f'rules = {rows!r}', csv='type,payload,outbound\n' + '\n'.join(rows),
                     ndjson='\n'.join(map(json.dumps, rows)), json5='{rules: ' + repr(rows) + ',}',
                     hjson='{\n rules: [\n' + '\n'.join(map(json.dumps, rows)) + '\n ]\n}')
    source = json.dumps({'mixed-port': port(), 'rules': ['MATCH,REJECT']})
    for ext, text in documents.items():
        path = directory / f'rules.{ext}'
        path.write_text(text, encoding='utf-8')
        file_copy = call('profile_copy', dict(source=source, file=str(path)))
        pasted = call('profile_copy', dict(source=source, rule_format=ext, text=text))
        require(file_copy['report']['rules'] == 2 and json.loads(file_copy['json']) == json.loads(pasted['json']),
                f'{ext} file and explicit format differ')
        with running(call, file_copy['json']):
            expect(call, 'DIRECT', 'site.example')
            expect(call, 'DIRECT', 'other.example', process_name='editor.exe')
            expect(call, 'REJECT', 'other.example', process_name='editor.exe.other')
    copy = call('profile_copy', dict(source=source, rule_presets=[dict(name=n, target='DIRECT') for n in names]))
    domains, processes = 0, 0
    with running(call, copy['json']):
        for _, suffixes, executables in apps:
            for suffix in suffixes:
                expect(call, 'DIRECT', suffix)
                expect(call, 'DIRECT', 'www.' + suffix)
                expect(call, 'REJECT', 'prefix' + suffix)
                expect(call, 'REJECT', suffix + '.example')
                domains += 1
            for exe in executables:
                expect(call, 'DIRECT', 'other.example', process_name=exe)
                expect(call, 'REJECT', 'other.example', process_name=exe + '.other')
                processes += 1
    require(copy['report']['rules'] == domains + processes, 'incomplete preset expansion')
    print(json.dumps(dict(formats=list(documents), applications=names, domains=domains, processes=processes)))


def transfer(ingress, origin, name, method):
    destination = name, origin.getsockname()[1]
    authority = '%s:%d' % destination
    with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as client:
        if method == 'socks':
            socks_request(client, 1, destination)
        else:
            line = f'CONNECT {authority}' if method == 'connect' else f'GET http://{authority}/probe'
            client.sendall(f'{line} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
            if method == 'connect':
                with HTTPResponse(client) as reply:
                    reply.begin()
                    require(reply.status == 200, f'CONNECT rejected with {reply.status}')
        with origin.accept()[0] as server:
            server.settimeout(TIMEOUT)
            payload = secrets.token_bytes(32771)
            if method == 'get':
                with server.makefile('rb') as reader:
                    require(reader.readline(1024).startswith(b'GET /probe HTTP/'), 'bad request target')
                    while reader.readline(8192).strip():
                        pass
                head = f'HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n'
                server.sendall(head.encode() + payload)
                with HTTPResponse(client) as reply:
                    reply.begin()
                    require(reply.status == 200 and reply.read() == payload, 'incorrect HTTP response')
            else:
                client.sendall(payload)
                require(receive(server, len(payload)) == payload, 'incorrect tunneled upload')
                server.sendall(payload[::-1])
                require(receive(client, len(payload)) == payload[::-1], 'incorrect tunneled download')


def check_owner(call, origin, exe):
    ingress = port()
    profile = {'mixed-port': ingress, 'rules': [f'PROCESS-NAME,{exe},DIRECT', 'MATCH,REJECT']}
    with running(call, json.dumps(profile)):
        for method in ('socks', 'connect', 'get'):
            transfer(ingress, origin, HOST, method)
        with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as control, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target:
            relay = socks_request(control, 3, ('0.0.0.0', 0))
            for sock in (udp, target):
                sock.bind((HOST, 0))
                sock.settimeout(TIMEOUT)
            udp.connect(relay)
            header = b'\0\0\0' + address(target.getsockname())
            for size in (1, 1200):
                data = secrets.token_bytes(size)
                udp.send(header + data)
                packet, sender = target.recvfrom(2048)
                require(packet == data, 'incorrect UDP upload')
                target.sendto(data[::-1], sender)
                require(udp.recv(2048) == header + data[::-1], 'incorrect UDP reply')
        profile['rules'] = [f'PROCESS-NAME,{exe},REJECT-NO-DROP', 'MATCH,DIRECT']
        call('reload_config_from_yaml', dict(yaml_config=json.dumps(profile)))
        endpoint = origin.getsockname()
        with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as client:
            client.sendall(b'\x05\x01\x00')
            require(receive(client, 2) == b'\x05\x00', 'bad SOCKS greeting')
            client.sendall(b'\x05\x01\x00' + address(endpoint))
            require(receive(client, 4) == b'\x05\x02\x00\x01', 'SOCKS policy denial missing')
        authority = '%s:%d' % endpoint
        with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as client:
            client.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
            with HTTPResponse(client) as reply:
                reply.begin()
                require(reply.status == 403, 'CONNECT policy denial missing')
        require(not select([origin], [], [], 0)[0], 'denied request reached the origin')
        profile['rules'] = [f'PROCESS-NAME,{exe}.other,REJECT-NO-DROP', 'MATCH,DIRECT']
        call('reload_config_from_yaml', dict(yaml_config=json.dumps(profile)))
        transfer(ingress, origin, HOST, 'socks')

        # Install and remove a process requirement while reusing one accepted
        # HTTP/1 socket. Both responses are local and never need DNS.
        def install(enabled):
            profile['rules'] = ([f'PROCESS-NAME,{exe},REJECT-NO-DROP'] if enabled else []) + [
                'URL-REGEX,probe,REJECT-TINYGIF', 'MATCH,REJECT-NO-DROP']
            call('reload_config_from_yaml', dict(yaml_config=json.dumps(profile)))

        statuses = []
        install(False)
        with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as client:
            for enabled in [False, True, True, False]:
                if statuses:
                    install(enabled)
                client.sendall(b'GET http://site.example/probe HTTP/1.1\r\nHost: site.example\r\n\r\n')
                with HTTPResponse(client) as reply:
                    reply.begin()
                    body = reply.read()
                    require((reply.status == 502 and body == b'Rejected by policy') if enabled else
                            (reply.status == 200 and body.startswith(b'GIF89a')), 'stale HTTP owner after reload')
                    statuses.append(reply.status)
    print(json.dumps(dict(process_rule='PROCESS-NAME', fallback='REJECT', socks=1, connect=1, get=1, udp=2,
                          denied_socks=2, denied_connect=403, other_process_rule='DIRECT', keep_alive=statuses)))


def check_udp_sender(call, directory):
    # Give the sender a distinct executable name. A lookup of the proxy's own
    # process or of the TCP control socket would hit MATCH,REJECT here.
    binary = directory / ('udp-sender' + Path(sys.executable).suffix)
    copy(sys.executable, binary)
    env = dict(os.environ, PYTHONHOME=sys.base_prefix,
               PATH=os.pathsep.join([sys.base_prefix, os.environ.get('PATH', '')]))
    ingress = port()
    profile = {'mixed-port': ingress, 'rules': [f'PROCESS-NAME,{binary.name},DIRECT', 'MATCH,REJECT']}
    sender = '''
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.bind(('127.0.0.1', 0))
    udp.settimeout(10)
    udp.connect(('127.0.0.1', int(sys.argv[1])))
    packet = bytes.fromhex(sys.argv[2])
    udp.send(packet)
    if udp.recv(2048) != packet:
        raise RuntimeError('incorrect child UDP reply')
'''
    with running(call, json.dumps(profile)), socket.create_connection((HOST, ingress), timeout=TIMEOUT) as control, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target:
        relay = socks_request(control, 3, ('0.0.0.0', 0))
        target.bind((HOST, 0))
        target.settimeout(TIMEOUT)
        payload = secrets.token_bytes(128)
        packet = b'\0\0\0' + address(target.getsockname()) + payload
        # A malformed packet from another socket must not pin the association.
        target.sendto(b'\0\0', relay)
        with subprocess.Popen([binary, '-S', '-B', '-c', sender, str(relay[1]), packet.hex()], env=env) as child:
            data, source = target.recvfrom(2048)
            require(data == payload, 'wrong UDP sender data')
            target.sendto(data, source)
            require(child.wait(timeout=TIMEOUT) == 0, 'UDP child failed')
    print(json.dumps(dict(udp_control_matches=False, udp_sender_matches=True, malformed_first=True, echo=len(data))))


def check_chain(call, directory, binary, origin, exe):
    endpoints = {name: port() for name in ('primary', 'backup', 'middle', 'exit')}
    require(len(set(endpoints.values())) == len(endpoints), 'duplicate loopback port')
    methods = dict(primary='socks', backup='socks', middle='http', exit='http')
    hosts = ['site.example', 'portal.corp.example', 'process.example']

    def peer(name, tags):
        inbounds, rules = [], []
        for tag in tags:
            inbounds.append(dict(type=methods[tag], tag=tag, listen=HOST, listen_port=endpoints[tag]))
            if tag == 'exit':
                rules.append(dict(inbound=tag, domain=hosts, port=origin.getsockname()[1], override_address=HOST,
                                  action='route', outbound='local'))
            else:
                destination = endpoints['exit' if tag == 'middle' else 'middle']
                rules.append(dict(inbound=tag, ip_cidr=[HOST + '/32'], port=destination, action='route', outbound='local'))
        rules.append(dict(action='reject'))
        config = dict(log=dict(level='info'), inbounds=inbounds, route=dict(rules=rules),
                      outbounds=[dict(type='direct', tag='local')])
        path = directory / (name + '.json')
        path.write_text(json.dumps(config), encoding='utf-8')
        return process([binary, 'run', '-c', path], directory, name, ready=endpoints[tags[0]])

    with ExitStack() as stack:
        stack.enter_context(peer('fixed', ['backup', 'middle', 'exit']))
        primary = stack.enter_context(ExitStack())
        primary.enter_context(peer('first', ['primary']))
        ingress = port()
        profile = {
            'mixed-port': ingress,
            'proxies': [dict(name=tag, type='socks5' if methods[tag] == 'socks' else 'http', server=HOST, port=p)
                        for tag, p in endpoints.items()],
            'chains': [{'name': 'office', 'entry': 'primary', 'alternate-entries': ['backup'],
                        'via': ['middle'], 'exit': 'exit', 'disable-udp': True}],
            'policy-tree': {
                'entry': 'start',
                'classifiers': dict(site='DOMAIN-SUFFIX,corp.example', app='PROCESS-NAME,' + exe, tcp='NETWORK,TCP'),
                'actions': dict(tunnel='office', deny='REJECT'),
                'nodes': dict(start=[dict(when='site', next='restricted'), dict(when='app', next='restricted'),
                                     dict(then='deny')], restricted=[dict(when='tcp', then='tunnel'), dict(then='deny')]),
            },
        }
        merged = call('profile_copy', dict(source=json.dumps(profile), rule_format='csv',
                                           text='type,payload,target\nDOMAIN,site.example,office'))
        stack.enter_context(running(call, merged['json']))
        expect(call, 'office', hosts[0])
        expect(call, 'office', hosts[1])
        expect(call, 'REJECT', hosts[1], network='udp')
        expect(call, 'REJECT', hosts[2])
        expect(call, 'office', hosts[2], process_name=exe)
        transfer(ingress, origin, hosts[0], 'socks')
        transfer(ingress, origin, hosts[1], 'connect')
        primary.close()
        transfer(ingress, origin, hosts[2], 'socks')
        lines = [line for name in ('first', 'fixed')
                 for line in (directory / (name + '.log')).read_text(encoding='utf-8').splitlines()]
        for tag in endpoints:
            destinations = [line.split('inbound connection to ')[-1].strip() for line in lines
                            if f'inbound/{methods[tag]}[{tag}]' in line and 'inbound connection to ' in line]
            if tag == 'exit':
                expected = [f'{host}:{origin.getsockname()[1]}' for host in hosts]
            else:
                next_port = endpoints['exit' if tag == 'middle' else 'middle']
                expected = [f'{HOST}:{next_port}'] * dict(primary=2, backup=1, middle=3)[tag]
            require(destinations == expected, f'unexpected targets on {tag}: {destinations}')
        print(json.dumps(dict(chain=['primary', 'middle', 'exit'], after_stop=['backup', 'middle', 'exit'],
                              transfers=3, bytes_each_direction=32771, checked_hops=9)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--sing-box', type=Path)
    args = parser.parse_args()
    for program in (args.library, args.sing_box):
        if program:
            with program.open('rb') as binary:
                print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    api = corduit_api(args.library.resolve(strict=True))
    application = Path(sys.executable).resolve().name
    with tempfile.TemporaryDirectory() as temp, socket.socket() as server:
        server.bind((HOST, 0))
        server.listen()
        server.settimeout(TIMEOUT)
        check_files(api, Path(temp))
        check_owner(api, server, application)
        check_udp_sender(api, Path(temp))
        if args.sing_box:
            check_chain(api, Path(temp), args.sing_box.resolve(strict=True), server, application)
