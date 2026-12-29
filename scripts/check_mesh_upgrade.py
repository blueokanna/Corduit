#!/usr/bin/env python3
"""Check DERP-assisted direct upgrades through a real Corduit shared library.

Use two isolated loopback derpserver instances with CORDUIT_DERP_ENDPOINT,
CORDUIT_DERP_PIN, CORDUIT_DERP_SECOND and CORDUIT_DERP_SECOND_PIN. Provide
local, non-loopback unicast interface addresses. No public STUN service is used.
"""

import argparse
from contextlib import ExitStack
from hashlib import file_digest
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import time

from check_tunnel_peers import HOST, TIMEOUT, address, corduit_api, port, require, socks_request


COOKIE = b'\x21\x12\xa4\x42'


def bind(stack, host):
    ip = ip_address(host)
    sock = stack.enter_context(socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6,
                                            socket.SOCK_DGRAM))
    sock.bind((str(ip), 0))
    sock.settimeout(TIMEOUT)
    return sock


def endpoint(addr):
    host, number = addr[:2]
    return f'[{host}]:{number}' if ':' in host else f'{host}:{number}'


def region(number, key, pin):
    host, number_text = os.environ[key].rsplit(':', 1)
    require(host == HOST, 'the test DERP must listen on loopback')
    return dict(id=number, nodes=[dict(host=host, port=int(number_text), pin=os.environ[pin])])


def binding(sock, stack, mappings, restrict_v4):
    request, src = sock.recvfrom(1500)
    if src[0] != sock.getsockname()[0] or len(request) < 20 or request[:2] != b'\x00\x01' or request[4:8] != COOKIE:
        return
    if src not in mappings:
        require(len(mappings) < 4, 'unexpected extra mapping')
        # Model an IPv4 gateway allowing only traffic from the STUN server.
        # Keep the mapped port bound so a peer check can be observed and dropped.
        mappings[src] = bind(stack, src[0]) if restrict_v4 and sock.family == socket.AF_INET else None
    mapped = mappings[src].getsockname() if mappings[src] else src
    ip = ip_address(mapped[0])
    mask = request[4:20]
    encoded = bytes(a ^ b for a, b in zip(ip.packed, mask))
    value = struct.pack('!HH', 1 if ip.version == 4 else 2, mapped[1] ^ 0x2112) + encoded
    attribute = struct.pack('!HH', 0x20, len(value)) + value
    sock.sendto(struct.pack('!HH', 0x101, len(attribute)) + mask + attribute, src)


def exchange(ingress, service):
    with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as control, ExitStack() as stack:
        udp = bind(stack, HOST)
        udp.connect(socks_request(control, 3, ('0.0.0.0', 0)))
        for host in ('100.64.7.2', 'fd01:7::2'):
            header = b'\x00\x00\x00' + address((host, 8443))
            payload = secrets.token_bytes(1200)
            udp.send(header + payload)
            body, src = service.recvfrom(2048)
            require(body == payload, 'wrong service payload')
            service.sendto(body[::-1], src)
            require(udp.recv(2048) == header + payload[::-1], 'wrong UDP source or reply')


def start_pair(stack, call, keys, networks, tcp_service=None):
    """Start two publishers with no initial peer endpoints or sessions."""
    addresses = [['100.64.7.1', 'fd01:7::1'], ['100.64.7.2', 'fd01:7::2']]
    service = bind(stack, HOST)
    services = [dict(network='udp', port=8443, target=endpoint(service.getsockname()))]
    if tcp_service is not None:
        services.append(dict(network='tcp', port=8443, target=endpoint(tcp_service.getsockname())))
    proxies = []
    for i, (derp, remote_home, stun) in enumerate(networks):
        peer = {'name': f'node{1-i}', 'key': keys[1-i]['public_key'], 'addresses': addresses[1-i],
                'home-derp': remote_home, 'allow-services': [f"{s['network']}/8443" for s in services]}
        mesh = dict(addresses=addresses[i], peers=[peer], stun=stun, derp=derp)
        proxies.append({'name': f'mesh{i}', 'type': 'tailscale', 'node-key': keys[i]['node_key'],
                        'mesh': mesh, 'mesh-inbound': services})
    ingress = port()
    profile = {'socks-port': ingress, 'log-level': 'warn', 'proxies': proxies, 'rules': ['MATCH,mesh0']}
    call('start_proxy_from_yaml', dict(yaml_config=json.dumps(profile)))
    stack.callback(call, 'stop_proxy')
    return ingress, service


def check(call, scenario, ipv4, ipv6):
    restricted = scenario == 'ipv6'
    expected_family = 6 if restricted else 4
    first = region(1, 'CORDUIT_DERP_ENDPOINT', 'CORDUIT_DERP_PIN')
    second = region(2, 'CORDUIT_DERP_SECOND', 'CORDUIT_DERP_SECOND_PIN')
    require(first['nodes'] != second['nodes'], 'need two distinct relays')
    keys = sorted([call('generate_mesh_key') for _ in range(2)], key=lambda k: k['public_key'],
                  reverse=scenario != 'request')
    with ExitStack() as stack:
        stun = [bind(stack, ipv4)]
        if restricted:
            stun.append(bind(stack, ipv6))
        # The larger public key initiates CONNECT. The second device has
        # stale information about the first device in both asymmetric runs.
        servers = [endpoint(s.getsockname()) for s in stun]
        shared = (dict(home=2, regions=[second]), 2, servers)
        stale = (dict(home=2, regions=[first, second]), 1, servers)
        ingress, service = start_pair(stack, call, keys, [shared, shared if restricted else stale])
        start = time.monotonic()
        mappings = {}
        dropped = set()

        def snapshot():
            return [call('mesh_status', dict(tag=f'mesh{i}')) for i in range(2)]

        while True:
            gateways = [s for s in mappings.values() if s]
            for sock in select.select(stun + gateways, [], [], 0.025)[0]:
                if sock in stun:
                    binding(sock, stack, mappings, restricted)
                else:
                    data, src = sock.recvfrom(1500)
                    if src in mappings and data[4:8] == COOKIE:
                        dropped.add(sock)
            elapsed = round((time.monotonic() - start) * 1000)
            require(elapsed < 24000, f'{scenario} timed out, mappings={len(mappings)}, blocked_v4={len(dropped)}')
            try:
                status = snapshot()
            except RuntimeError as error:
                if 'inactive or starting' not in str(error):
                    raise
                continue
            if all(s['peers'][0]['last_ice_ms_ago'] is not None for s in status):
                break
        require(len(mappings) == 2 * len(stun), 'incomplete STUN observations')
        if restricted:
            require(len(dropped) == 2, 'expected IPv4 checks at both restricted ports before IPv6')
        for i, state in enumerate(status):
            peer = state['peers'][0]
            require(state['public_key'] == keys[i]['public_key'] and peer['public_key'] == keys[1-i]['public_key'],
                    'wrong device identity')
            require(all(k['node_key'] not in json.dumps(state) for k in keys), 'exposed private key')
            require(not peer['session_valid'] and not peer['selected_derp'], 'unexpected session before traffic')
            remote = peer['direct_endpoint']
            require(remote in status[1-i]['mapped'] and remote in {endpoint(s) for s in mappings},
                    'ICE did not verify the observed peer address')
            require(ip_address(remote.rsplit(':', 1)[0].strip('[]')).version == expected_family, 'wrong IP family')
        regions = [[r['id'] for r in s['derp_regions'] if r['state'] == 'connected'] for s in status]
        require(regions == [[2], [2] if restricted else [1, 2]], 'unexpected relay topology')
        exchange(ingress, service)
        for i, state in enumerate(snapshot()):
            peer = state['peers'][0]
            require(peer['session_valid'] and not peer['selected_derp'] and
                    peer['direct_endpoint'] == status[i]['peers'][0]['direct_endpoint'], 'service left direct path')
        print(json.dumps(dict(scenario=scenario, elapsed_ms=elapsed, mapped=len(mappings),
                              blocked_v4=len(dropped), regions=regions, direct_family=expected_family,
                              udp_echoes=2)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--ipv4', required=True)
    parser.add_argument('--ipv6')
    parser.add_argument('--scenario', choices=('request', 'reply', 'ipv6'))
    args = parser.parse_args()
    if args.scenario == 'ipv6' and not args.ipv6:
        parser.error('the IPv6 scenario requires --ipv6')
    for host, family in [(args.ipv4, 4), (args.ipv6, 6)]:
        if host:
            ip = ip_address(host)
            require(ip.version == family and not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or
                                                    ip.is_link_local), 'provide a local non-loopback unicast address')
    with args.library.open('rb') as stream:
        print(file_digest(stream, 'sha256').hexdigest(), args.library.name, flush=True)
    api = corduit_api(args.library.resolve(strict=True))
    scenarios = ['reply', 'request'] + (['ipv6'] if args.ipv6 else [])
    for case in [args.scenario] if args.scenario else scenarios:
        check(api, case, args.ipv4, args.ipv6)
