#!/usr/bin/env python3
"""Exercise retirement and reuse of a private client's non-home DERP region.

Run with a local Corduit shared library and two isolated instances of the
official derper. Only the second device publishes a service. No direct UDP
endpoints, STUN servers or application retries are used. Allow two minutes.
"""

import argparse
from contextlib import ExitStack
from hashlib import file_digest
import json
import os
from pathlib import Path
import time

from check_derper import Region
from check_mesh_upgrade import bind, endpoint, exchange
from check_profile_paths import running
from check_tunnel_peers import HOST, TIMEOUT, corduit_api, port, require


def profiles(call, regions, service, ingress):
    keys = [call('generate_mesh_key') for _ in range(2)]
    addresses = [['100.64.7.1', 'fd01:7::1'], ['100.64.7.2', 'fd01:7::2']]
    proxies = []
    for i, name in enumerate(('client', 'publisher')):
        peer = {'name': f'node{1-i}', 'key': keys[1-i]['public_key'], 'addresses': addresses[1-i],
                'home-derp': 2-i}
        mesh = dict(derp=dict(home=i+1, regions=regions), addresses=addresses[i], peers=[peer])
        proxy = {'type': 'tailscale', 'name': name, 'node-key': keys[i]['node_key'], 'mesh': mesh}
        if i == 1:
            peer['allow-services'] = ['udp/8443']
            proxy['mesh-inbound'] = [dict(network='udp', port=8443, target=endpoint(service.getsockname()))]
        proxies.append(proxy)
    return json.dumps({'socks-port': ingress, 'log-level': 'warn', 'proxies': proxies, 'rules': ['MATCH,client']})


def observe(call, tag, expected, timeout=TIMEOUT):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            state = call('mesh_status', dict(tag=tag))
        except RuntimeError as error:
            if 'inactive or starting' not in str(error):
                raise
        else:
            regions = {r['id']: r for r in state['derp_regions']}
            if set(regions) == expected and all(r['state'] == 'connected' for r in regions.values()):
                preferred = [i for i, r in regions.items() if r['preferred']]
                require(preferred == [1 if tag == 'client' else 2], 'unexpected home region')
                require(all(r['connections'] == 1 and not r['send_drops'] and not r['receive_drops']
                            for r in regions.values()), 'unexpected reconnect or queue drop')
                peer, = state['peers']
                require(peer['direct_endpoint'] is None and peer['last_ice_ms_ago'] is None,
                        'unexpected direct path')
                return regions, peer
        time.sleep(0.25)
    raise RuntimeError(f'{tag} failed to reach connected region set {expected}')


def check(library, derper):
    call = corduit_api(library)
    with ExitStack() as stack:
        a, b = (Region(stack, derper, n) for n in (1, 2))
        require(a.port != b.port and a.pin != b.pin, 'need independent TLS endpoints')
        service = bind(stack, HOST)
        ingress = port()
        stack.enter_context(running(call, profiles(call, [a.config(), b.config()], service, ingress)))
        observe(call, 'publisher', {1, 2})

        def verify():
            start = time.monotonic()
            exchange(ingress, service)
            elapsed = round((time.monotonic() - start) * 1000)
            for tag in ('client', 'publisher'):
                _, peer = observe(call, tag, {1, 2})
                require(peer['selected_derp'] == 2 and peer['session_valid'], 'wrong WireGuard return path')
            return elapsed

        initial = verify()
        start = time.monotonic()
        # Status is observational. It must not count as relay activity and keep
        # the secondary worker alive. Allow for the final passive keepalive.
        client, _ = observe(call, 'client', {1}, timeout=115)
        idle_ms = round((time.monotonic() - start) * 1000)
        require(idle_ms >= 89000, 'non-home region retired too early')
        publisher, _ = observe(call, 'publisher', {1, 2})
        pings = [client[1]['pings'], publisher[1]['pings'], publisher[2]['pings']]
        require(min(pings) >= 2, 'missing heartbeats on a persistent link')
        resumed = verify()
        print(json.dumps(dict(client_regions=[[1, 2], [1], [1, 2]], publisher_regions=[1, 2],
                              selected=[2, 2], pings=pings, idle_ms=idle_ms, udp_echoes=[2, 2],
                              exchange_ms=[initial, resumed])), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--derper', type=Path, required=True)
    args = parser.parse_args()
    os.environ.setdefault('RUST_LOG', 'warn')
    for path in (args.library, args.derper):
        with path.open('rb') as binary:
            print(file_digest(binary, 'sha256').hexdigest(), path.name, flush=True)
    check(args.library.resolve(strict=True), args.derper.resolve(strict=True))
