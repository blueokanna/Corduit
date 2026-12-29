#!/usr/bin/env python3
"""Keep one IPv4 and one IPv6 TCP stream open through two derper outages."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import file_digest
import json
from pathlib import Path
import secrets
import socket
import time

from check_derper import Region, wait_for_regions
from check_mesh_upgrade import start_pair
from check_tunnel_peers import HOST, TIMEOUT, corduit_api, receive, require, socks_request


SIZE = 256 * 1024 + 31
PREFIX = 4096
QUEUED = 32768


def verify_route(call, connections, selected):
    states = wait_for_regions(call, connections)
    for state in states:
        peer, = state['peers']
        require(peer['session_valid'] and peer['selected_derp'] == selected and
                peer['direct_endpoint'] is None and peer['last_ice_ms_ago'] is None,
                'both peers must use the expected authenticated relay path')
    return sum(r['send_drops'] + r['receive_drops'] for s in states for r in s['derp_regions'])


def transfer(pool, streams, region):
    """Each direction queues a different prefix. Only the TCP stack can retry."""
    directions = [(a, b, secrets.token_bytes(SIZE)) for pair in streams for a, b in (pair, pair[::-1])]
    for source, _, data in directions:
        source.sendall(data[:PREFIX])
    for _, sink, data in directions:
        require(receive(sink, PREFIX) == data[:PREFIX], 'incorrect stream prefix')
    for source, _, data in directions:
        source.sendall(data[PREFIX:QUEUED])
    start = time.monotonic()
    region.running.close()
    writes = [pool.submit(source.sendall, data[QUEUED:]) for source, _, data in directions]
    for _, sink, data in directions:
        require(receive(sink, SIZE - PREFIX) == data[PREFIX:], 'corrupt stream after relay loss')
    for write in writes:
        write.result()
    return round((time.monotonic() - start) * 1000)


def check(library, derper):
    call = corduit_api(library)
    with ExitStack() as stack:
        first, second = (Region(stack, derper, n) for n in (1, 2))
        require(first.port != second.port and first.pin != second.pin, 'expected independent regions')
        network = (dict(home=1, regions=[first.config(), second.config()]), 1, [])
        listener = stack.enter_context(socket.create_server((HOST, 0)))
        listener.settimeout(TIMEOUT)
        keys = [call('generate_mesh_key') for _ in range(2)]
        ingress, _ = start_pair(stack, call, keys, [network, network], listener)
        wait_for_regions(call, {1: 1, 2: 1})
        streams = []
        for host in ('100.64.7.2', 'fd01:7::2'):
            client = stack.enter_context(socket.create_connection((HOST, ingress), timeout=TIMEOUT))
            socks_request(client, 1, (host, 8443))
            target = stack.enter_context(listener.accept()[0])
            target.settimeout(TIMEOUT)
            streams.append((client, target))
        # No further SOCKS requests or accepts. A replacement service connection
        # cannot take the place of either established stream.
        listener.close()
        drops = [verify_route(call, {1: 1, 2: 1}, 1)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            elapsed = [transfer(pool, streams, first)]
            drops.append(verify_route(call, {2: 1}, 2))
            require(first.start() == first.pin, 'restored region changed its identity')
            verify_route(call, {1: 2, 2: 1}, 2)
            elapsed.append(transfer(pool, streams, second))
            drops.append(verify_route(call, {1: 2}, 1))
        for client, target in streams:
            target.shutdown(socket.SHUT_WR)
            require(client.recv(1) == b'', 'missing service FIN')
            tail = secrets.token_bytes(97)
            client.sendall(tail)
            client.shutdown(socket.SHUT_WR)
            require(receive(target, len(tail)) == tail and target.recv(1) == b'', 'lost half-close data or FIN')
        print(json.dumps(dict(families=[4, 6], selected=[1, 2, 1], tcp_connections=len(streams),
                              bytes_each_way_per_cut=SIZE, client_tail_bytes=97, finish_ms=elapsed,
                              regional_drops=drops, both_fins=True)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', required=True, type=Path)
    parser.add_argument('--derper', required=True, type=Path)
    args = parser.parse_args()
    for program in (args.library, args.derper):
        with program.open('rb') as binary:
            print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    check(args.library.resolve(strict=True), args.derper.resolve(strict=True))
