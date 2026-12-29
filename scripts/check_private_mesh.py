#!/usr/bin/env python3
"""Exercise two independent Corduit processes behind Linux SNAT and over routed IPv6.

Requires a disposable Linux machine, Python 3.12+, iproute2, nft and privileges
to create network namespaces. All links, routes and rules live in new namespaces.
No STUN service, DERP, TURN, account or Internet access is used.
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import socket
import subprocess
import threading
import time

from check_tunnel_peers import (HOST, TIMEOUT, address, corduit_api, receive as read_exact,
                                require, socks_request)


PORT = 42000
NEW_PORT = 42011
INGRESS = 12880
SERVICE = 8443
STREAM_SIZE = 32768


def send(channel, obj):
    channel.sendall(json.dumps(obj).encode())


def receive(channel):
    data = channel.recv(16384)
    require(data, 'namespace worker exited unexpectedly')
    return json.loads(data)


def addresses(index):
    return [f'100.64.7.{index}', f'fd01:7::{index}']


def endpoint(index, topology):
    if topology == 'ipv6':
        return f'[2001:db8:{index}::2]:{PORT}'
    port = PORT + index if topology == 'remapped' else PORT
    return f'198.51.100.{index}:{port}'


def verify_route(index):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
            socket.create_connection((HOST, INGRESS), timeout=TIMEOUT) as control:
        udp.settimeout(TIMEOUT)
        udp.bind((HOST, 0))
        udp.connect(socks_request(control, 3, ('0.0.0.0', 0)))
        for host in addresses(index):
            header = b'\0\0\0' + address((host, SERVICE))
            for size in [37, 511, 1024]:
                data = secrets.token_bytes(size)
                udp.send(header + data)
                require(udp.recv(2048) == header + bytes([index]) + data[::-1],
                        f'wrong UDP source, device or service payload for {host}')
    for host in [*addresses(index), f'node{index}.mesh']:
        with socket.create_connection((HOST, INGRESS), timeout=TIMEOUT) as client:
            socks_request(client, 1, (host, SERVICE))
            data = secrets.token_bytes(STREAM_SIZE)
            client.sendall(data)
            require(read_exact(client, len(data) + 1) == bytes([index]) + data[::-1],
                    f'wrong TCP device or service payload for {host}')


def serve(sock, stop, index):
    sock.settimeout(0.2)
    while not stop.is_set():
        try:
            if sock.type == socket.SOCK_STREAM:
                client, _ = sock.accept()
            else:
                data, peer = sock.recvfrom(2048)
        except socket.timeout:
            continue
        if sock.type == socket.SOCK_STREAM:
            with client:
                client.settimeout(TIMEOUT)
                client.sendall(bytes([index]) + read_exact(client, STREAM_SIZE)[::-1])
        else:
            sock.sendto(bytes([index]) + data[::-1], peer)


def worker(channel, library, index, topology):
    os.unshare(os.CLONE_NEWNET)
    send(channel, 'ready')
    if not index:
        receive(channel)  # Keep the router's namespace alive.
        return
    require(receive(channel) == 'init', 'unexpected startup command')
    call = corduit_api(library)
    keys = call('generate_mesh_key')
    send(channel, keys['public_key'])
    other = 3 - index
    peer = dict(name=f'node{other}', key=receive(channel), addresses=addresses(other),
                endpoints=[endpoint(other, topology)])
    peer['allow-services'] = [f'udp/{SERVICE}', f'tcp/{SERVICE}']
    with ExitStack() as stack:
        stop = threading.Event()
        mappings = []
        for protocol, kind in [('udp', socket.SOCK_DGRAM), ('tcp', socket.SOCK_STREAM)]:
            echo = stack.enter_context(socket.socket(socket.AF_INET, kind))
            echo.bind((HOST, 0))
            if kind == socket.SOCK_STREAM:
                echo.listen()
            thread = threading.Thread(target=serve, args=(echo, stop, index), daemon=True)
            thread.start()
            stack.callback(thread.join, timeout=1)
            mappings.append(dict(network=protocol, port=SERVICE, target=f'{HOST}:{echo.getsockname()[1]}'))
        stack.callback(stop.set)
        proxy = {'type': 'tailscale', 'name': 'private', 'node-key': keys['node_key'],
                 'mesh': {'listen-port': PORT, 'addresses': addresses(index), 'peers': [peer]},
                 'mesh-inbound': mappings}
        profile = {'socks-port': INGRESS, 'proxies': [proxy], 'rules': ['MATCH,private']}
        call('start_proxy_from_yaml', dict(yaml_config=json.dumps(profile)))
        try:
            end = time.monotonic() + TIMEOUT
            while True:
                try:
                    status = call('mesh_status', dict(tag='private'))
                except RuntimeError as err:
                    if 'inactive or starting' not in str(err):
                        raise
                else:
                    device = status['peers'][0]
                    require(not status['derp_regions'] and not status['turn_relay'], 'relay enabled')
                    if device['last_ice_ms_ago'] is not None:
                        require(device['direct_endpoint'] == endpoint(other, topology), 'wrong ICE path')
                        break
                require(time.monotonic() < end, 'no authenticated ICE response')
                time.sleep(0.025)
            send(channel, 'checked')
            while (command := receive(channel)) != 'exit':
                if command == 'roam':
                    require(topology == 'roaming' and index == 2, 'unexpected roaming check')
                    # The public peer still has a fresh ICE transaction for
                    # the old pair. No service traffic may update the address.
                    start = time.monotonic()
                    while True:
                        device = call('mesh_status', dict(tag='private'))['peers'][0]
                        elapsed = time.monotonic() - start
                        require(elapsed < TIMEOUT, 'ICE did not recheck the changed SNAT port')
                        if device['direct_endpoint'] == f'198.51.100.1:{NEW_PORT}':
                            require(device['last_ice_ms_ago'] is not None and
                                    device['last_ice_ms_ago'] <= 1000 and not device['selected_derp'],
                                    'endpoint advanced without a new direct check')
                            send(channel, round(elapsed * 1000))
                            break
                        time.sleep(0.025)
                    continue
                require(command == 'probe', 'unknown worker command')
                verify_route(other)
                status = call('mesh_status', dict(tag='private'))
                device = status['peers'][0]
                require(device['session_valid'] and not device['selected_derp'], 'no direct session')
                send(channel, 'passed')
        finally:
            call('stop_proxy')


@contextmanager
def namespace(library, index, topology):
    control, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with control, remote:
        control.settimeout(TIMEOUT + 5)
        child = multiprocessing.get_context('spawn').Process(
            target=worker, args=(remote, library, index, topology), daemon=True)
        child.start()
        remote.close()
        try:
            require(receive(control) == 'ready', 'worker failed to create namespace')
            yield child.pid, control
            send(control, 'exit')
            child.join(timeout=5)
            require(child.exitcode == 0, 'worker failed to shut down')
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()


def run(pid, *args, data=None):
    prefix = ['nsenter', '-t', str(pid), '-n', '--'] if pid else []
    subprocess.run(prefix + list(args), check=True, text=True, input=data, timeout=TIMEOUT)


def ip(pid, *commands):
    run(pid, 'ip', '-batch', '-', data='\n'.join(commands) + '\n')


def connect(nodes, routers, topology):
    ip(None, 'link add wan1 type veth peer name wan2')
    for n in (1, 2):
        node, _ = nodes[n]
        if topology == 'roaming' and n == 2:
            # The other side must be reachable from the new source port.
            ip(None, f'link set wan2 netns {node}')
            ip(node, 'link set lo up', 'link set wan2 up', 'addr add 198.51.100.2/24 dev wan2')
            continue
        router, _ = routers[n]
        ip(None, f'link add eth{n} type veth peer name lan{n}',
           f'link set wan{n} netns {router}', f'link set lan{n} netns {router}',
           f'link set eth{n} netns {node}')
        ip(node, 'link set lo up', f'link set eth{n} up')
        ip(router, 'link set lo up', f'link set lan{n} up', f'link set wan{n} up')
        if topology == 'ipv6':
            run(router, 'sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1')
            ip(router, f'addr add 2001:db8:{n}::1/64 dev lan{n} nodad',
               f'addr add 2001:db8:ff::{n}/64 dev wan{n} nodad',
               f'route add 2001:db8:{3-n}::/64 via 2001:db8:ff::{3-n}')
            ip(node, f'addr add 2001:db8:{n}::2/64 dev eth{n} nodad',
               f'route add default via 2001:db8:{n}::1')
        else:
            run(router, 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
            ip(router, f'addr add 10.160.{n}.1/24 dev lan{n}',
               f'addr add 198.51.100.{n}/24 dev wan{n}')
            ip(node, f'addr add 10.160.{n}.2/24 dev eth{n}',
               f'route add default via 10.160.{n}.1')
            # Drop unsolicited packets addressed to the router before input
            # conntrack confirmation. Otherwise an early probe can reserve
            # the reverse tuple and force a random external source port.
            # Only SNAT creates a mapping. There is no inbound port forward.
            run(router, 'nft', '-f', '-', data=(
                'add table ip mesh\n'
                'add chain ip mesh input { type filter hook input priority filter; }\n'
                f'add rule ip mesh input iifname "wan{n}" ip protocol udp drop\n'
                'add chain ip mesh post { type nat hook postrouting priority srcnat; }\n'
                f'add rule ip mesh post oifname "wan{n}" ip saddr 10.160.{n}.2 udp sport {PORT} '
                f'snat to {endpoint(n, topology)}\n'))


def rebind(nodes, routers):
    # A new internal source creates a fresh conntrack tuple while the old
    # mapping still exists. Neither the external IP nor the roster changes.
    run(routers[1][0], 'nft', '-f', '-', data=(
        f'add rule ip mesh post oifname "wan1" ip saddr 10.160.1.3 udp sport {PORT} '
        f'snat to 198.51.100.1:{NEW_PORT}\n'))
    ip(nodes[1][0], 'addr del 10.160.1.2/24 dev eth1', 'addr add 10.160.1.3/24 dev eth1',
       'route replace default via 10.160.1.1')
    public = nodes[2][1]
    send(public, 'roam')
    elapsed = receive(public)
    require(type(elapsed) is int and 0 <= elapsed < TIMEOUT * 1000, 'invalid roaming result')
    print(f'authenticated SNAT port change {PORT} -> {NEW_PORT} in {elapsed} ms', flush=True)


def trial(library, topology):
    with ExitStack() as stack:
        nodes = {n: stack.enter_context(namespace(library, n, topology)) for n in (1, 2)}
        routers = {n: stack.enter_context(namespace(library, 0, topology))
                   for n in ((1,) if topology == 'roaming' else (1, 2))}
        connect(nodes, routers, topology)
        for _, channel in nodes.values():
            send(channel, 'init')
        public = {n: receive(channel) for n, (_, channel) in nodes.items()}
        require(public[1] != public[2], 'duplicate identity')
        for n, (_, channel) in nodes.items():
            send(channel, public[3-n])
        for _, channel in nodes.values():
            require(receive(channel) == 'checked', 'ICE verification failed')
        if topology == 'roaming':
            rebind(nodes, routers)
        for _, channel in nodes.values():
            send(channel, 'probe')
        for _, channel in nodes.values():
            require(receive(channel) == 'passed', 'service probe failed')
    print(f'{topology} passed, '
          'bidirectional ICE, 12 dual-stack UDP exchanges and 6 TCP streams via IPv4, IPv6 and .mesh',
          flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    library = parser.parse_args().library.resolve(strict=True)
    os.unshare(os.CLONE_NEWNET)
    for network in ('port-preserving', 'remapped', 'ipv6', 'roaming'):
        trial(library, network)
