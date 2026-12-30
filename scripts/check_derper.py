#!/usr/bin/env python3
"""Run Corduit against two standalone Tailscale derper processes on loopback.

The library check stops the entire active region, restores it on the same
port with the same identity, then stops the backup. The optional Rust suite
and direct upgrade checks use these same two independent servers.
Use --in-flight to interrupt a live TCP stream and count individual UDP
requests across each outage. No request or connection is retried by the test.
"""

import argparse
from contextlib import ExitStack
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from check_mesh_upgrade import bind, exchange, start_pair
from check_tunnel_peers import HOST, TIMEOUT, address, corduit_api, port, process, receive, require, socks_request


DERP_TESTS = {
    'derp_official_bidirectional_batches', 'derp_official_idle_keepalive_queue_revocation_and_ordered_load',
    'derp_official_reconnect_switches_region_nodes_and_resumes_delivery', 'derp_official_two_clients',
    'derp_official_two_workers_sustain_simultaneous_traffic',
    'private_mesh_derp_upgrade_checks_observed_endpoints_over_real_udp',
    'private_mesh_derp_upgrade_replies_in_the_callers_reachable_region',
    'private_mesh_derp_upgrade_retries_an_unreachable_peer_home',
    'private_mesh_derp_first_datagram_after_live_initiator_disconnect',
    'private_mesh_derp_first_datagram_after_live_publisher_disconnect',
    'private_mesh_derp_first_datagram_after_same_region_publisher_reconnect',
    'private_mesh_derp_first_datagram_after_same_region_reconnect',
    'private_mesh_derp_first_datagram_while_publisher_primary_is_registering',
    'private_mesh_derp_only_initiator_loses_home_region', 'private_mesh_derp_only_remote_loses_home_region',
    'private_mesh_derp_peer_restart_rekeys_before_first_new_datagram',
    'private_mesh_two_devices_derp_cross_region', 'private_mesh_two_devices_derp_dual_stack',
    'private_mesh_two_devices_derp_failed_home_region',
}


def checked_tests(text):
    # Tracing may write between libtest's test name and status. Require a
    # complete aggregate with zero failures and skips in addition to names.
    tests = re.findall(r'^test (\S+) \.\.\. ', text, re.M)
    summaries = re.findall(r'^test result: (.*)$', text, re.M)
    expected = f'ok. {len(tests)} passed; 0 failed; 0 ignored;'
    if not tests or len(set(tests)) != len(tests) or len(summaries) != 1 or not summaries[0].startswith(expected):
        raise RuntimeError('Incomplete Rust test output')
    return tests


def check_derp_suite(text, platform='host'):
    passed = {name.rsplit('::', 1)[-1] for name in checked_tests(text)}
    if missing := DERP_TESTS - passed:
        raise RuntimeError(f'Incomplete {platform} DERP suite, missing {sorted(missing)}')


class Region:
    def __init__(self, stack, binary, number):
        self.binary = binary
        self.number = number
        self.port = port()
        self.directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.running = stack.enter_context(ExitStack())
        self.pin = self.start()

    def start(self):
        args = [self.binary, '-a', f'{HOST}:{self.port}', '-hostname', HOST,
                '-certmode=manual', '-certdir=.', '-c=server.key', '-http-port=-1',
                '-mesh-psk-file=', '-stun=false']
        self.running.enter_context(process(args, self.directory, 'derper', ready=self.port))
        # Read the pin from the local certificate created by this process.
        pem = (self.directory / f'{HOST}.crt').read_text(encoding='ascii')
        return sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    def config(self):
        return dict(id=self.number, nodes=[dict(host=HOST, port=self.port, pin=self.pin)])


def wait_for_regions(call, expected):
    end = time.monotonic() + TIMEOUT
    while time.monotonic() < end:
        try:
            states = [call('mesh_status', dict(tag=f'mesh{i}')) for i in range(2)]
        except RuntimeError as error:
            if 'inactive or starting' not in str(error):
                raise
        else:
            if all({r['id']: r['connections'] for r in state['derp_regions']
                    if r['state'] == 'connected'} == expected for state in states):
                return states
        time.sleep(0.025)
    raise RuntimeError(f'both devices did not reach the expected connected regions {expected}')


def interrupt_transfer(ingress, listener, service, region, host):
    """Interrupt both directions after checking their prefixes, before sending the tails."""
    with ExitStack() as stack:
        client, control = (stack.enter_context(socket.create_connection((HOST, ingress), timeout=TIMEOUT))
                           for _ in range(2))
        udp = bind(stack, HOST)
        udp.connect(socks_request(control, 3, ('0.0.0.0', 0)))
        header = b'\0\0\0' + address((host, 8443))
        packets = [secrets.token_bytes(256) for _ in range(16)]
        socks_request(client, 1, (host, 8443))
        target = stack.enter_context(listener.accept()[0])
        target.settimeout(TIMEOUT)
        sockets = [client, target]
        size = 512 * 1024 + 31
        data = [memoryview(secrets.token_bytes(size)) for _ in sockets]
        for i, sock in enumerate(sockets):
            sock.sendall(data[i][:32768])
        for i, sock in enumerate(sockets):
            require(receive(sock, 4096) == data[1-i][:4096], 'incorrect TCP prefix')
            sock.sendall(data[i][32768:65536])
        for packet in packets[:8]:
            udp.send(header + packet)
        start = time.monotonic()
        region.running.close()
        for packet in packets[8:]:
            udp.send(header + packet)

        # Keep the same sockets open throughout the cut. Drain the UDP service
        # concurrently so a missing datagram cannot block TCP acknowledgements.
        sent, received = [65536, 65536], [4096, 4096]
        delivered, echoed = set(), set()
        for sock in sockets:
            sock.setblocking(False)
        finished = None
        while True:
            now = time.monotonic()
            require(now - start < 25, f'live TCP transfer stalled at {received}')
            if min(received) == size and finished is None:
                finished = now
            if finished is not None and (len(echoed) == len(packets) or now - start >= 6):
                break
            readers = [s for s, n in zip(sockets, received) if n < size]
            writers = [s for s, n in zip(sockets, sent) if n < size]
            readable, writable, _ = select.select([*readers, service, udp], writers, [], 0.25)
            for sock in readable:
                if sock is service:
                    packet, src = service.recvfrom(2048)
                    require(packet in packets and packet not in delivered, 'unknown or duplicate UDP request')
                    delivered.add(packet)
                    service.sendto(packet[::-1], src)
                elif sock is udp:
                    reply = udp.recv(2048)
                    packet = reply[len(header):][::-1]
                    require(reply.startswith(header) and packet in delivered and packet not in echoed,
                            'incorrect UDP source, duplicate or corrupt reply')
                    echoed.add(packet)
                else:
                    i = sockets.index(sock)
                    part = sock.recv(min(65536, size - received[i]))
                    require(part and part == data[1-i][received[i]:received[i]+len(part)],
                            'unexpected EOF or corrupt TCP data after region loss')
                    received[i] += len(part)
            for sock in writable:
                i = sockets.index(sock)
                count = sock.send(data[i][sent[i]:sent[i]+65536])
                require(count > 0, 'TCP write stalled')
                sent[i] += count
        require(sent == received, 'incomplete transfer')
        for sock in sockets:
            sock.shutdown(socket.SHUT_WR)
        for sock in sockets:
            remaining = start + 25 - time.monotonic()
            require(remaining > 0, 'TCP shutdown exceeded the outage deadline')
            sock.settimeout(min(TIMEOUT, remaining))
            require(sock.recv(1) == b'', 'unexpected data after stream end')
        # Check both ends after the last expected echo, including the interval
        # spent waiting for TCP shutdown. A late copy must not escape the test.
        require(not select.select([service, udp], [], [], 0.25)[0], 'unexpected late UDP request or reply')
        def counts(observed):
            return [sum(p in observed for p in group) for group in (packets[:8], packets[8:])]
        print(json.dumps(dict(stopped=region.number, host=host, tcp_bytes_each=size,
                              tcp_finish_ms=round((finished-start)*1000), udp_sent=[8, 8],
                              udp_delivered=counts(delivered), udp_echoed=counts(echoed))), flush=True)
        require(len(echoed) == len(packets), 'lost an in-flight UDP request or reply with redundant DERP')


def failover(call, first, second, in_flight):
    keys = [call('generate_mesh_key') for _ in range(2)]
    network = (dict(home=1, regions=[first.config(), second.config()]), 1, [])
    if in_flight:
        network[0]['redundant-udp'] = True
    with ExitStack() as stack:
        listener = None
        if in_flight:
            listener = stack.enter_context(socket.create_server((HOST, 0)))
            listener.settimeout(TIMEOUT)
        ingress, service = start_pair(stack, call, keys, [network, network], listener)

        def stop(region, host):
            if in_flight:
                interrupt_transfer(ingress, listener, service, region, host)
            else:
                region.running.close()

        def verify(connected, selected):
            # No retransmission by the harness. Check the first request after
            # both workers have observed the change, then the other family.
            wait_for_regions(call, connected)
            exchange(ingress, service)
            drops = 0
            for i, state in enumerate(wait_for_regions(call, connected)):
                peer = state['peers'][0]
                require(peer['public_key'] == keys[1-i]['public_key'] and peer['session_valid'],
                        'missing authenticated session')
                require(peer['selected_derp'] == selected and peer['direct_endpoint'] is None and
                        peer['last_ice_ms_ago'] is None, 'wrong return path')
                drops += sum(r['send_drops'] + r['receive_drops'] for r in state['derp_regions'])
            print(json.dumps(dict(connected=connected, selected=selected, udp_echoes=2, drops=drops)), flush=True)
            require(in_flight or not drops, 'unexpected regional queue drop')

        verify({1: 1, 2: 1}, 1)
        stop(first, '100.64.7.2')
        verify({2: 1}, 2)
        require(first.start() == first.pin, 'restored region changed its TLS identity')
        wait_for_regions(call, {1: 2, 2: 1})
        stop(second, 'fd01:7::2')
        verify({1: 2}, 1)


def run(args):
    for program in [args.derper, args.library, args.suite]:
        if program:
            with program.open('rb') as binary:
                print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    with ExitStack() as stack:
        first, second = (Region(stack, args.derper.resolve(strict=True), i) for i in (1, 2))
        require(first.port != second.port and first.pin != second.pin, 'expected distinct DERP servers')
        env = dict(os.environ, RUST_LOG='warn', CORDUIT_DERP_ENDPOINT=f'{HOST}:{first.port}',
                   CORDUIT_DERP_SECOND=f'{HOST}:{second.port}', CORDUIT_DERP_PIN=first.pin,
                   CORDUIT_DERP_SECOND_PIN=second.pin)
        if args.suite:
            env['CORDUIT_LOCAL_MESH_IP'] = args.ipv4
            result = subprocess.run([args.suite.resolve(strict=True), '--ignored', '--test-threads=1',
                                     '--color=never', 'derp_', '--skip', 'headscale'],
                                    env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
            print(result.stdout, flush=True)
            result.check_returncode()
            check_derp_suite(result.stdout)
        if args.library:
            if args.ipv4:
                cmd = [sys.executable, '-B', Path(__file__).with_name('check_mesh_upgrade.py'),
                       '--library', args.library, '--ipv4', args.ipv4]
                if args.ipv6:
                    cmd += ['--ipv6', args.ipv6]
                subprocess.run(cmd, env=env, check=True, timeout=120)
            failover(corduit_api(args.library.resolve(strict=True)), first, second, args.in_flight)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--derper', type=Path, required=True, help='Tailscale derper with manual IP certificates')
    parser.add_argument('--library', type=Path, help='Corduit shared library')
    parser.add_argument('--in-flight', action='store_true', help='stop each relay during a TCP and UDP transfer')
    parser.add_argument('--suite', type=Path, help='Corduit lib test executable')
    parser.add_argument('--ipv4', help='local non-loopback IPv4 address for direct upgrade tests')
    parser.add_argument('--ipv6', help='also exercise blocked IPv4 checks with local IPv6')
    args = parser.parse_args()
    if not (args.library or args.suite):
        parser.error('provide --library or --suite')
    if args.in_flight and not args.library:
        parser.error('--in-flight requires --library')
    if args.suite and not args.ipv4:
        parser.error('--suite requires --ipv4')
    if args.ipv6 and not (args.library and args.ipv4):
        parser.error('--ipv6 requires --library and --ipv4')
    run(args)
