#!/usr/bin/env python3
"""Measure two Corduit builds with 400 idle Shadowsocks tunnels on Linux."""

import argparse
from contextlib import contextmanager
from hashlib import file_digest
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
from tempfile import TemporaryDirectory
import time


DESTINATION = 'corduit-relay-bench.invalid'
PASSWORD = 'corduit-bench-local'


def digest(path):
    with path.open('rb') as binary:
        return file_digest(binary, 'sha256').hexdigest()


def loopback_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


@contextmanager
def start(command, cpu_list, config, directory):
    config_path = directory / 'profile.json'
    config_path.write_text(json.dumps(config), encoding='utf-8')
    with (directory / 'process.log').open('w+b') as log, subprocess.Popen(
        ['taskset', '-c', cpu_list, *command, str(config_path)], cwd=directory,
        stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
    ) as child:
        try:
            deadline = time.monotonic() + 10
            inbound = config['inbounds'][0]
            port = inbound.get('port') or inbound['listen_port']
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                        break
                except OSError:
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.03)
            yield child.pid, port
            if child.poll() is not None:
                raise RuntimeError(f'proxy exited with status {child.returncode}')
        except BaseException:
            log.seek(0)
            print(log.read().decode(errors='replace'), flush=True)
            raise
        finally:
            child.stdin.close()
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()


def run_trial(driver, proxy, server, proxy_cpus, driver_cpus):
    with TemporaryDirectory(prefix='corduit-relay-') as scratch:
        backend_dir = Path(scratch) / 'server'
        frontend_dir = Path(scratch) / 'proxy'
        backend_dir.mkdir()
        frontend_dir.mkdir()
        backend = {
            'log': {'level': 'error'},
            'inbounds': [{
                'type': 'shadowsocks', 'listen': '127.0.0.1', 'listen_port': loopback_port(),
                'method': 'aes-128-gcm', 'password': PASSWORD, 'network': 'tcp',
            }],
            'outbounds': [{'type': 'direct', 'tag': 'direct'}],
            'route': {'rules': [
                {'domain': DESTINATION, 'action': 'route', 'outbound': 'direct',
                 'override_address': '127.0.0.1'},
                {'action': 'reject'},
            ]},
        }
        with start([str(server), 'run', '-c'], driver_cpus, backend, backend_dir) as (_, server_port):
            frontend = {
                'general': {'mode': 'rule', 'log_level': 'warn'},
                'inbounds': [{
                    'type': 'socks5', 'tag': 'bench', 'listen': '127.0.0.1', 'port': loopback_port(),
                }],
                'outbounds': [
                    {'type': 'direct', 'tag': 'DIRECT'},
                    {'type': 'shadowsocks', 'tag': 'ss', 'server': '127.0.0.1', 'port': server_port,
                     'cipher': 'aes-128-gcm', 'password': PASSWORD, 'udp': False},
                ],
                'rules': [{'type': 'match', 'outbound': 'ss'}],
            }
            with start([str(proxy), '--serve-profile'], proxy_cpus, frontend, frontend_dir) as (pid, port):
                env = dict(os.environ, CORDUIT_BENCH_PROXY=f'127.0.0.1:{port}', CORDUIT_BENCH_PID=str(pid))
                output = subprocess.check_output(
                    ['taskset', '-c', driver_cpus, driver, '--shadowsocks-idle'], cwd=frontend_dir,
                    env=env, text=True, timeout=60,
                ).strip()
                if not output.startswith(f'verified_connections=400 destination={DESTINATION} '):
                    raise RuntimeError(f'unexpected benchmark output {output!r}')
                return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('current', type=Path, help='current Release relay executable')
    parser.add_argument('baseline', type=Path, help='baseline Release relay executable')
    parser.add_argument('server', type=Path, help='sing-box server executable')
    parser.add_argument('--rounds', type=int, default=4)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    if platform.system() != 'Linux':
        parser.error('run this comparison on Linux')
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2:
        parser.error('two CPUs are required for separate proxy and driver affinity')
    split = len(cpus) // 2
    proxy_cpus = ','.join(map(str, cpus[:split]))
    driver_cpus = ','.join(map(str, cpus[split:]))
    driver, baseline, server = (path.resolve(strict=True) for path in (args.current, args.baseline, args.server))
    proxy = {'corduit': driver, 'baseline': baseline}
    print(platform.platform())
    print(f'proxy CPUs={proxy_cpus} driver and server CPUs={driver_cpus}')
    for name, path in (*proxy.items(), ('sing-box', server)):
        print(f'{name} SHA-256: {digest(path)}')
    for index in range(args.rounds):
        order = ('baseline', 'corduit') if index % 2 == 0 else ('corduit', 'baseline')
        for name in order:
            result = run_trial(driver, proxy[name], server, proxy_cpus, driver_cpus)
            print(f'round={index + 1} name={name} {result}', flush=True)


if __name__ == '__main__':
    main()
