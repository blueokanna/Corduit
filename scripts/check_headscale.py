#!/usr/bin/env python3
"""Run the ignored control and relay tests against an isolated Linux Headscale instance."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import subprocess
import tempfile
import time


URL = 'https://127.0.0.1:18443'
TESTS = ('control_plane_interop_with_headscale', 'derp_relay_interop_with_headscale')


def isolate():
    # Install this rule only in a fresh namespace. A pair of local clients can
    # otherwise use UDP directly and pass without ever relaying WireGuard.
    os.unshare(os.CLONE_NEWNET)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['nft', '-f', '-'], check=True, text=True, input='''
table inet corduit {
    chain input {
        type filter hook input priority 0; policy accept;
        udp length > 9 counter drop
    }
}
''')
    if os.geteuid() == 0:
        account = pwd.getpwuid(int(os.environ.get('SUDO_UID', '0')))
        if account.pw_uid == 0:
            raise RuntimeError('run via sudo as an unprivileged user')
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        os.environ['HOME'] = account.pw_dir
    # Prove that loopback UDP is filtered and the one-byte wakeups still work.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(('127.0.0.1', 0))
        udp.settimeout(2)
        udp.connect(udp.getsockname())
        udp.send(bytes(32))
        udp.send(b'!')
        if udp.recv(64) != b'!':
            raise RuntimeError('UDP filter did not take effect')


def configure(work):
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=work, check=True, capture_output=True, timeout=10)

    key = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes']
    openssl('req', '-x509', *key, '-subj', '/CN=Corduit fixture CA', '-days', '1',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext',
            'keyUsage=critical,keyCertSign,cRLSign', '-keyout', 'ca.key', '-out', 'ca.crt')
    openssl('req', '-new', *key, '-subj', '/CN=localhost', '-keyout', 'server.key', '-out', 'server.csr')
    (work / 'server.ext').write_text('basicConstraints=critical,CA:FALSE\n'
                                     'subjectAltName=IP:127.0.0.1,DNS:localhost\n'
                                     'extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n')
    openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
            '-CAcreateserial', '-days', '1', '-extfile', 'server.ext', '-out', 'server.crt')
    (work / 'config.yaml').write_text(f'''server_url: {URL}
listen_addr: 127.0.0.1:18443
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:50443
unix_socket: {work}/control.sock
disable_check_updates: true
noise:
  private_key_path: {work}/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: hs
    region_name: Corduit fixture
    verify_clients: true
    private_key_path: {work}/derp.key
    stun_listen_addr: 127.0.0.1:3478
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: {work}/db.sqlite
tls_cert_path: {work}/server.crt
tls_key_path: {work}/server.key
log:
  level: warn
dns:
  magic_dns: false
  override_local_dns: false
''')


def run(work, headscale, suite):
    configure(work)
    command = [headscale, '--config', work / 'config.yaml']

    def cli(*args):
        response = subprocess.run([*command, *args, '--output', 'json'], cwd=work,
                                  check=True, stdout=subprocess.PIPE, timeout=10)
        return json.loads(response.stdout)

    with subprocess.Popen([*command, 'serve'], cwd=work, stdin=subprocess.DEVNULL) as server:
        try:
            tls = ssl.create_default_context(cafile=str(work / 'ca.crt'))
            end = time.monotonic() + 15
            while True:
                if server.poll() is not None or time.monotonic() >= end:
                    raise RuntimeError('Headscale startup failed')
                try:
                    with socket.create_connection(('127.0.0.1', 18443), timeout=2) as sock:
                        with tls.wrap_socket(sock, server_hostname='127.0.0.1'):
                            break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            user = cli('users', 'create', 'corduit')
            key = cli('preauthkeys', 'create', '--user', str(user['id']), '--reusable', '--expiration', '5m')
            env = dict(os.environ, TMPDIR=str(work), RUST_LOG='warn', CORDUIT_HEADSCALE_URL=URL,
                       CORDUIT_HEADSCALE_DUAL_STACK='1',
                       CORDUIT_HEADSCALE_CA_CERT=(work / 'ca.crt').read_text(),
                       CORDUIT_HEADSCALE_AUTHKEY=key['key'])
            result = subprocess.run([suite, '--ignored', '--test-threads=1', '--color=never', *TESTS],
                                    cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=135)
            print(result.stdout.replace(key['key'], '[redacted]'), flush=True)
            result.check_returncode()
            passed = re.findall(r'^test .*::(\w+) \.\.\. ok$', result.stdout, re.MULTILINE)
            if sorted(passed) != sorted(TESTS) or len(cli('nodes', 'list')) != 3:
                raise RuntimeError('expected both tests and three registered nodes')
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--headscale', type=Path, required=True)
    parser.add_argument('--suite', type=Path, required=True, help='Corduit lib test executable')
    args = parser.parse_args()
    isolate()
    os.umask(0o077)
    programs = [path.resolve(strict=True) for path in (args.headscale, args.suite)]
    for program in programs:
        with program.open('rb') as binary:
            print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), *programs)
    print('Headscale passed with three registrations, verified clients and direct UDP blocked')
