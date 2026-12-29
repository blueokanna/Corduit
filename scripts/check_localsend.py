#!/usr/bin/env python3
"""Test an official LocalSend CLI pair on an isolated dual-stack Linux LAN.

Use a disposable machine with Python 3.12+, /dev/net/tun, iproute2, util-linux,
nft and permission to create network namespaces. Both devices have fresh
identities and no Internet route. The CLI runs as nobody. No host LAN or
existing LocalSend profile participates in discovery or receives files.
"""

import argparse
from contextlib import contextmanager
import errno
from hashlib import file_digest
import json
import os
from pathlib import Path
import pty
import pwd
import secrets
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

from check_profile_paths import running
from check_tunnel_peers import corduit_api, port, require


def run(*args, **kw):
    return subprocess.check_output(args, text=True, timeout=10, **kw).strip()


@contextmanager
def network():
    os.unshare(os.CLONE_NEWNET)
    with subprocess.Popen(['unshare', '--net', sys.executable, '-c',
                           'import sys; print("ready", flush=True); sys.stdin.read()'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as peer:
        try:
            require(peer.stdout.readline() == b'ready\n', 'peer network unavailable')
            remote = ['nsenter', '-t', str(peer.pid), '-n', '--']
            run('ip', 'link', 'add', 'lan0', 'type', 'veth', 'peer', 'name', 'lan1', 'netns', str(peer.pid))
            for i, prefix in enumerate([[], remote]):
                dev = f'lan{i}'
                run(*prefix, 'ip', 'link', 'set', 'lo', 'up')
                run(*prefix, 'ip', 'link', 'set', dev, 'up')
                run(*prefix, 'ip', 'addr', 'add', f'192.168.79.{i+1}/24', 'dev', dev)
                run(*prefix, 'ip', '-6', 'addr', 'add', f'fd79:1::{i+1}/64', 'dev', dev, 'nodad')
                for gateway in [f'192.168.79.{2-i}', f'fd79:1::{2-i}']:
                    run(*prefix, 'ip', 'route', 'add', 'default', 'via', gateway, 'dev', dev)
                run(*prefix, 'nft', '-f', '-', input=f'''
table inet fixture {{
    counter discovery {{ }}
    chain observe {{
        type filter hook input priority 0; policy accept;
        iifname "{dev}" ip daddr 224.0.0.167 udp dport 53317 counter name discovery
    }}
}}
''')
            # Open the receiving sockets before the engine starts threads.
            with open('/proc/self/ns/net', 'rb') as own, open(f'/proc/{peer.pid}/ns/net', 'rb') as other:
                os.setns(other.fileno(), os.CLONE_NEWNET)
                try:
                    udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    udp.bind(('::', 0))
                    udp.settimeout(4)
                    membership = socket.inet_pton(socket.AF_INET6, 'ff02::fb') + struct.pack('@I', socket.if_nametoindex('lan1'))
                    udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, membership)
                    tcp = socket.create_server(('fd79:1::2', 0), family=socket.AF_INET6)
                    tcp.settimeout(4)
                finally:
                    os.setns(own.fileno(), os.CLONE_NEWNET)
            with udp, tcp:
                yield remote, udp, tcp
        finally:
            peer.stdin.close()
            peer.wait(timeout=5)


def device(target):
    return json.loads(run('ip', '-j', 'route', 'get', target))[0]['dev']


def multicast_count(prefix):
    report = json.loads(run(*prefix, 'nft', '-j', 'list', 'counter', 'inet', 'fixture', 'discovery'))
    return next(row['counter']['packets'] for row in report['nftables'] if 'counter' in row)


def ipv6(udp, tcp):
    data = secrets.token_bytes(257)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
        client.settimeout(4)
        client.sendto(data, ('ff02::fb', udp.getsockname()[1], 0, socket.if_nametoindex('lan0')))
        received, address = udp.recvfrom(1024)
        require(received == data, 'IPv6 multicast failed')
        udp.sendto(data[::-1], address)
        require(client.recv(1024) == data[::-1], 'IPv6 unicast reply failed')
    with socket.create_connection(tcp.getsockname()[:2], 4) as client, tcp.accept()[0] as server:
        server.settimeout(4)
        require(server.getpeername()[0] == 'fd79:1::1', 'wrong ULA source')
        client.sendall(data)
        require(server.recv(len(data), socket.MSG_WAITALL) == data, 'incorrect ULA payload')


def dns():
    # Neither documentation address has a DNS server. The TUN must return
    # the configured host answer with the original query ID and source.
    for family, destination, kind, expected in ((socket.AF_INET, '203.0.113.73', 1, '192.168.79.2'),
                                                 (socket.AF_INET6, '2001:db8:123::73', 28, 'fd79:1::2')):
        ident = secrets.token_bytes(2)
        packet = ident + struct.pack('!5H', 0x100, 1, 0, 0, 0) + b'\x06device\x04test\0' + struct.pack('!HH', kind, 1)
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.connect((destination, 53))
            client.send(packet)
            answer = client.recv(1500)
            require(answer[:2] == ident and answer[2] & 0x80 and not answer[3] & 15 and
                    answer[6:8] == b'\0\x01' and answer.endswith(socket.inet_pton(family, expected)),
                    f'invalid DNS response for type {kind}: {answer.hex()}')


@contextmanager
def cli(binary, prefix, home, name, *args):
    user = pwd.getpwnam('nobody')
    home.mkdir(mode=0o700)
    os.chown(home, user.pw_uid, user.pw_gid)
    command = [*prefix, 'setpriv', '--reuid', str(user.pw_uid), '--regid', str(user.pw_gid),
               '--clear-groups', '--no-new-privs', 'setsid', '--ctty', str(binary), *args]
    env = dict(PATH=os.defpath, HOME=str(home), XDG_CONFIG_HOME=str(home), TERM='xterm',
               LOCALSEND_ALIAS=name, LOCALSEND_DESTINATION=str(home))
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (42, 140))
        process = subprocess.Popen(command, env=env, cwd=home, stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        slave = None
        try:
            yield process, master
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


def transfer(binary, root, sender, receiver, label):
    source = root / f'{label}.bin'
    source.write_bytes(secrets.token_bytes(1048579))
    source.chmod(0o644)
    destination = root / f'{label}-rx'
    before = [multicast_count(side) for side in (sender, receiver)]
    with cli(binary, receiver, destination, 'CorduitSink') as (rx, rfd):
        deadline = time.monotonic() + 10
        while not run(*receiver, 'ss', '-H', '-lun', 'sport = :53317'):
            require(rx.poll() is None and time.monotonic() < deadline, 'LocalSend did not join discovery')
            time.sleep(.05)
        with cli(binary, sender, root / f'{label}-tx', 'CorduitSource', 'send', '--to', 'CorduitSink', str(source)) as (tx, tfd):
            logs = {rfd: b'', tfd: b''}
            deadline = time.monotonic() + 40
            accepted = False
            while tx.poll() is None and rx.poll() is None and time.monotonic() < deadline:
                for fd in select.select(list(logs), [], [], .25)[0]:
                    try:
                        chunk = os.read(fd, 8192)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        chunk = b''
                    if not chunk:
                        continue
                    logs[fd] = (logs[fd] + chunk)[-8192:]
                    if not accepted and b'Accept? Y/N' in logs[rfd]:
                        os.write(rfd, b'y')
                        accepted = True
            if tx.poll() != 0 or not accepted:
                raise RuntimeError(f'LocalSend failed: tx={tx.poll()} rx={rx.poll()} accepted={accepted} '
                                   f'sender={logs[tfd][-350:]!r} receiver={logs[rfd][-350:]!r}')
            received = destination / source.name
            require(received.read_bytes() == source.read_bytes(), 'LocalSend file mismatch')
    after = [multicast_count(side) for side in (sender, receiver)]
    require(after[1] > before[1], 'no multicast reached the receiving LAN interface')
    with source.open('rb') as f:
        print(json.dumps(dict(direction=label, bytes=source.stat().st_size, sha256=file_digest(f, 'sha256').hexdigest(),
                              receiver_announcements=after[1] - before[1], alias_discovery=True)), flush=True)


def check(library, localsend):
    with network() as (remote, udp, tcp), tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        root.chmod(0o755)
        binary = root / 'localsend-cli'
        shutil.copyfile(localsend, binary)
        binary.chmod(0o755)
        call = corduit_api(library)
        for strict in (False, True):
            label = 'strict' if strict else 'normal'
            profile = {'mixed-port': port(), 'mode': 'rule', 'ipv6': True, 'rules': ['MATCH,REJECT'], 'log-level': 'warn',
                       'dns': {'enable': True, 'ipv6': True, 'enhanced-mode': 'fake-ip',
                               'nameserver': ['192.168.79.2'], 'default-nameserver': ['192.168.79.2']},
                       'hosts': {'device.test': ['192.168.79.2', 'fd79:1::2']},
                       'tun': {'device': 'corduit0', 'auto-route': True, 'strict-route': strict,
                               'dns-mode': 'hijack' if strict else 'auto'}}
            with running(call, json.dumps(profile)):
                call('enable_tun_mode_with_mode', {'mode': 'rule'})
                try:
                    for target in ('203.0.113.73', '2001:db8:123::73'):
                        require(device(target) == 'corduit0', f'public route not captured: {target}')
                    for target in ('192.168.79.2', 'fd79:1::2', '224.0.0.167', '224.0.0.251', '224.0.0.252', '239.255.255.250'):
                        require(device(target) == 'lan0', f'wrong LAN device: {target}')
                    ipv6(udp, tcp)
                    print(f'{label} dual_stack_capture=ok ipv6_multicast=ok ula_tcp=ok', flush=True)
                    dns()
                    transfer(binary, root, [], remote, label + '-out')
                    transfer(binary, root, remote, [], label + '-in')
                    dns()
                    print(f'{label} dns_before_and_after=A+AAAA', flush=True)
                finally:
                    call('stop_tun_mode')
            for target in ('203.0.113.73', '2001:db8:123::73'):
                require(device(target) == 'lan0', f'route not restored: {target}')
            print(f'{label} routes_restored=ok', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--localsend', type=Path, required=True)
    args = parser.parse_args()
    check(args.library.resolve(strict=True), args.localsend.resolve(strict=True))
