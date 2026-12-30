#!/usr/bin/env python3
"""Verify Corduit through official tunnel clients in a disposable Linux network namespace."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import ctypes as ct
from hashlib import file_digest, sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
from shutil import copyfileobj
import socket
import ssl
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import urlopen


HOST = '127.0.0.1'
ORIGIN = '192.0.2.91'
ORIGIN6 = '2001:db8::91'
TIMEOUT = 10
RELEASES = {
    'tsubasa-tun': ('AFK-in-RL/tsubasa', 'v313.05', 'tsubasa-313.05-linux-amd64.tar.gz',
                    'tsubasa-313.05-linux-amd64/tsubasa-tun',
                    '1f933f51f209799c05dcd6e185f9537d0cee3c7579fdb1b1594e8083e575e0b9'),
    'yamabiko': ('AFK-in-RL/yamabiko', 'v313.05', 'yamabiko-313.05-linux-amd64.tar.gz',
                 'yamabiko-313.05-linux-amd64/yamabiko',
                 '2dfc2746a93dcf909f3d229eafbb46022ce53f380f08b3fcd45cd9d1eaedbccd'),
    'nowhere': ('NodePassProject/Nowhere', 'v3.7.1', 'nowhere-x86_64-unknown-linux-gnu.tar.gz',
                'nowhere', '91ba6ddd45490612c52e9e4bfb13578160e9c0ea996968098ecaac9f1aaf6c3c'),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_archive(path, digest):
    with path.open('rb') as archive:
        require(file_digest(archive, 'sha256').hexdigest() == digest, f'unexpected SHA-256 for {path.name}')


def prepare(assets):
    assets.mkdir(parents=True, exist_ok=True)
    for binary, (repo, version, filename, member, digest) in RELEASES.items():
        path = assets / filename
        if not path.exists():
            url = f'https://github.com/{repo}/releases/download/{version}/{filename}'
            with tempfile.TemporaryDirectory(dir=assets) as directory:
                download = Path(directory) / filename
                with urlopen(url, timeout=30) as response, download.open('wb') as output:
                    copyfileobj(response, output)
                verify_archive(download, digest)
                download.replace(path)
        verify_archive(path, digest)
        with tarfile.open(path, 'r:gz') as archive:
            entry = archive.getmember(member)
            require(entry.isfile(), f'invalid executable in {filename}')
            with archive.extractfile(entry) as source, (assets / binary).open('wb') as destination:
                copyfileobj(source, destination)
        (assets / binary).chmod(0o755)


def port(kind=socket.SOCK_STREAM, *, host=HOST):
    with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, kind) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


@contextmanager
def process(args, directory, name, *, ready=None, env=None):
    log = directory / f'{name}.log'
    with log.open('w+b') as output, subprocess.Popen(
        args, cwd=directory, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
    ) as child:
        try:
            if ready is not None:
                end = time.monotonic() + TIMEOUT
                while True:
                    require(child.poll() is None, f'{name} stopped during startup')
                    try:
                        with socket.create_connection((HOST, ready), timeout=0.15):
                            break
                    except OSError:
                        require(time.monotonic() < end, f'{name} did not open its listener')
                        time.sleep(0.025)
            yield child
            require(child.poll() is None, f'{name} stopped during relaying')
        except Exception:
            text = log.read_text(encoding='utf-8', errors='replace').splitlines()
            print('\n'.join(text[-12:]), flush=True)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


class Response(ct.Structure):
    _fields_ = [('code', ct.c_int32), ('data', ct.c_void_p)]


def corduit_api(library):
    engine = ct.CDLL(str(library))
    engine.corduit_init.argtypes = []
    engine.corduit_init.restype = None
    engine.corduit_call.argtypes = [ct.c_char_p, ct.c_char_p]
    engine.corduit_call.restype = Response
    engine.corduit_string_free.argtypes = [ct.c_void_p]
    engine.corduit_string_free.restype = None

    def call(method, args=None):
        result = engine.corduit_call(method.encode(), None if args is None else json.dumps(args).encode())
        try:
            message = ct.string_at(result.data).decode() if result.data else ''
            require(result.code == 0, f'{method}: {message}')
            return json.loads(message) if message else None
        finally:
            engine.corduit_string_free(result.data)

    engine.corduit_init()
    return call


@contextmanager
def corduit(library, upstream, ingress):
    call = corduit_api(library)
    carrier = upstream if isinstance(upstream, dict) else dict(type='socks5', server=HOST, port=upstream, udp=True)
    profile = dict(general=dict(mode='rule', log_level='warn'),
                   inbounds=[dict(type='socks5', tag='test-in', listen=HOST, port=ingress)],
                   outbounds=[dict(type='direct', tag='DIRECT'), dict(carrier, tag='carrier')],
                   rules=[dict(type='match', outbound='carrier')])
    call('start_proxy_from_yaml', dict(yaml_config=json.dumps(profile)))
    try:
        yield
    finally:
        call('stop_proxy')


def receive(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size - len(result))
        require(data, 'unexpected EOF')
        result.extend(data)
    return bytes(result)


def address(endpoint):
    host, port = endpoint
    try:
        ip = ip_address(host)
    except ValueError:
        name = host.encode('idna')
        encoded = bytes((3, len(name))) + name
    else:
        encoded = (b'\x01' if ip.version == 4 else b'\x04') + ip.packed
    return encoded + port.to_bytes(2, 'big')


def socks_request(sock, command, endpoint):
    sock.sendall(b'\x05\x01\x00')
    require(receive(sock, 2) == b'\x05\x00', 'SOCKS5 greeting did not succeed')
    sock.sendall(bytes([5, command, 0]) + address(endpoint))
    reply = receive(sock, 4)
    require(reply[:3] == b'\x05\x00\x00' and reply[3] in (1, 4),
            f'SOCKS5 command {command} failed: {reply.hex()}')
    host = str(ip_address(receive(sock, 4 if reply[3] == 1 else 16)))
    return (HOST if host == '0.0.0.0' else host, int.from_bytes(receive(sock, 2), 'big'))


def relay(library, upstream, origin=ORIGIN, *, connections=1):
    ingress = port()
    with corduit(library, upstream, ingress):
        check_origin(ingress, origin, connections)


def check_origin(ingress, origin, connections, expected_ip=None):
    family = socket.AF_INET6 if ip_address(origin).version == 6 else socket.AF_INET
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
        listener.bind((origin, 0))
        listener.listen()
        listener.settimeout(TIMEOUT)
        with ThreadPoolExecutor(max_workers=2) as executor:
            for _ in range(connections):
                with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as client:
                    socks_request(client, 1, listener.getsockname()[:2])
                    with listener.accept()[0] as target:
                        if expected_ip:
                            require(target.getpeername()[0] == expected_ip, 'TCP bypassed the IP tunnel')
                        target.settimeout(TIMEOUT)
                        upload = secrets.token_bytes(32768)
                        download = secrets.token_bytes(32768)
                        writes = [executor.submit(client.sendall, upload),
                                  executor.submit(target.sendall, download)]
                        require(receive(target, len(upload)) == upload, 'incorrect TCP upload')
                        require(receive(client, len(download)) == download, 'incorrect TCP download')
                        for sent in writes:
                            sent.result(timeout=TIMEOUT)

        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind((HOST, 0))
        udp.settimeout(TIMEOUT)
        control = stack.enter_context(socket.create_connection((HOST, ingress), timeout=TIMEOUT))
        forward = socks_request(control, 3, ('0.0.0.0', 0))
        require(forward[0] == HOST and forward[1] != 0, 'invalid SOCKS5 UDP relay address')
        udp.connect(forward)
        for size in ((31, 511, 1220) if expected_ip else (31, 511)):
            target_udp = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            target_udp.bind((origin, 0))
            target_udp.settimeout(TIMEOUT)
            header = b'\x00\x00\x00' + address(target_udp.getsockname()[:2])
            payload = secrets.token_bytes(size)
            udp.send(header + payload)
            actual, peer = target_udp.recvfrom(2048)
            if expected_ip:
                require(peer[0] == expected_ip, 'UDP bypassed the IP tunnel')
            require(actual == payload, 'incorrect UDP upload')
            target_udp.sendto(payload[::-1], peer)
            require(udp.recv(2048) == header + payload[::-1], 'incorrect UDP source or download')


def check_nowhere(binary, library, directory, origin=ORIGIN):
    cert, key = directory / 'cert.pem', directory / 'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-noenc', '-days', '1', '-subj', '/CN=localhost',
                    '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    pin = sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding='ascii'))).hexdigest()
    shared = secrets.token_hex(16)
    tls, quic = port(), port(socket.SOCK_DGRAM)
    options = urlencode(dict(tls=2, crt=cert, key=key, morph=0))
    portal = f'portal://{shared}@{HOST}/tcp4:{tls}/udp4:{quic}?{options}'
    with process([binary, portal], directory, 'portal', ready=tls):
        for carrier, remote in [('tcp4', tls), ('udp4', quic)]:
            vector = port()
            ingress = urlencode({'in': f'{HOST}:{vector}', 'pin': pin, 'morph': 0})
            endpoint = f'vector://{shared}@{HOST}/{carrier}:{remote}?{ingress}'
            with process([binary, endpoint], directory, f'vector-{carrier}', ready=vector):
                relay(library, vector, origin)
            version = RELEASES['nowhere'][1]
            print(f'Nowhere {version} {carrier} carried Corduit TCP and two UDP destinations', flush=True)


def check_tsubasa(assets, library, directory):
    udp, socks = port(socket.SOCK_DGRAM), port()
    password = secrets.token_hex(32)
    config = directory / 'yamabiko.toml'
    config.write_text(f'''password = "{password}"
exits = ["test={HOST}:{udp}"]
tun-addr = "10.9.0.2/24"
socks-listen = "{HOST}:{socks}"
mode = "proxy"
''', encoding='ascii')
    server = [assets / 'tsubasa-tun', '-mode', 'server', '-listen', f'{HOST}:{udp}',
              '-tun-addr', '10.9.0.1/24', '-gateway', '-streams', '-firewall=false']
    with process(server, directory, 'tsubasa', env=dict(os.environ, TSUBASA_PASSWORD=password)), \
         process([assets / 'yamabiko', '-config', config], directory, 'yamabiko', ready=socks):
        relay(library, socks, connections=4)
        log = (directory / 'yamabiko.log').read_text(encoding='utf-8', errors='replace')
        require('the exit takes streams' in log, 'Tsubasa TCP stream mode was not negotiated')
    print(f"Tsubasa {RELEASES['tsubasa-tun'][1]} and yamabiko {RELEASES['yamabiko'][1]} "
          'carried four full-duplex Corduit TCP streams and two UDP destinations', flush=True)


def check_native_tsubasa(assets, library, directory, outer, *, hybrid=False, obfuscation=None, fec=False):
    udp, password = port(socket.SOCK_DGRAM, host=outer), secrets.token_hex(32)
    listen = f'[{outer}]:{udp}' if ':' in outer else f'{outer}:{udp}'
    server = [assets / 'tsubasa-tun', '-mode', 'server', '-listen', listen,
              '-tun-addr', '10.9.1.1/24,fd09:1::1/64', '-multi', '-firewall=false']
    client = dict(type='tsubasa', server=outer, port=udp, ip='10.9.1.2', ipv6='fd09:1::2', password=password)
    if hybrid:
        client.update({'post-quantum': True, 'paths': 2})
    if obfuscation:
        server.append('-obfs')
        if obfuscation == 'tls':
            server.append('-obfs-prefix=tls')
        client['obfuscation'] = obfuscation
    if fec:
        server.extend(['-fec', '-fec-min=1'])
        client['fec'] = True
    ingress = port()
    version = ip_address(outer).version
    trial = f'native-tsubasa-{version}' + ('-hybrid' if hybrid else '')
    if obfuscation:
        trial += f'-{obfuscation}'
    if fec:
        trial += '-fec'
    with process(server, directory, trial, env=dict(os.environ, TSUBASA_PASSWORD=password)), \
         corduit(library, client, ingress):
        # Keep the same outbound alive across address families. Both origins
        # must see the declared tunnel address, even on a local server.
        for destination, source in [(ORIGIN, client['ip']), (ORIGIN6, client['ipv6'])]:
            check_origin(ingress, destination, 4, source)
            prefix = 'Native Tsubasa hybrid (2 paths)' if hybrid else 'Native Tsubasa'
            if obfuscation:
                prefix += f' with {obfuscation} obfuscation'
            if fec:
                prefix += ' with FEC'
            print(f"{prefix} {RELEASES['tsubasa-tun'][1]} outer=IPv{version} "
                  f'source={source} destination={destination} tcp_duplex=4 udp=3 largest_udp_payload=1220', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, required=True)
    parser.add_argument('--library', type=Path)
    parser.add_argument('--prepare', action='store_true')
    args = parser.parse_args()
    assets = args.assets.resolve()
    if args.prepare:
        prepare(assets)
        return
    if not args.library:
        parser.error('--library is required for the isolated peer trials')
    library = args.library.resolve(strict=True)
    for family, origin in [(socket.AF_INET, ORIGIN), (socket.AF_INET6, ORIGIN6)]:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((origin, 0))
    with tempfile.TemporaryDirectory(prefix='corduit-tunnel-peers-') as temporary:
        directory = Path(temporary)
        for outer in (HOST, '::1'):
            check_native_tsubasa(assets, library, directory, outer)
            check_native_tsubasa(assets, library, directory, outer, hybrid=True)
        check_native_tsubasa(assets, library, directory, HOST, hybrid=True, obfuscation='tls', fec=True)
        check_tsubasa(assets, library, directory)
        check_nowhere(assets / 'nowhere', library, directory)


if __name__ == '__main__':
    main()
