#!/usr/bin/env python3
"""Verify TLS 1.3 retries on real VLESS listeners with CPython 3.15 and OpenSSL 3.5."""

import argparse
from base64 import encodebytes
from hashlib import file_digest, sha256
import json
from pathlib import Path
import secrets
import socket
import ssl
import struct
import tempfile
import uuid

from check_profile_paths import running
from check_tunnel_peers import HOST, TIMEOUT, corduit_api, port, receive, require


FIXTURES = Path(__file__).resolve().parents[1] / 'src/protocol/tls13/testdata'
RETRY_RANDOM = sha256(b'HelloRetryRequest').digest()


def exchange(ingress, origin, user, trust, vision, retry):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=trust)
    # Advertise X25519 but omit its initial share in the retry case.
    ctx.set_groups('*P-256:X25519' if retry else 'X25519')
    hellos = []

    def trace(_conn, direction, _version, content, kind, data):
        # CPython's OpenSSL message callback includes the handshake header.
        if direction == 'read' and content == 22 and kind == 2:
            hellos.append(data[6:38] == RETRY_RANDOM)

    ctx._msg_callback = trace
    with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as raw, \
            ctx.wrap_socket(raw, server_hostname='localhost') as tls:
        require(hellos == ([True, False] if retry else [False]), f'unexpected ServerHello sequence {hellos}')
        require(tls.group().lower() == 'x25519', 'unexpected negotiated group')
        addons = b'\x12\x0a\x10xtls-rprx-vision' if vision else b'\0'
        dst = struct.pack('!BHB4s', 1, origin.getsockname()[1], 1, socket.inet_aton(HOST))
        data = secrets.token_bytes(4099)
        frame = user.bytes + struct.pack('!BHH', 1, len(data), 0) if vision else b''
        tls.sendall(b'\0' + user.bytes + addons + dst + frame + data)
        with origin.accept()[0] as peer:
            peer.settimeout(TIMEOUT)
            require(receive(peer, len(data)) == data, 'VLESS upload mismatch')
            peer.sendall(data[::-1])
            require(receive(tls, 2) == b'\0\0', 'invalid VLESS reply')
            result = bytearray()
            if vision:
                require(receive(tls, 16) == user.bytes, 'wrong Vision user')
                while len(result) < len(data):
                    command, size, padding = struct.unpack('!BHH', receive(tls, 5))
                    require(command in (0, 1) and 0 < size <= len(data) - len(result), 'invalid Vision frame')
                    result.extend(receive(tls, size))
                    receive(tls, padding)
                    if command == 1:
                        break
            result.extend(receive(tls, len(data) - len(result)))
            require(result == data[::-1], 'VLESS download mismatch')
            print(json.dumps(dict(vision=vision, hello_retry=retry, tls=tls.version(),
                                  group=tls.group(), bytes_each_direction=len(data))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    args = parser.parse_args()
    if not all(hasattr(ssl.SSLContext, name) for name in ('set_groups', '_msg_callback')):
        parser.error('CPython 3.15 with OpenSSL group selection and message callbacks required')
    with args.library.open('rb') as lib:
        print(file_digest(lib, 'sha256').hexdigest(), args.library.name)
    print(ssl.OPENSSL_VERSION)
    call = corduit_api(args.library.resolve())
    with tempfile.TemporaryDirectory(dir='.') as directory, socket.create_server((HOST, 0)) as origin:
        origin.settimeout(TIMEOUT)
        cert = Path(directory) / 'cert.pem'
        key = Path(directory) / 'key.pem'
        trust = ssl.DER_cert_to_PEM_cert((FIXTURES / 'ec_cert.der').read_bytes())
        cert.write_text(trust, encoding='ascii')
        key.write_bytes(b'-----BEGIN PRIVATE KEY-----\n' + encodebytes((FIXTURES / 'ec_key.der').read_bytes())
                        + b'-----END PRIVATE KEY-----\n')
        for vision in (False, True):
            user = uuid.uuid4()
            inbound = dict(type='vless', listen=HOST, tag='test', port=port(), uuid=str(user), udp=False)
            inbound.update({'cert-file': str(cert), 'key-file': str(key)})
            if vision:
                inbound['flow'] = 'xtls-rprx-vision'
            profile = dict(general=dict(mode='rule', log_level='warn'),
                           inbounds=[inbound], outbounds=[dict(type='direct', tag='DIRECT')],
                           rules=[dict(type='match', outbound='DIRECT')])
            with running(call, json.dumps(profile)):
                for retry in (False, True):
                    exchange(inbound['port'], origin, user, trust, vision, retry)


if __name__ == '__main__':
    main()
