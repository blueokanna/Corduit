#!/usr/bin/env python3
"""Exercise both speed paths against public Cloudflare via Corduit RPC.

Transfers 8 MiB down and 2 MiB up per path. A temporary sing-box HTTP proxy
uses the host's network, so both tests can legitimately observe one exit IP.
"""

import argparse
from contextlib import ExitStack, closing
from hashlib import file_digest
from http.client import HTTPConnection
from ipaddress import ip_address
import json
import math
from pathlib import Path
import secrets
import tempfile
import time

from check_tunnel_peers import HOST, corduit_api, port, process, require


def measure(rpc_port, token, path):
    params = {'path': path}
    if path == 'proxy':
        params['tag'] = 'test-connect'
    request = json.dumps(dict(method='measure_speed', params=params))
    with closing(HTTPConnection(HOST, rpc_port, timeout=55)) as http:
        http.request('POST', '/rpc', request, {'Authorization': f'Bearer {token}',
                                               'Content-Type': 'application/json'})
        response = http.getresponse()
        require(response.status == 200, f'RPC HTTP {response.status}')
        body = json.load(response)
    require(body['code'] == 0, f"{path} failed, {body.get('error', 'unknown error')}")
    data = body['data']
    require(data['path'] == path and data.get('tag') == params.get('tag'), 'wrong speed path')
    require((data['download_bytes'], data['upload_bytes']) == (8 << 20, 2 << 20), 'wrong byte counts')
    for metric in ('download_mbps', 'upload_mbps', 'latency_ms'):
        require(math.isfinite(data[metric]) and data[metric] > 0, f'invalid {metric}')
    require(data['server_operator'] == 'Cloudflare', 'wrong operator')
    for field in ('server_city', 'colo', 'isp', 'city'):
        require(isinstance(data.get(field), str) and data[field].strip(), f'missing {field}')
    ip = ip_address(data['ip'])
    require(ip.is_global and not ip.is_multicast, 'expected a public exit address')
    # Only publish test-site details. Leave client identification in memory.
    record = {key: data[key] for key in ('path', 'server_operator', 'server_city', 'colo',
                                         'download_bytes', 'upload_bytes', 'download_mbps',
                                         'upload_mbps', 'latency_ms')}
    record.update(exit_family=ip.version, exit_isp_present=True, exit_city_present=True)
    return ip, record


def check(library, sing_box, directory, alidns_ipv4=False, doh=()):
    for program in (library, sing_box):
        with program.open('rb') as binary:
            print(file_digest(binary, 'sha256').hexdigest(), program.name, flush=True)
    upstream = port()
    target = dict(ip_cidr=['0.0.0.0/0', '::/0']) if doh else dict(domain=['speed.cloudflare.com'])
    config = dict(log=dict(level='info'),
                  inbounds=[dict(type='http', tag='speed', listen=HOST, listen_port=upstream)],
                  outbounds=[dict(type='direct', tag='exit')],
                  route=dict(rules=[dict(**target, port=443, action='route', outbound='exit'),
                                    dict(action='reject')]))
    if doh:
        family = 'IPv4' if alidns_ipv4 else 'dual-stack'
        print(f'fixture_doh_upstreams={len(doh)} family={family}', flush=True)
    elif alidns_ipv4:
        print('fixture_dns=https://223.5.5.5/dns-query family=IPv4', flush=True)
        config['dns'] = dict(servers=[dict(type='https', tag='speed-dns', server='223.5.5.5')],
                             strategy='ipv4_only')
        config['route']['default_domain_resolver'] = 'speed-dns'
    (directory / 'peer.json').write_text(json.dumps(config), encoding='utf-8')
    log = directory / 'sing-box.log'

    def tunnels():
        marker = 'inbound/http[speed]: inbound connection to '
        return [line.split(marker, 1)[1] for line in log.read_text(encoding='utf-8', errors='replace').splitlines()
                if marker in line]

    with ExitStack() as stack:
        stack.enter_context(process([sing_box, 'run', '-c', 'peer.json'], directory,
                                    'sing-box', ready=upstream))
        call = corduit_api(library)
        profile = {'mixed-port': port(), 'log-level': 'warn', 'rules': ['MATCH,REJECT'],
                   'proxies': [dict(name='test-connect', type='http', server=HOST, port=upstream)]}
        if doh:
            profile['dns'] = {'enable': False, 'ipv6': not alidns_ipv4, 'concurrent-encrypted-dns': True,
                              'nameserver': list(doh)}
        elif alidns_ipv4:
            profile['dns'] = dict(enable=True, ipv6=False, nameserver=['https://223.5.5.5/dns-query'])
        call('start_proxy_from_yaml', dict(yaml_config=json.dumps(profile)))
        stack.callback(call, 'stop_proxy')
        rpc_port, token = port(), secrets.token_hex(32)
        call('start_rpc_server', dict(port=rpc_port, token=token))
        stack.callback(call, 'stop_rpc_server')
        exits, results = [], []
        for path in ('direct', 'proxy'):
            started = time.monotonic()
            try:
                ip, record = measure(rpc_port, token, path)
            except (OSError, RuntimeError, ValueError) as error:
                # A failed direct connection must not mask the proxy result.
                # Do not publish transport messages or client identification.
                stages = (('direct connect', 'connect'), ('speed test DNS', 'dns'), ('speed test tunnel', 'tunnel'),
                          ('speed test TLS', 'tls'), ('speed test /meta', 'metadata'),
                          ('speed test /__down', 'download'), ('speed test /__up', 'upload'),
                          ('timed out', 'timeout'))
                stage = next((name for prefix, name in stages if prefix in str(error)), 'unknown')
                record = dict(path=path, failure=stage, elapsed_ms=round((time.monotonic() - started) * 1000))
            else:
                if alidns_ipv4:
                    require(ip.version == 4, 'expected an IPv4 exit with the IPv4-only fixture')
                exits.append(ip)
            results.append(record)
            if path == 'direct':
                require(not tunnels(), 'direct test reached sing-box')
        targets = tunnels()
        count = len(targets)
        if len(exits) == 2:
            require(count == 1, 'expected exactly one CONNECT to Cloudflare')
            host, connect_port = targets[0].rsplit(':', 1)
            require(connect_port == '443', 'unexpected CONNECT port')
            if doh:
                ip = ip_address(host.strip('[]'))
                require(ip.is_global and not ip.is_multicast, 'expected a public CONNECT target')
            else:
                require(host == 'speed.cloudflare.com', 'unexpected CONNECT host')
            print(json.dumps(dict(results=results, same_exit=exits[0] == exits[1],
                                  direct_connects=0, proxy_connects=count,
                                  proxy_target='ip' if doh else 'hostname')), flush=True)
        else:
            print(json.dumps(dict(results=results, direct_connects=0, proxy_connects=count)), flush=True)
    require(len(exits) == 2, 'one or more speed paths failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--sing-box', type=Path, required=True)
    parser.add_argument('--alidns-ipv4', action='store_true',
                        help='use IPv4 for the temporary profile and the AliDNS preset when no --doh is supplied')
    parser.add_argument('--doh', action='append', default=[], metavar='URL',
                        help='repeat to race DoH upstreams and verify a CONNECT to the selected IP')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        check(args.library.resolve(strict=True), args.sing_box.resolve(strict=True), Path(temp),
              args.alidns_ipv4, args.doh)
