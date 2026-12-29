#!/usr/bin/env python3
"""Run the Corduit tests that require the pinned sing-box peer on loopback."""

import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
VERSION = '1.14.11'
TESTS = (
    'sing_box_srs_matches_source_and_preserves_rules_on_unsupported_updates',
    'authenticated_socks5_tcp_and_udp',
    'authenticated_socks5_uot_versions',
    'socks5_ingress_uot_with_sing_box',
    'relay_uot_with_sing_box',
    'shadowsocks_tcp_and_udp',
    'shadowsocks_2022_tcp_and_udp',
    'vmess_tcp_and_udp',
    'engine::inbound::protocol::tests::sing_box_tcp_and_multi_reply_udp',
    'engine::inbound::protocol::tests::sing_box_snell_v6_ingress_tcp_and_udp',
    'engine::inbound::protocol::tests::sip022::sing_box_client_native_and_uot',
    'engine::outbound::anytls::tests::reference_server_anytls_tcp_and_uot',
    'engine::outbound::group::chain::tests::reference_server_shadowsocks_chain_carries_three_nested_aead_streams',
    'engine::outbound::ip_stack::wireguard_tests::wireguard_interop_with_sing_box',
    'engine::outbound::ip_stack::wireguard_tests::wireguard_interop_chain_negotiates_inside_the_tunnel_and_cancels_only_one_flow',
    'engine::outbound::ip_stack::wireguard_tests::warp::warp2clash_sing_box_dual_stack_and_tunneled_dns',
    'engine::outbound::naive::interop::reference_server_stream_udp',
    'engine::outbound::naive::interop::reference_server_naive_h3_uot',
    'engine::outbound::naive::tests::reference_server_naive_h2',
    'engine::outbound::naive::tests::reference_server_naive_h3',
    'engine::outbound::quic_interop::tcp::loss::sing_box_recovers_streams_through_loss_reordering_and_duplication',
    'engine::outbound::quic_interop::tcp::sing_box_hysteria_v1_tcp_and_udp',
    'engine::outbound::quic_interop::tcp::sing_box_hysteria_v2_falls_back_from_silent_ipv4_to_ipv6',
    'engine::outbound::quic_interop::tcp::sing_box_hysteria_v2_tcp_and_udp',
    'engine::outbound::quic_interop::tcp::sing_box_tuic_v5_tcp_and_udp',
    'engine::outbound::shadowtls::interop::reference_server_shadowtls_udp',
    'engine::outbound::shadowtls::legacy::tests::reference_server_shadowtls_legacy',
    'engine::outbound::snell::sing_box_snell_tcp_and_udp',
    'engine::outbound::snell::sing_box_snell_v6_tcp_and_udp',
    'engine::outbound::vless::interop::sing_box_shared_http2_streams',
    'engine::outbound::vless::interop::sing_box_vless_http2_and_explicit_plain_streams',
    'engine::outbound::vless::interop::sing_box_vless_reality_and_vision',
    'engine::outbound::vless::interop::sing_box_vision_and_xudp_loopback',
)


def main():
    peer = os.environ.get('CORDUIT_SING_BOX')
    if not peer or not Path(peer).is_absolute() or not Path(peer).is_file():
        sys.exit('Set CORDUIT_SING_BOX to the absolute path of a verified sing-box executable.')
    version = subprocess.check_output([peer, 'version'], text=True, timeout=10)
    if not version.startswith(f'sing-box version {VERSION}\n'):
        sys.exit(f'Expected sing-box {VERSION}')

    # Cargo accepts filters that no longer match. A duplicate name in a
    # different harness could also hide a missing case in the aggregate count.
    command = [
        'cargo', 'test', '--locked', '--all-features', '--lib', '--test', 'srs_interop',
        '--test', 'transport_interop', '--no-fail-fast', '--', '--ignored', '--exact',
        '--test-threads=1', '--color=never', *TESTS,
    ]
    run = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE)
    sys.stdout.buffer.write(run.stdout)
    if run.returncode:
        sys.exit(run.returncode)
    passed = re.findall(rb'^test result: ok\. (\d+) passed;', run.stdout, re.MULTILINE)
    executed = re.findall(rb'^test ([\w:]+) \.\.\.', run.stdout, re.MULTILINE)
    if (len(passed) != 3 or sum(map(int, passed)) != len(TESTS)
            or sorted(executed) != sorted(name.encode() for name in TESTS)):
        sys.exit(f'Expected {len(TESTS)} peer tests across three harnesses. Check the test names.')


if __name__ == '__main__':
    main()
