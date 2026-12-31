"""Check published relay measurements and the rejection of incomplete trials."""

from datetime import datetime
from hashlib import sha256
from itertools import permutations
import json
from math import isfinite
from pathlib import Path
import re
from statistics import median
import unittest
from unittest.mock import patch

import check_android_runtime
import compare_quic_datagrams
import compare_quic_receive
import compare_solidtcp
import check_sing_box
from benchmark_records import (MESH_GUIDE_SCRIPT, MESH_GUIDES, RECOVERY_PATH, SPEED_SCRIPT,
                               historical_relay, historical_root)
from summarize_relay import (BUILD_PROCESSES, RECOVERY_TIMES, TCP_MIB, TRIAL_PROCESSES, check_process_samples,
                             check_recovery, check_samples, check_shutdown_samples, parse, parse_five_tcp,
                             parse_four_peers, parse_four_tcp, parse_parallel_trace, parse_shadowsocks_idle, parse_tcp_pair,
                             report_launch_order, report_process_sensitivity, report_round_sensitivity, winning_rounds)


def log_path(name, extension='txt', date='2026-12-25'):
    return historical_relay() / f'windows-x64-{date}-{name}.{extension}'


def log(name, extension='txt'):
    return log_path(name, extension).read_text(encoding='utf-8-sig').splitlines()


def driver(name):
    return next(line.split()[-1] for line in log(name) if line.startswith('Corduit server and'))


DIRECT = log_path('').parent / '2026-12-29-direct'
RECOVERY = historical_root() / RECOVERY_PATH
SPEED_DIGEST = sha256((historical_root() / SPEED_SCRIPT).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
MESH_GUIDE_DIGEST = sha256((historical_root() / MESH_GUIDE_SCRIPT).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
ROUTING_DLL = '0b26808feece1b59e8cbf5bc79091117c9f8c81bc196ec197b73c836b9f0f869 corduit-052-routing.dll'
IPV6_DLL = '69bb232366556ea0a27ecc55eb9197f76657b38317df05a62ea0146e7ec903a7 corduit-052-v6.dll'
CANCEL_DLL = '852d184539c851a056e02cfb0737e58736a6bb2046e6268bcacc4467af314ff6 corduit-052-cancel.dll'
RACE_DLL = '6ee7b7ac3221301762bc181dacb5226d49956fa9ee836ef15c46d892e6ec2d3b corduit-052-race.dll'
ACK_DLL = '2d04d91684404b99e48298e2037f23dc068b7cacc636fd6d7fa458d530ce1f3c corduit-052-ack.dll'
NATIVE_DLL = 'a874308d36bc0e3037db39c373e9599762b721beca486de25adce5eecd745477 corduit-052-native.dll'
DIAL_BUILDS = {'cancel': CANCEL_DLL, 'race': RACE_DLL, 'ack': ACK_DLL, 'native': NATIVE_DLL}
LAN_SO = 'dadaa8938bc1b357b6f44c852c26d521300d5b84471c355cf8b5dd19abfdd669'
LAN_BUNDLE = '222de04c31f0155fd08122960708f43bd5502180ba1c159c151e5a9df223cada  guest-052-lan.tar.gz'
ACK_SO = '36fce8f2a97285a92bc16bd596ee1395d1318c8a89441df79b1513fcff51c242'
ACK_BUNDLE = '9e73003c6e5cbb3e5897c4772b715b82b1ba968a209e890fcf43ec0f058b6e77  guest-052-ack.tar.gz'
SING_BOX = '221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6 sing-box.exe'
DERPER = '56b4bd9bb4b81888b2779992d6ceb642d136af612b3bb1113a06f27ba8eb8f65 derper-1.104.4.exe'
DUAL_SO = 'e2b9283f8f01339ed1b9d00555965afa83a442e6aac9c30cb1e45dd3e028d46c libcorduit.so'
DUAL_SUITE = 'cc6e4506997c1cbe331b60b14271936f357651b959c01436029fe155cc709dce dual-suite'
LINUX_DERPER = '2148bed57d13d6c5445966ac9b1a731db84baed7094916c5a8b97e0276a187fc derper-1.104.4-linux-amd64'
LINUX_SING_BOX = '3e061edbe5b44c1d6fcaa56858ed68bd3dec500151c2d183f7788dbc130b04a5 sing-box-1.14.11-linux-amd64'
BASELINE = 'ba0d3b14141ee8b1cf63c3cd23d98b1f7246786c5f6c4537ef053fe48a8e94b0'
LOAD_BUILDS = {
    'ice': '9ce5865c4cd06c4e9f841101891fdcdcf06fd62d3cc55565f387e60bc96435e9',
    'routing': '7f038ef839c4d6efeb99888576f57f3cf6448aaf0307c55b00730f302324adf1',
    'hosts': 'e899391ae0899803abfa6ff74423cc977a700445178521543fa6e8385a7909fb',
    'default': 'cd63ccaf851ce4a24aa9fd6acf2ebd348fe930c08264f713efcf1659868031a3',
    'race': 'a14aea66c37b89fa5d20fdabbe08107ddbed9cf003731cf8ea2e2620c5a42bd4',
    'ack': 'd3a21563e14d0f575227be53507d7d59032f4c6d34099bc5d90ac98764846a44',
    'native': 'c9e7f155832050e1050dd5a267d8078d1c52c2291247cbea55e22a05fe8ff835',
}


def previous_relay_script(name):
    # The outage and Mesh guide records preserve their inputs from f08fd6d.
    archived = {
        'check_derper.py': 'b9295882ebf5ea0f30650746b2e23fb6c995be0ff7a2d0e94d4cc88e1993c7ea',
        'check_mesh_guide.py': MESH_GUIDE_DIGEST,
        'check_tunnel_peers.py': '6ab79935fa0da6e08a9880d1466ebde60c410386d30f216231dcd97755b51222',
    }
    if name in archived:
        return archived[name]
    return sha256(Path(__file__).with_name(name).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


class RelayLogs(unittest.TestCase):
    def check_profile_trials(self, platform, trials, programs, build='routing'):
        header, *runs = (DIRECT / f'{platform}-052-profile-{build}.txt').read_text(encoding='utf-8').split('trial=')
        script = Path(__file__).with_name('check_profile_paths.py')
        self.assertIn(sha256(script.read_bytes().replace(b'\r\n', b'\n')).hexdigest() + '  scripts/' + script.name, header)
        self.assertEqual(len(runs), trials)
        for i, run in enumerate(runs, 1):
            trial, *lines = run.splitlines()
            self.assertEqual(trial, str(i))
            self.check_profile_results(lines, programs)

    def check_profile_results(self, lines, programs):
        self.assertEqual(lines[:len(programs)], programs)
        checks = list(map(json.loads, lines[len(programs):]))
        self.assertEqual(checks[:3], [
            dict(formats=['json', 'yaml', 'toml', 'csv', 'ndjson', 'json5', 'hjson'],
                 applications=['airlane', 'openai', 'claude', 'github', 'telegram', 'discord', 'steam', 'youtube',
                               'netflix', 'spotify'], domains=44, processes=24),
            dict(process_rule='PROCESS-NAME', fallback='REJECT', socks=1, connect=1, get=1, udp=2,
                 denied_socks=2, denied_connect=403, other_process_rule='DIRECT', keep_alive=[200, 502, 502, 200]),
            dict(udp_control_matches=False, udp_sender_matches=True, malformed_first=True, echo=128),
        ])
        hops = dict(chain=['primary', 'middle', 'exit'], after_stop=['backup', 'middle', 'exit'],
                    transfers=3, bytes_each_direction=32771, checked_hops=9)
        self.assertEqual(checks[3:], [hops] if SING_BOX in programs or LINUX_SING_BOX in programs else [])

    def test_profile_import_local_ownership_and_fixed_hops(self):
        self.check_profile_trials('windows', 6, [ROUTING_DLL, SING_BOX])
        for build, dll in DIAL_BUILDS.items():
            self.check_profile_trials('windows', 1, [dll, SING_BOX], build)
        so = '9160aa0899a618907788141a4f84934834edc9705b9bed2f3827b286415a31ea'
        self.check_profile_trials('linux', 3, [so + ' libcorduit.so'])
        self.check_profile_trials('linux', 3, [LAN_SO + ' libcorduit.so'], 'lan')
        self.check_profile_trials('linux', 3, [ACK_SO + ' libcorduit.so'], 'ack')
        self.assertIn(so + '  target/debug/libcorduit.so', (DIRECT / 'linux-052-mesh-routing.txt').read_text())

    def test_default_feature_build_records_non_quic_clippy_failure_and_retest(self):
        text = (DIRECT / 'windows-052-checks-default.txt').read_text(encoding='ascii')
        before, after = text.split('Clippy retest')
        self.assertIn('exit=101', before)
        for location in ('dns/proxied.rs:675:13', 'engine/outbound/naive.rs:1039:9'):
            self.assertIn(location, before)
        self.assertEqual(after.splitlines().count('exit=0'), 2)
        self.assertEqual(after.count('suites=24 passed=2554 failed=0 ignored=193'), 2)
        self.assertIn('suites=24 passed=2409 failed=0 ignored=171', after)
        self.assertIn('suites=15 passed=65 failed=0 ignored=5', after)

    def test_routing_workspace_and_slow_doh_retest(self):
        text = (DIRECT / 'windows-052-checks-routing.txt').read_text(encoding='ascii')
        self.assertEqual(text.count('cargo check --locked -j 1 --no-default-features'), 4)
        self.assertIn('--target thumbv6m-none-eabi\nexit=0', text)
        self.assertEqual(text.count('--all-targets --quiet --message-format short -- -D warnings\nexit=0'), 2)
        self.assertEqual(text.splitlines().count('exit=0'), 10)
        for name, times, drain in [('routing', [51, 52, 75, 76], 1501), ('streams', [63, 43, 53, 44], 1507)]:
            part = text.split(f'  workspace-052-{name}.log\n')[1]
            workspace, pressure = part.split(f'  dns-052-{name}.log\n')
            results = [line.split() for line in workspace.splitlines() if line.startswith('test result: ok.')]
            self.assertEqual(len(results), 24)
            self.assertEqual([sum(int(r[i]) for r in results) for i in (3, 5, 7)], [2548, 0, 192])
            self.assertIn('suites=24 passed=2548 failed=0 ignored=192', workspace)
            self.assertEqual([int(x.split('=')[1]) for x in pressure.splitlines()[2].split()], times)
            self.assertEqual(pressure.splitlines()[3], f'upstream_budget_ms=1500 answers_drained_ms={drain} '
                             'upstream_rejected=1 upstream_deadlines=68 tcp_dns_flow_limit=1')
            self.assertTrue(pressure.splitlines()[5].startswith('test result: ok. 1 passed; 0 failed; 0 ignored;'))

    def test_registration_order_reproductions_and_joint_retest(self):
        text = (DIRECT / 'windows-052-routing.txt').read_text(encoding='ascii')
        before, after = text.split('After waiting for authenticated registration')
        self.assertEqual(before.count('live_publisher_disconnect ... FAILED'), 2)
        self.assertEqual(before.count('test result: FAILED. 0 passed; 1 failed;'), 1)
        self.assertEqual(before.count('test result: ok. 1 passed;'), 11)
        self.assertNotIn('FAILED', after)
        self.assertIn('146f5555fd2e71a314a6ede755df470919a426a3e0cb42b6a6f81032067e3178  suite-052-streams.exe', after)
        setup, joint = after.split('Joint suite with --include-ignored')
        self.assertEqual(setup.count('test result: ok. 5 passed; 0 failed; 0 ignored;'), 12)
        self.assertEqual(setup.count('test result: ok. 11 passed; 0 failed; 0 ignored;'), 12)
        subset, all_tests = [re.findall(r'^\w+(?:::\w+)+$', section, re.MULTILINE) for section in (setup, joint)]
        self.assertEqual((len(set(subset)), len(all_tests), len(set(all_tests))), (16, 118, 118))
        self.assertLessEqual(set(subset), set(all_tests))
        for case in ('private_mesh_derp_first_datagram_while_publisher_primary_is_registering',
                     'proxy_owner_h2_rechecks_rules_between_authenticated_streams',
                     'declared_chain_passive_health_retries_without_background_requests'):
            self.assertIn('::' + case + '\n', setup)
        self.assertIn('test result: ok. 118 passed; 0 failed; 0 ignored;', joint)

    def test_hosts_joint_run_and_workspace(self):
        joint, profile = (DIRECT / 'windows-052-hosts.txt').read_text(encoding='ascii').split('\n\n')
        cases = re.findall(r'^\w+(?:::\w+)+$', joint, re.MULTILINE)
        self.assertEqual((len(cases), len(set(cases))), (123, 123))
        self.assertIn('test result: ok. 123 passed; 0 failed; 0 ignored;', joint)
        for case in ('private_mesh_derp_first_datagram_while_publisher_primary_is_registering',
                     'udp_server_preference_is_scoped_to_dns_network_and_time',
                     'sing_box_hysteria_v2_falls_back_from_silent_ipv4_to_ipv6',
                     'system_proxy_merges_and_restores_original_exceptions_once'):
            self.assertIn('::' + case + '\n', joint)
        script, *lines = profile.splitlines()
        self.assertTrue(script.endswith('  scripts/check_profile_paths.py'))
        self.check_profile_results(lines, [IPV6_DLL, SING_BOX])
        checks = (DIRECT / 'windows-052-checks-hosts.txt').read_text(encoding='ascii')
        workspace, slow = checks.split('  dns-052-hosts.log\n')
        self.assertEqual(workspace.splitlines().count('exit=0'), 5)
        self.assertIn('--target thumbv6m-none-eabi\nexit=0', workspace)
        self.assertIn('--all-targets --quiet --message-format short -- -D warnings\nexit=0', workspace)
        results = [s.split() for s in workspace.splitlines() if s.startswith('test result: ok.')]
        self.assertEqual(len(results), 24)
        self.assertEqual([sum(int(r[i]) for r in results) for i in (3, 5, 7)], [2554, 0, 193])
        self.assertIn('suites=24 passed=2554 failed=0 ignored=193', workspace)
        self.assertIn('local_a_idle_p99_us=179 local_aaaa_idle_p99_us=115 '
                      'local_a_saturated_p99_us=116 local_aaaa_saturated_p99_us=62', slow)
        self.assertIn('upstream_budget_ms=1500 answers_drained_ms=1505 upstream_rejected=1 '
                      'upstream_deadlines=68 tcp_dns_flow_limit=1', slow)
        self.assertIn('test result: ok. 1 passed; 0 failed; 0 ignored;', slow)

    def test_discovery_build_workspace_and_saturated_dns(self):
        path = log_path('').parent / '2026-12-29-direct' / 'windows-052-checks.txt'
        log = path.read_text(encoding='ascii')
        self.assertEqual(log.count('cargo check --locked -j 1 --no-default-features'), 4)
        self.assertIn('--target thumbv6m-none-eabi\nexit=0', log)
        self.assertIn('--all-targets --quiet --message-format short -- -D warnings\nexit=0', log)
        self.assertEqual(log.splitlines().count('exit=0'), 7)
        workspace, pressure = log.split('  dns-052-ice.log\n')
        results = [line.split() for line in workspace.splitlines() if line.startswith('test result: ok.')]
        self.assertEqual(len(results), 24)
        self.assertEqual([sum(int(r[i]) for r in results) for i in (3, 5, 7)], [2543, 0, 191])
        self.assertIn('suites=24 passed=2543 failed=0 ignored=191', workspace)
        self.assertIn('local_a_idle_p99_us=96 local_aaaa_idle_p99_us=99 '
                      'local_a_saturated_p99_us=83 local_aaaa_saturated_p99_us=85', pressure)
        self.assertIn('upstream_budget_ms=1500 answers_drained_ms=1502 upstream_rejected=1 '
                      'upstream_deadlines=68 tcp_dns_flow_limit=1', pressure)
        self.assertIn('test result: ok. 1 passed; 0 failed; 0 ignored;', pressure)

    def test_cancellable_dial_workspace_and_targeted_repetitions(self):
        self.check_dial_workspace('cancel', CANCEL_DLL, 2562, 2417, 47)
        selected = self.check_dial_workspace('ack', ACK_DLL, 2569, 2424, 56)
        native = self.check_dial_workspace('native', NATIVE_DLL, 2570, 2425, 59)
        before = set(re.findall(r'^test (.*) \.\.\. ok$', selected, re.M))
        after = set(re.findall(r'^test (.*) \.\.\. ok$', native, re.M))
        self.assertLess(before, after)
        self.assertEqual({name.split('::')[-1] for name in after - before}, {
            'mobile_roots_load_hashed_pem_files_without_merging_stores',
            'tls_snapshots_follow_verification_time_in_both_directions',
            'fragmented_tls_retry_accepts_optional_dummy_ccs_and_rejects_malformed_records',
        })
        for case in ('racing_refills_after_asynchronous_refusals_and_reports_the_socket_error',
                     'mesh_tcp_sender_lives_until_detached_socket_is_released',
                     'mesh_tcp_ack_wrap_and_tuple_reuse_do_not_change_data_or_other_connections',
                     'mesh_tcp_ipv4_recovers_when_both_acknowledgements_are_lost',
                     'mesh_tcp_ipv6_recovers_when_both_acknowledgements_are_lost'):
            self.assertIn('::' + case + ' ... ok\n', selected)

    def test_final_workspace_and_ohos_cross_check(self):
        text = (DIRECT / 'windows-052-checks-final.txt').read_text(encoding='ascii')
        checks, default, full = text.split('cargo test --locked --workspace -j 1 --quiet')
        self.assertEqual(checks.splitlines().count('exit=0'), 7)
        self.assertEqual(checks.count('--no-default-features'), 4)
        self.assertEqual(checks.count('--all-targets -- -D warnings'), 2)
        self.assertIn('--target thumbv6m-none-eabi\n', checks)
        self.assertIn('cargo fmt --all -- --check\n', checks)
        self.assertTrue(full.startswith(' --all-features\n'))
        full, cross = full.split('RUSTFLAGS=-D warnings\n')
        for part, passed, ignored in ((default, 2425, 171), (full, 2570, 193)):
            results = re.findall(r'^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;', part, re.M)
            self.assertEqual(len(results), 24)
            self.assertEqual([sum(map(int, column)) for column in zip(*results)], [passed, ignored])
            self.assertIn(f'suites=24 passed={passed} failed=0 ignored={ignored}', part)
        self.assertIn('cargo check --locked --all-features --lib --tests --target aarch64-unknown-linux-ohos', cross)
        self.assertIn('Finished `dev` profile', cross)
        self.assertTrue(cross.endswith('exit=0\n'))

    def test_native_preserves_resource_failures_separately_from_completed_checks(self):
        initial = (DIRECT / 'windows-052-native-initial.txt').read_text(encoding='ascii')
        self.assertIn('FreeVirtualMemory was 53240 KiB', initial)
        self.assertIn('process exit status was 3221225773', initial)
        self.assertIn('rustc-LLVM ERROR: out of memory', initial)
        self.assertEqual(re.findall(r'memory allocation of (\d+) bytes failed', initial), ['294912', '28672'])
        self.assertNotIn('test result:', initial)
        checks = (DIRECT / 'windows-052-checks-native.txt').read_text(encoding='ascii')
        joint = (DIRECT / 'windows-052-joint-native.txt').read_text(encoding='ascii')
        derp = (DIRECT / 'windows-052-derper-native.txt').read_text(encoding='ascii')
        suite, = re.findall(r'^[0-9a-f]{64}  suite-052-native\.exe$', checks, re.M)
        self.assertIn(suite, joint)
        self.assertIn(suite.replace('  ', ' '), derp)

    def test_native_abi_and_official_sing_box_cover_all_selected_cases(self):
        text = (DIRECT / 'windows-052-interop-native.txt').read_text(encoding='ascii')
        abi, peer = text.split('Official sing-box 1.14.11.')
        self.assertIn(NATIVE_DLL.split()[0] + ' corduit.dll', abi)
        self.assertIn('-Wall -Wextra -Werror', abi)
        for name in ('c11.exe', 'cpp17.exe'):
            self.assertRegex(abi, rf'(?m)^[0-9a-f]{{64}} {re.escape(name)} exit=0$')
        self.assertIn(SING_BOX.replace(' ', '  '), peer)
        self.assertIn(sha256(Path(check_sing_box.__file__).read_bytes().replace(b'\r\n', b'\n')).hexdigest(), peer)
        self.assertCountEqual(re.findall(r'^[\w:]+$', peer, re.M), check_sing_box.TESTS)
        self.assertEqual(re.findall(r'^test result: ok\. (\d+) passed; 0 failed; 0 ignored;', peer, re.M),
                         ['25', '1', '7'])
        self.assertIn('suites=3 passed=33 failed=0 ignored=0', peer)

    def test_openssl_retry_with_and_without_vision_before_and_after_tls_change(self):
        text = (DIRECT / 'windows-052-tls-native.txt').read_text(encoding='ascii')
        header, *trials = text.strip().split('\n\n')
        script = Path(__file__).with_name('check_tls_retry.py')
        self.assertIn(sha256(script.read_bytes().replace(b'\r\n', b'\n')).hexdigest(), header)
        order = [('ack', ACK_DLL), ('native', NATIVE_DLL)]
        expected = [dict(vision=vision, hello_retry=retry, tls='TLSv1.3', group='x25519', bytes_each_direction=4099)
                    for vision in (False, True) for retry in (False, True)]
        for index, (trial, (build, dll)) in enumerate(zip(trials, order + order[::-1] + order, strict=True)):
            stamp, library, version, *records = trial.splitlines()
            self.assertEqual(library, dll.replace(' ', '  '))
            self.assertTrue(version.startswith('OpenSSL 3.5.9 '))
            self.assertEqual(list(map(json.loads, records)), expected)
            raw = '\r\n'.join([dll, version, *records]) + '\r\n'
            self.assertEqual(stamp, f'{sha256(raw.encode()).hexdigest()}  openssl-{build}-{1 + index // 2}.log')

    def test_http_port_collision_and_two_thread_retests(self):
        text = (DIRECT / 'windows-052-http-ack.txt').read_text(encoding='ascii')
        initial, runs = text.split('Direct runs of that executable with --test-threads=2 --color=never.')
        self.assertIn('literal_cidr_forwards_large_response_without_waiting_for_origin_eof', initial)
        self.assertIn('Failed to bind Mixed listener to 127.0.0.1:60571 (os error 10048)', initial)
        self.assertIn('test result: FAILED. 1 passed; 1 failed;', initial)
        self.assertEqual(re.findall(r'  http-ack-(\d+)\.log\n', runs), [str(n) for n in range(1, 13)])
        self.assertEqual(runs.count('test result: ok. 2 passed; 0 failed; 0 ignored;'), 12)
        self.assertEqual(runs.count('suites=1 passed=2 failed=0 ignored=0'), 12)
        self.assertEqual(runs.splitlines().count('exit=0'), 2)
        self.assertNotIn('FAILED', runs)

    def test_tunnel_retests_native_abi_and_embedded_policy(self):
        text = (DIRECT / 'windows-052-interop-ack.txt').read_text(encoding='ascii')
        abi, rest = text.split('\ntunnels-ack-1\n')
        self.assertIn(ACK_DLL.split()[0] + ' corduit.dll', abi)
        self.assertIn('c11.exe exit=0', abi)
        self.assertIn('cpp17.exe exit=0', abi)
        tunnels, rest = rest.split('\nsing-box-ack-1\n')
        self.assertEqual(len(re.findall(r'^engine::.* \.\.\. ok$', tunnels, re.M)), 65)
        self.assertEqual(len(re.findall(r'^engine::.* \.\.\. ignored$', tunnels, re.M)), 18)
        self.assertIn('::connect_ip_upgrade_carries_both_families_full_mtu_multi_reply_and_tcp_fin ... ok', tunnels)
        self.assertIn('::encrypted_tunnel_demultiplexes_concurrent_udp_and_tcp_half_close_in_both_families ... ok', tunnels)
        self.assertIn(SING_BOX.replace(' ', '  '), tunnels)
        peer, policy = rest.split('Profile policy module,')
        self.assertCountEqual(re.findall(r'^[\w:]+$', peer, re.M), check_sing_box.TESTS)
        self.assertIn('suites=3 passed=33 failed=0 ignored=0', peer)
        bridge = (DIRECT / 'windows-052-bridge-ack.txt').read_text(encoding='ascii')
        wasm, = re.findall(r'^[\da-f]{64}  corduit_profile_policy\.wasm$', bridge, re.M)
        self.assertIn(wasm, policy)
        self.assertIn('compiled_policy_handles_a_subscription_with_512_endpoints', policy)
        self.assertIn('local_ffi_applies_real_wasm_and_preserves_providers', policy)
        self.assertEqual(re.findall(r'^suites=1 passed=(\d+) failed=0 ignored=0$', policy, re.M), ['5', '5', '1'])

    def check_dial_workspace(self, build, dll, full_count, default_count, focused_count):
        text = (DIRECT / f'windows-052-checks-{build}.txt').read_text(encoding='ascii')
        checks, all_features, default = text.split('cargo test --locked --workspace -j 1 --quiet')
        self.assertEqual(checks.splitlines().count('exit=0'), 7)
        self.assertEqual(checks.count('--no-default-features'), 4)
        self.assertEqual(checks.count('--all-targets -- -D warnings'), 2)
        self.assertIn('--target thumbv6m-none-eabi\nexit=0', checks)
        self.assertTrue(all_features.startswith(' --all-features\n'))
        default, selected = default.split('All features test executable')
        for run, passed, ignored in [(all_features, full_count, 193), (default, default_count, 171)]:
            rows = [s.split() for s in run.splitlines() if s.startswith('test result:')]
            self.assertEqual(len(rows), 24)
            self.assertEqual([sum(int(r[i]) for r in rows) for i in (3, 5, 7)], [passed, 0, ignored])
        self.assertIn(dll.replace(' ', '  '), default)
        self.assertEqual(selected.count(f'test result: ok. {focused_count} passed; 0 failed; 0 ignored;'), 3)
        self.assertEqual(len(set(re.findall(r'^test (.*) \.\.\. ok$', selected, re.M))), focused_count)
        for case in ('derp_region_cancellation_during_dns_discards_the_late_answer',
                     'speed_path_cancellation_follows_the_proxy_dial_but_not_the_next_request',
                     'cancelled_lookup_keeps_its_permit_until_the_worker_finishes',
                     'cancellable_connect_checks_socket_errors_and_returns_a_blocking_stream'):
            self.assertIn('::' + case + ' ... ok\n', selected)
        return selected

    def test_concurrent_proxy_dial_closes_losing_sockets_before_return(self):
        text = (DIRECT / 'windows-052-tcp-race.txt').read_text(encoding='ascii')
        old, current = text.split('Allow up to two seconds')
        script = Path(__file__).with_name('check_tcp_race.py')
        self.assertIn(sha256(script.read_bytes().replace(b'\r\n', b'\n')).hexdigest(), current)
        self.assertEqual(old.count('could not observe the control SYNs'), 1)
        self.assertNotIn('could not observe the control SYNs', current)
        self.assertEqual(text.count('losing IPv4 sockets remained open'), 9)
        for part, first, stop in [(old, 1, 4), (current, 5, 11)]:
            runs = re.findall(r'  backlog-(\w+)-(\d+)\.log\n(.*)\n(.*)\n(\{.*\})$', part, re.M)
            order = [(name, str(n)) for n in range(first, stop)
                     for name in (('cancel', 'race') if n % 2 else ('race', 'cancel'))]
            if first == 5:
                order.extend(('ack', str(n)) for n in range(1, 4))
            self.assertEqual([(row[0], row[1]) for row in runs], order)
            for name, _, dll, peer, data in runs:
                self.assertEqual(dll, DIAL_BUILDS[name])
                self.assertEqual(peer, SING_BOX)
                row = json.loads(data)
                if first == 5:
                    self.assertEqual(row['control'], [1, 1])
                self.assertEqual((row['transfers'], row['bytes_each_direction']), (24, 32771))
                self.assertEqual(row['before']['syn_sent'], [0, 0])
                self.assertEqual(row['after']['syn_sent'], [24, 24] if name == 'cancel' else [0, 0])
                for sample in [row['before'], row['after']]:
                    self.assertGreater(sample['private_bytes'], 0)
                    self.assertGreater(sample['threads'], 0)

    def test_linux_derp_stop_and_winner_cleanup(self):
        initial = (DIRECT / 'linux-052-ack-initial.txt').read_text(encoding='ascii')
        self.assertIn("ModuleNotFoundError: No module named 'check_profile_paths'", initial)
        self.assertIn(ACK_SO + '  target/debug/libcorduit.so', initial)
        self.assertNotIn('alias_discovery', initial)
        for build in ('race', 'ack', 'native'):
            log = (DIRECT / f'linux-052-dial-{build}.txt').read_text(encoding='ascii')
            before, rest = log.split('\nafter\n')
            if build == 'race':
                self.assertIn('"stop_ms": 4998', before)
                self.assertIn('"syn_during_tls": [0, 1], "remaining": [0, 1]', before)
                self.assertIn('before_exit=1', before)
                self.assertIn('race_exit=1', before)
            checks, peers = rest.split('\ninterop\n')
            script = Path(__file__).with_name('check_derp_cancel.py')
            self.assertIn(sha256(script.read_bytes().replace(b'\r\n', b'\n')).hexdigest(), checks)
            for filename in ('target/debug/libcorduit.so', f'guest-052-{"cancel" if build == "race" else build}.tar.gz'):
                hashes = re.findall(r'^([0-9a-f]{64})  ' + re.escape(filename) + '$', rest, re.M)
                self.assertEqual(len(hashes), 2)
                self.assertEqual(hashes[0], hashes[1])
            rows = [json.loads(s) for s in checks.splitlines() if s.startswith('{')]
            self.assertEqual(len(rows), 15)
            self.assertEqual([r['syn_sent'] for r in rows if 'stop_ms' in r], [[1, 0], [0, 1], [1, 1]] * 3)
            self.assertEqual([r['winner'] for r in rows if 'winner' in r], [4, 6] * 3)
            if build == 'native':
                self.assertEqual([r['stop_ms'] for r in rows if 'stop_ms' in r], [93, 94, 92, 93, 93, 93, 93, 96, 97])
                self.assertIn('test result: ok. 106 passed; 0 failed; 23 ignored;', peers)
                self.assertIn('::mobile_roots_load_hashed_pem_files_without_merging_stores ... ok', peers)
                self.assertIn('::tls_snapshots_follow_verification_time_in_both_directions ... ok', peers)
                self.assertIn('::fragmented_tls_retry_accepts_optional_dummy_ccs_and_rejects_malformed_records ... ok', peers)
                self.assertEqual(peers.count('dual_stack_capture=ok ipv6_multicast=ok ula_tcp=ok'), 2)
                self.assertNotIn(ACK_SO, checks)
            if build == 'ack':
                self.assertIn(ACK_BUNDLE, checks)
                self.assertIn(ACK_SO + '  target/debug/libcorduit.so', checks)
                self.assertEqual([r['stop_ms'] for r in rows if 'stop_ms' in r], [97, 94, 94, 94, 96, 97, 95, 97, 95])
                self.assertIn('test result: ok. 103 passed; 0 failed; 23 ignored;', peers)
            if build in ('ack', 'native'):
                self.assertEqual(peers.count('::tcp_recovery::tests::mesh_tcp_'), 4)
                self.assertIn('::racing_refills_after_asynchronous_refusals_and_reports_the_socket_error ... ok', peers)
            for row in rows:
                self.assertEqual(row['remaining'], [0, 0])
                if 'winner' in row:
                    self.assertEqual(row['syn_during_tls'], [0, 0])
                else:
                    self.assertLess(row['stop_ms'], 1000)
            self.assertEqual(peers.count('Headscale passed with three registrations, verified clients and direct UDP blocked'), 3)
            self.assertEqual(peers.count('test result: ok. 2 passed; 0 failed; 0 ignored;'), 3)
            self.assertEqual(peers.count('routes_restored=ok'), 2)
            self.assertEqual(peers.count('dns_before_and_after=A+AAAA'), 2)
            rows = [json.loads(s) for s in peers.splitlines() if s.startswith('{')]
            self.assertEqual([r['direction'] for r in rows], ['normal-out', 'normal-in', 'strict-out', 'strict-in'])
            self.assertTrue(all(r['bytes'] == 1048579 and r['alias_discovery'] for r in rows))
            self.assertEqual(len({r['sha256'] for r in rows}), 4)

    def test_native_dial_rechecks_both_queues_after_verified_transfers(self):
        text = (DIRECT / 'windows-052-tcp-native.txt').read_text(encoding='ascii')
        header, *trials = text.strip().split('\n\n')
        script = Path(__file__).with_name('check_tcp_race.py')
        self.assertIn(sha256(script.read_bytes().replace(b'\r\n', b'\n')).hexdigest(), header)
        self.assertEqual(len(trials), 3)
        for n, trial in enumerate(trials, 1):
            stamp, dll, peer, data = trial.splitlines()
            self.assertEqual((dll, peer), (NATIVE_DLL, SING_BOX))
            raw = '\r\n'.join([dll, peer, data]) + '\r\n'
            self.assertEqual(stamp, f'{sha256(raw.encode()).hexdigest()}  backlog-native-{n}.log')
            row = json.loads(data)
            self.assertEqual(row['control'], [1, 1])
            self.assertEqual((row['transfers'], row['bytes_each_direction']), (24, 32771))
            self.assertEqual(row['before']['syn_sent'], [0, 0])
            self.assertEqual(row['after']['syn_sent'], [0, 0])
            self.assertEqual(row['after']['threads'], 14)

    def test_documented_publisher_and_client_exchange_data_with_one_fixed_endpoint(self):
        text = (DIRECT / 'windows-052-mesh-guide.txt').read_text(encoding='ascii')
        prefix, records = text.split(NATIVE_DLL + '\n')
        self.assertIn(f'{MESH_GUIDE_DIGEST}  {MESH_GUIDE_SCRIPT}', prefix)
        guides = [historical_root() / path for path in MESH_GUIDES]
        for guide in guides:
            doc = guide.read_text(encoding='utf-8')
            templates = re.findall(r'^```yaml\n(socks-port: .*?)^```$', doc, re.M | re.S)
            self.assertEqual(len(templates), 2)
            self.assertIn(sha256(''.join(templates).encode()).hexdigest() + '  ' + guide.name, prefix)
        raw = (NATIVE_DLL + '\n' + records).replace('\n', '\r\n').encode()
        for n in range(1, 4):
            self.assertIn(f'{sha256(raw).hexdigest()}  native-guide-{n}.log', prefix)
        self.assertEqual(list(map(json.loads, records.splitlines())), [
            dict(guide=guide.name, udp_family=family, tcp_targets=['office.mesh', '100.64.7.1', 'fd01:7::1'],
                 bytes_each_way=32771, server_fin=True) for guide in guides for family in (4, 6)])

    def test_standalone_slow_doh_records_every_reply_and_process_boundary(self):
        text = (DIRECT / 'windows-052-dns-standalone.txt').read_text(encoding='ascii')
        self.assertEqual(text.count('sha256=4ABEFC7354C2E97F6BE96FBBC3182AE1F37B10AEABB5A0269EFEA42ECA9A6B8F'), 2)
        self.assertEqual(re.findall(r'^trial=(\d+)$', text, re.M), ['1', '2', '3'] * 2)
        self.assertEqual(text.count('test result: ok. 1 passed; 0 failed; 0 ignored;'), 6)
        samples = re.findall(r'^local_a_idle_p99_us=(\d+) local_aaaa_idle_p99_us=(\d+) '
                             r'local_a_saturated_p99_us=(\d+) local_aaaa_saturated_p99_us=(\d+)$', text, re.M)
        self.assertEqual([tuple(map(int, sample)) for sample in samples], [
            (91, 67, 61, 44), (83, 74, 61, 53), (84, 70, 41, 38),
            (169, 71, 77, 55), (458, 84, 65, 49), (43, 64, 56, 49)])
        drains = re.findall(r'^upstream_budget_ms=1500 answers_drained_ms=(\d+) upstream_rejected=1 '
                            r'upstream_deadlines=68 tcp_dns_flow_limit=1$', text, re.M)
        self.assertEqual(list(map(int, drains)), [1508, 1515, 1510, 1502, 1509, 1503])
        boundaries = re.findall(r'^(start|end)=(\S+) (.+)$', text, re.M)
        self.assertEqual([row[0] for row in boundaries], ['start', 'end'] * 6)
        self.assertEqual([row[2] for row in boundaries], ['processes=java'] * 6 + ['cpu_ticks=java=162343750'] * 6)
        times = [datetime.fromisoformat(row[1]) for row in boundaries]
        self.assertEqual(times, sorted(set(times)))

    def test_slow_doh_after_tcp_recovery(self):
        text = (DIRECT / 'windows-052-dns-ack.txt').read_text(encoding='ascii')
        self.assertIn('NativeCommandError', text)
        self.assertIn('sha256=49E0E77EDEFA8392903F1CB9A90DD6BFCDAA690208B93619919B07C5B6BF11CF', text)
        expected = [(43, 68, 57, 53, 1513), (51, 45, 68, 61, 1513), (57, 52, 60, 41, 1502),
                    (47, 51, 53, 49, 1504), (53, 57, 54, 48, 1515), (49, 54, 57, 44, 1511)]
        self.check_pressure_trials(text, expected, 'cpu_ticks=java=131406250,java=209687500')

    def test_slow_doh_after_tls_and_system_ca_changes(self):
        text = (DIRECT / 'windows-052-dns-native.txt').read_text(encoding='ascii')
        self.assertIn('sha256=2DC4DB0D9E8156CF72AED290044FA7066EF15814DA26EA12BA1D0A80A5880035', text)
        expected = [(88, 60, 70, 73, 1501), (137, 63, 50, 41, 1501), (67, 39, 48, 44, 1512),
                    (45, 39, 44, 38, 1512), (113, 37, 42, 40, 1508), (47, 38, 58, 52, 1511)]
        self.check_pressure_trials(text, expected, 'cpu_ticks=java=126250000,java=232968750')

    def check_pressure_trials(self, text, expected, cpu_ticks):
        _, *runs = text.split('trial=')
        times = []
        for n, (run, (a, aaaa, busy_a, busy_aaaa, elapsed)) in enumerate(zip(runs, expected, strict=True), 1):
            trial, start, local, pressure, result, end = run.strip().splitlines()
            self.assertEqual(trial, str(n))
            self.assertEqual(local, f'local_a_idle_p99_us={a} local_aaaa_idle_p99_us={aaaa} '
                             f'local_a_saturated_p99_us={busy_a} local_aaaa_saturated_p99_us={busy_aaaa}')
            self.assertEqual(pressure, f'upstream_budget_ms=1500 answers_drained_ms={elapsed} upstream_rejected=1 '
                             'upstream_deadlines=68 tcp_dns_flow_limit=1')
            self.assertTrue(result.startswith('test result: ok. 1 passed; 0 failed; 0 ignored;'))
            for key, boundary in [('start', start), ('end', end)]:
                stamp, ticks = boundary.split()
                times.append(datetime.fromisoformat(stamp.removeprefix(key + '=')))
                self.assertEqual(ticks, cpu_ticks)
        self.assertEqual(times, sorted(set(times)))

    def test_mesh_roaming_trials(self):
        folder = log_path('').parent / '2026-12-29-direct'
        for build, times in [('wake', [7244, 7225, 7245]), ('ice', [7233, 7247, 7247]),
                             ('routing', [7235, 7250, 7250]), ('lan', [7274, 7261, 7277]),
                             ('ack', [7992, 7994, 7238])]:
            mesh = (folder / f'linux-052-mesh-{build}.txt').read_text(encoding='utf-8')
            _, *runs = mesh.split('trial=')
            for i, (run, elapsed) in enumerate(zip(runs, times, strict=True), 1):
                self.assertEqual(run.splitlines()[0], str(i))
                for name in ['port-preserving', 'remapped', 'ipv6', 'roaming']:
                    self.assertEqual(run.count(f'{name} passed, bidirectional ICE, 12 dual-stack UDP '
                                               'exchanges and 6 TCP streams via IPv4, IPv6 and .mesh'), 1)
                self.assertIn(f'authenticated SNAT port change 42000 -> 42011 in {elapsed} ms', run)

    def linux_tun_rows(self, build, bundle, driver):
        source = 'ack' if build == 'clean' else build
        groups = ['dial' if source == 'ack' else 'headscale', 'mesh', 'tun']
        if source in ('routing', 'lan', 'ack'):
            groups.append('profile')
        for group in groups:
            text = (DIRECT / f'linux-052-{group}-{source}.txt').read_text(encoding='utf-8')
            self.assertIn(bundle, text)
        tun = (DIRECT / f'linux-052-tun-{build}.txt').read_text(encoding='utf-8')
        header, *runs = tun.split('trial=')
        self.assertIn(bundle, header)
        self.assertIn(driver, header)
        self.assertEqual(len(runs), 3)
        rows = []
        for i, run in enumerate(runs, 1):
            lines = run.strip().splitlines()
            self.assertEqual(lines[0], str(i))
            self.assertEqual([line.split()[1] for line in lines[1:5]], [f'lane={n}' for n in range(4)])
            row = {k: int(v) for line in lines[5:] for k, v in (item.split('=') for item in line.split()) if v.isdigit()}
            self.assertEqual((row['lanes'], row['workload_ms'], row['tun_tcp_opened']), (4, 15000, 5))
            self.assertEqual(row['tun_dns_queries'], row['dns_ok'] + 1)
            self.assertEqual(row['tun_dns_responses'], row['tun_dns_queries'])
            for field in ('short_tcp_failed', 'dns_failed', 'fastun_ingress_dns_drops', 'tun_stack_drops',
                          'tun_egress_drops', 'linux_tun_rx_dropped', 'linux_tun_tx_dropped', 'tun_udp_admission_drops'):
                self.assertEqual(row[field], 0)
            rows.append(row)
        return rows

    def test_linux_tun_and_mesh_use_the_same_source_bundle(self):
        rows = self.linux_tun_rows('ice', '0ff1ffb32d3acd0d005a208ca950ec99380490f7ec00b2a4fd517ac67fac1550  guest-052-ice.tar.gz',
                                  'b63157d71a9b0adc94fd9b7be524c0711054fde2282f01e61c3705c9babee0a3')
        self.assertEqual([r['fastun_ingress_drops'] for r in rows], [204, 476, 98])
        self.assertEqual([round(r['bytes'] * 1000 / r['elapsed_ms'] / 2**20, 2) for r in rows],
                         [371.67, 400.64, 406.62])
        self.assertEqual([sum(r[key] for r in rows) for key in ('bytes', 'short_tcp_ok', 'dns_ok',
                                                                'origin_retransmitted_segments')],
                         [18_687_328_256, 7442, 7755, 2592])
        self.assertEqual([median(r[key] for r in rows) for key in ('short_tcp_p99_us', 'dns_p99_us', 'rss')],
                         [2435, 2060, 16_039_936])

    def test_linux_application_routing_and_tun(self):
        rows = self.linux_tun_rows('routing', '41851000ecc8c4a85e6af4cac82d303982b01ae8543cebd03dcfa585cae68da1  guest-052-registered.tar.gz',
                                  '779ec88b3eca38491bb46746b277979a036ca7de0ada8488749c32678db113a2')
        self.assertEqual([r['fastun_ingress_drops'] for r in rows], [763, 410, 646])
        self.assertEqual([round(r['bytes'] * 1000 / r['elapsed_ms'] / 2**20, 2) for r in rows],
                         [392.27, 420.02, 421.48])
        self.assertEqual([sum(r[key] for r in rows) for key in ('bytes', 'short_tcp_ok', 'dns_ok',
                                                                'origin_retransmitted_segments')],
                         [19_529_007_104, 7432, 7790, 2313])
        self.assertEqual([median(r[key] for r in rows) for key in ('short_tcp_p99_us', 'dns_p99_us', 'rss')],
                         [2338, 1941, 16_433_152])
        before = (DIRECT / 'linux-052-h2-before.txt').read_text()
        self.assertIn('  left: 1\n right: 3\n', before)
        self.assertIn('test result: FAILED. 52 passed; 1 failed;', before)
        after = (DIRECT / 'linux-052-headscale-routing.txt').read_text()
        self.assertEqual(after.count('::proxy_owner_h2_rechecks_rules_between_authenticated_streams ... '), 6)
        self.assertEqual(after.count('test result: ok. 1 passed; 0 failed; 0 ignored;'), 5)
        self.assertIn('::live_local_endpoints_identify_the_owner ... ok', after)
        self.assertIn('test result: ok. 53 passed; 0 failed; 22 ignored;', after)

    def test_linux_tun_on_duplex_recovery_build(self):
        driver = '9ecb46da669a068f508c56ce0624b2fb7a2e17de7e2ad799de91a17a8099447a'
        rows = self.linux_tun_rows('ack', ACK_BUNDLE, driver)
        self.assertEqual([r['fastun_ingress_drops'] for r in rows], [263, 280, 486])
        self.assertEqual([round(r['bytes'] * 1000 / r['elapsed_ms'] / 2**20, 2) for r in rows],
                         [242.36, 261.01, 270.07])
        self.assertEqual([sum(r[key] for r in rows) for key in ('bytes', 'short_tcp_ok', 'dns_ok',
                                                                'origin_retransmitted_segments')],
                         [12_320_636_928, 6511, 6974, 1395])
        self.assertEqual([median(r[key] for r in rows) for key in ('short_tcp_p99_us', 'dns_p99_us', 'rss')],
                         [7314, 4405, 16_211_968])
        rows = self.linux_tun_rows('clean', ACK_BUNDLE, driver)
        self.assertEqual([r['fastun_ingress_drops'] for r in rows], [964, 467, 1043])
        self.assertEqual([round(r['bytes'] * 1000 / r['elapsed_ms'] / 2**20, 2) for r in rows],
                         [424.80, 385.31, 397.68])
        self.assertEqual([sum(r[key] for r in rows) for key in ('bytes', 'short_tcp_ok', 'dns_ok',
                                                                'origin_retransmitted_segments')],
                         [19_144_638_464, 7448, 7768, 2462])
        self.assertEqual([median(r[key] for r in rows) for key in ('short_tcp_p99_us', 'dns_p99_us', 'rss')],
                         [2317, 2021, 16_199_680])
        for build in ('ack', 'clean'):
            text = (DIRECT / f'linux-052-tun-{build}.txt').read_text(encoding='ascii')
            original = text[text.index(ACK_BUNDLE):].replace('  target/release/', '  /home/runner/corduit-tun-load/target/release/')
            self.assertEqual(sha256(original.encode()).hexdigest(), text.split()[0])
        start, end = re.findall(r'^(?:start|end) (\S+) java=\d+,java=\d+,qemu-system-x86_64=\d+$', text, re.M)
        self.assertGreater((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds(), 45)

    def test_dual_stack_tun_and_localsend(self):
        rows = self.linux_tun_rows('lan', LAN_BUNDLE, '61c515fb23c60f3a455946acf224ed2e4ed60ac6ebfc6ace961c49f868784a26')
        self.assertEqual([r['fastun_ingress_drops'] for r in rows], [191, 88, 482])
        self.assertEqual([sum(r[key] for r in rows) for key in ('bytes', 'short_tcp_ok', 'dns_ok',
                                                                'origin_retransmitted_segments')],
                         [17_506_107_392, 7322, 7652, 2431])
        self.assertEqual([median(r[key] for r in rows) for key in ('short_tcp_p99_us', 'dns_p99_us', 'rss')],
                         [2745, 2320, 15_835_136])
        text = (DIRECT / 'linux-052-localsend.txt').read_text(encoding='ascii')
        header, *runs = text.split('trial=')
        self.assertIn('invalid DNS response for type 28', header)
        self.assertEqual(len(runs), 3)
        files = set()
        for i, run in enumerate(runs, 1):
            self.assertEqual(run.splitlines()[0], str(i))
            self.assertIn(LAN_SO + '  target/debug/libcorduit.so', run)
            self.assertIn(LAN_BUNDLE, run)
            self.assertIn('70149052a0b17f8a93d309d9caae1a0a89e6daebab53544ce348fb53159ab9d3  localsend-cli', run)
            transfers = [json.loads(line) for line in run.splitlines() if line.startswith('{')]
            self.assertEqual([r['direction'] for r in transfers], ['normal-out', 'normal-in', 'strict-out', 'strict-in'])
            for mode in ('normal', 'strict'):
                for event in ('dual_stack_capture=ok ipv6_multicast=ok ula_tcp=ok',
                              'dns_before_and_after=A+AAAA', 'routes_restored=ok'):
                    self.assertEqual(run.splitlines().count(f'{mode} {event}'), 1)
            for item in transfers:
                self.assertIs(item['alias_discovery'], True)
                self.assertGreater(item['receiver_announcements'], 0)
                self.assertEqual(item['bytes'], 1048579)
                self.assertRegex(item['sha256'], r'^[a-f0-9]{64}$')
                files.add(item['sha256'])
        self.assertEqual(len(files), 12)

    def test_ipv6_proxy_combinations_and_pinned_cold_udp(self):
        text = (DIRECT / 'windows-052-ipv6.txt').read_text(encoding='utf-8')
        before, *trials = text.split('trial=')
        self.assertIn('TimeoutError: timed out', before)
        self.assertIn('sing_box_hysteria_v2_falls_back_from_silent_ipv4_to_ipv6 ... ok', before)
        self.assertEqual(len(trials), 3)
        for i, trial in enumerate(trials, 1):
            self.assertEqual(trial.splitlines()[:3], [str(i), IPV6_DLL, SING_BOX])
            rows = [json.loads(line) for line in trial.splitlines() if line.startswith('{')]
            expected = []
            for proxy in ('http', 'socks5', 'ss'):
                for server, concurrent, pinned in [('::1', False, False), ('[::1]', False, False),
                                                   ('only.test', False, False), ('dual.test', False, False),
                                                   ('dual.test', True, False), ('dual.test', False, True)]:
                    expected.append(dict(proxy=proxy, server=server, concurrent=concurrent, pinned=pinned,
                                         dns=[1, 28] if server.endswith('.test') and not pinned else [],
                                         tcp=2, udp=0 if proxy == 'http' else 2,
                                         udp_first=proxy != 'http' and not (proxy == 'ss' and
                                                                            server == 'dual.test' and not pinned)))
            self.assertEqual(rows, expected)

        for build, dll in DIAL_BUILDS.items():
            repeated = (DIRECT / f'windows-052-ipv6-{build}.txt').read_text(encoding='ascii').splitlines()
            self.assertEqual(repeated[5:7], [dll, SING_BOX])
            self.assertEqual(list(map(json.loads, repeated[7:])), expected)
            log_hash = sha256(('\r\n'.join(repeated[5:]) + '\r\n').encode()).hexdigest()
            self.assertEqual(repeated[2:5], [f'{log_hash}  {build}-ipv6-{n}.log' for n in range(1, 4)])

    def test_wininet_and_wintun_discovery(self):
        before, final = (DIRECT / 'windows-052-lan.txt').read_text().split('Lease, WFP and Wintun verification')
        self.assertIn('0x80070057', before)
        self.assertIn('bypass=::1 set=87', before)
        self.assertIn('bypass=[fd*] v4=P ula=D', before)
        self.assertEqual(final.splitlines().count('exit=0'), 3)
        for version in (4, 6):
            self.assertIn(f'CORDUIT_WININET_LAN_V{version} default_client=direct', final)
        for group in ('224.0.0.167', '224.0.0.251', '224.0.0.252', '239.255.255.250'):
            self.assertIn(f'discovery={group} multicast=received unicast=received', final)
        _, *trials = (DIRECT / 'windows-052-wintun-lan.txt').read_text().split('trial=')
        self.assertEqual(len(trials), 8)
        for i, trial in enumerate(trials):
            name = 'relay' if i % 4 in (0, 3) else 'updated'
            self.assertTrue(trial.startswith(f'{1+i//2} driver={name}.exe\n'))
            self.assertIn('exit=0', trial.splitlines())
            values = dict(re.findall(r'(\w+)=(\d+)', trial))
            self.assertEqual(values['tun_stack_drops'], values['tun_udp_non_unicast_drops'])
            for key in ('short_tcp_failed', 'dns_failed', 'tun_udp_opened', 'tun_udp_admission_drops', 'tun_egress_drops'):
                self.assertEqual(values[key], '0')

    def test_isolated_headscale_trials(self):
        folder = log_path('').parent / '2026-12-29-direct'
        for suffix, suite in [('', '5b78348dd3c62e416b331cb1d9452c8dd11c5b7a3fae61beae3d006f64f33c79'),
                              ('-link', '89b6594f9afa1b5f689c57148628f1bf4315699502f1bb703bee6da140b22d9d'),
                              ('-state', '7e549da79e8d59578991354c24ffbed0bed7f6694f6e536a280691d54c72d379'),
                              ('-ice', '3209e7a8dc608c2fe19f653fe61b5ad5f416e87058514fed54bf35b0be6dd878'),
                              ('-routing', '0f9d46af744f6547dd3e46a3fc79b3ada33fd03ddf143151f022409328bce2fa'),
                              ('-lan', 'a08d346e2af6de1554e45f149f506bc94afdb0382ef3a4d9d5391574f6bc3584')]:
            hs = (folder / f'linux-052-headscale{suffix}.txt').read_text(encoding='utf-8')
            self.assertNotRegex(hs, r'(?i)authkey=|hskey-|privkey:|BEGIN .*PRIVATE KEY|test result: failed')
            header, *runs = hs.split('trial=')
            self.assertIn('headscale version v0.29.9', header)
            self.assertEqual(len(runs), 3)
            for i, run in enumerate(runs, 1):
                self.assertEqual(run.splitlines()[0], str(i))
                self.assertIn('b40becb5d94675a05fa7ec11a5ccd0c5c92ecaf03aee80afd3b0c05ef1cfe746', run)
                self.assertIn(suite + ' corduit-', run)
                self.assertEqual(run.count('::control_plane_interop_with_headscale ... ok'), 1)
                self.assertEqual(run.count('::derp_relay_interop_with_headscale ... ok'), 1)
                self.assertEqual(run.count('test result: ok. 2 passed; 0 failed; 0 ignored;'), 1)
                self.assertIn('Headscale passed with three registrations, verified clients and direct UDP blocked', run)
        self.assertIn('test result: ok. 32 passed; 0 failed; 16 ignored;', (folder / 'linux-052-headscale-link.txt').read_text())
        ice = (folder / 'linux-052-headscale-ice.txt').read_text(encoding='utf-8')
        self.assertIn('test result: ok. 43 passed; 0 failed; 21 ignored;', ice)
        self.assertIn('::mesh_upgrade_bounds_dual_stack_probes_and_discards_expired_pairs ... ok', ice)
        state = (folder / 'linux-052-headscale-state.txt').read_text(encoding='utf-8')
        self.assertIn('test result: ok. 39 passed; 0 failed; 19 ignored;', state)
        self.assertIn('f6fca420f957ebe2d36c1ca74f20c516cec4728aa22a59bb4f7cf8a2dbfcb0c1  guest-052-state.tar.gz', state)
        for name in ('tailscale_state_preserves_keys_and_rejects_invalid_files_before_dial',
                     'typed_keys_reject_public_private_substitution', 'private_file_keeps_the_original_until_a_complete_write'):
            self.assertIn(f'::{name} ... ok', state)

    def test_derp_link_recovery_and_resource_limits(self):
        folder = log_path('').parent / '2026-12-29-direct'
        log = (folder / 'windows-052-derp.txt').read_text(encoding='utf-8')
        def section(suffix):
            block = log.split('  suite-052-' + suffix + '.exe\n')[1].split('\n\n')[0]
            return block.splitlines()

        before = section('link-before')
        self.assertIn('IPv6 UDP request timed out', before[0])
        self.assertTrue(before[-1].startswith('test result: FAILED. 1 passed; 1 failed;'))
        for build, repeats, count in [('link', 6, 8), ('limits', 12, 3), ('state', 6, 18)]:
            lines = section(build)
            if build == 'state':
                boundary = lines.index('Added tests in the 104-test joint run')
                added = lines[boundary + 1:-1]
                self.assertEqual(len(set(added)), 12)
                self.assertTrue(set(added).issubset(lines[:boundary]))
                self.assertTrue(lines[-1].startswith('test result: ok. 104 passed; 0 failed; 0 ignored;'))
                lines = lines[:boundary]
                self.assertEqual(sum('private_mesh_derp_first_datagram_after_' in test for test in added), 4)
                for name in ('live_publisher_disconnect', 'same_region_publisher_reconnect',
                             'derp_official_two_workers_sustain_simultaneous_traffic'):
                    self.assertTrue(any(test.endswith(name) for test in added))
            tests = [line for line in lines if '::' in line]
            self.assertEqual(len(tests), count)
            self.assertEqual(len(set(tests)), count)
            results = [line for line in lines if line.startswith('test result: ')]
            self.assertEqual(len(results), repeats)
            for result in results:
                self.assertTrue(result.startswith(f'test result: ok. {count} passed; 0 failed; 0 ignored;'))
            if build == 'link':
                self.assertTrue(set(before[1:-1]).issubset(tests))
                self.assertTrue(any(test.endswith('after_same_region_reconnect') for test in tests))

    def test_standalone_derper_failover_and_return(self):
        self.check_derper(DIRECT / 'windows-052-derper.txt', 6, 18)
        self.check_derper(DIRECT / 'windows-052-derper-routing.txt', 3, 19)
        self.check_derper(DIRECT / 'windows-052-derper-hosts.txt', 3, 19, IPV6_DLL)
        for build, dll in DIAL_BUILDS.items():
            self.check_derper(DIRECT / f'windows-052-derper-{build}.txt', 3, 19, dll)

    def test_idle_derp_client_reopens_only_the_retired_region(self):
        text = (DIRECT / 'windows-052-derp-idle.txt').read_text(encoding='ascii')
        header, *trials = text.strip().split('\n\n')
        for name in ('check_derp_idle.py', 'check_derper.py', 'check_mesh_upgrade.py'):
            self.assertIn(f'{previous_relay_script(name)}  scripts/{name}', header)
        self.assertEqual(len(trials), 3)
        for index, trial in enumerate(trials, 1):
            stamp, dll, peer, data = trial.splitlines()
            self.assertEqual((dll, peer), (NATIVE_DLL, DERPER))
            raw = '\r\n'.join([dll, peer, data, '']).encode()
            self.assertEqual(stamp, f'{sha256(raw).hexdigest()}  native-idle-{index}.log')
            self.check_idle_regions(json.loads(data))

    def check_idle_regions(self, row):
        self.assertTrue(89000 <= row.pop('idle_ms') <= 115000)
        initial, resumed = row.pop('exchange_ms')
        self.assertTrue(0 < initial < 10000 and 0 < resumed < 10000)
        self.assertEqual(row, dict(client_regions=[[1, 2], [1], [1, 2]], publisher_regions=[1, 2],
                                   selected=[2, 2], pings=[3, 3, 3], udp_echoes=[2, 2]))

    def test_joint_suite_keeps_prior_interop_and_duplex_regressions(self):
        def cases(name, count):
            text = (DIRECT / f'windows-052-{name}.txt').read_text(encoding='ascii')
            tests = re.findall(r'^\w+(?:::\w+)+$', text, re.M)
            self.assertEqual(len(tests), count)
            self.assertEqual(len(set(tests)), count)
            self.assertIn(f'test result: ok. {count} passed; 0 failed; 0 ignored;', text)
            return set(tests)

        old = cases('hosts', 123)
        new = cases('joint-ack', 132)
        native = cases('joint-native', 135)
        self.assertLess(new, native)
        self.assertEqual({name.split('::')[-1] for name in native - new}, {
            'mobile_roots_load_hashed_pem_files_without_merging_stores',
            'tls_snapshots_follow_verification_time_in_both_directions',
            'fragmented_tls_retry_accepts_optional_dummy_ccs_and_rejects_malformed_records',
        })
        self.assertLess(old, new)
        self.assertEqual(sum('::tcp_recovery::tests::mesh_tcp_' in test for test in new - old), 4)
        for case in ('sing_box_hysteria_v1_tcp_and_udp', 'sing_box_hysteria_v2_tcp_and_udp',
                     'sing_box_tuic_v5_tcp_and_udp', 'private_mesh_two_devices_turn_dual_stack',
                     'private_mesh_go_peer_checks_ice_and_encrypted_lookup'):
            self.assertTrue(any(t.endswith('::' + case) for t in new))

    def test_duplex_ack_stalls_and_in_flight_retests(self):
        repro = (DIRECT / 'windows-052-ack-reproduction.txt').read_text(encoding='ascii')
        self.assertEqual(re.findall(r'  left: (\d+)\n right: 32768', repro), ['4528', '4488'])
        self.assertIn('test result: FAILED. 0 passed; 2 failed;', repro)
        self.assertIn('test result: ok. 5 passed; 0 failed;', repro)
        before = (DIRECT / 'windows-052-duplex-race.txt').read_text(encoding='ascii')
        self.assertIn(RACE_DLL.replace(' ', '  '), before)
        self.assertEqual(re.findall(r'live TCP transfer stalled at \[(\d+), \1\]', before),
                         ['4528', '4488', '5768', '4488'])
        self.assertEqual(before.count('  trace-race-'), 10)
        snapshots = [json.loads(s[s.index('[['):]) for s in before.splitlines() if s.startswith('diagnose ')]
        self.assertEqual(len(snapshots), 6)
        for pair in snapshots:
            self.assertEqual(len(pair), 2)
            self.assertEqual(pair[0][0], pair[1][0])
            for selected, valid, regions in pair:
                self.assertTrue(valid)
                self.assertEqual([region['id'] for region in regions if region['state'] == 'connected'], [selected])

        after = (DIRECT / 'windows-052-duplex-ack.txt').read_text(encoding='ascii')
        self.assertIn(ACK_DLL.replace(' ', '  '), after)
        self.assertNotIn('RuntimeError', after)
        streams, *trials = re.split(r'  ack-cut-\d+.log\n', after)
        rows = [json.loads(s) for s in streams.splitlines() if s.startswith('{')]
        self.assertEqual([r.pop('finish_ms') for r in rows], [[3197, 1199], [3201, 1169], [3183, 1200]])
        self.assertEqual([r.pop('regional_drops') for r in rows], [[0, 2, 8], [0, 0, 4], [0, 0, 4]])
        self.assertEqual(rows, [dict(families=[4, 6], selected=[1, 2, 1], tcp_connections=2,
                                     bytes_each_way_per_cut=262175, client_tail_bytes=97, both_fins=True)] * 3)
        self.assertEqual(len(trials), 16)
        cuts = []
        for trial in trials:
            rows = [json.loads(s) for s in trial.splitlines() if s.startswith('{')]
            self.assertEqual(len(rows), 5)
            self.assertEqual([r['selected'] for r in rows[::2]], [1, 2, 1])
            self.assertEqual([r['udp_echoes'] for r in rows[::2]], [2, 2, 2])
            self.assertEqual([r['stopped'] for r in rows[1::2]], [1, 2])
            self.assertEqual([r['host'] for r in rows[1::2]], ['100.64.7.2', 'fd01:7::2'])
            cuts.extend(rows[1::2])
        for r in cuts:
            self.assertEqual(r['tcp_bytes_each'], 524319)
            self.assertEqual(r['udp_sent'], [8, 8])
            for echoed, delivered in zip(r['udp_echoed'], r['udp_delivered'], strict=True):
                self.assertTrue(0 <= echoed <= delivered <= 8)
        times = [r['tcp_finish_ms'] for r in cuts]
        self.assertEqual((min(times), median(times), max(times)), (1152, 1212.5, 1815))
        self.assertEqual([sum(r['udp_delivered'][i] for r in cuts) for i in range(2)], [30, 238])
        self.assertEqual([sum(r['udp_echoed'][i] for r in cuts) for i in range(2)], [30, 233])

    def test_native_derp_recovery_records_udp_loss_on_both_sides_of_shutdown(self):
        text = (DIRECT / 'windows-052-duplex-native.txt').read_text(encoding='ascii')
        streams, single = text.split('Separate --in-flight trials.')
        self.assertIn(NATIVE_DLL.replace(' ', '  '), streams)
        self.assertNotIn('RuntimeError', text)
        rows = [json.loads(line) for line in streams.splitlines() if line.startswith('{')]
        self.assertEqual([r.pop('regional_drops') for r in rows], [[0, 0, 3], [0, 2, 7], [0, 0, 4]])
        self.assertEqual([r.pop('finish_ms') for r in rows], [[3212, 1188], [3214, 1243], [3253, 1179]])
        self.assertEqual(rows, [dict(families=[4, 6], selected=[1, 2, 1], tcp_connections=2,
                                     bytes_each_way_per_cut=262175, client_tail_bytes=97, both_fins=True)] * 3)
        rows = [json.loads(line) for line in single.splitlines() if line.startswith('{')]
        self.assertEqual(len(rows), 15)
        stable = [row for row in rows if 'selected' in row]
        self.assertEqual([r['selected'] for r in stable], [1, 2, 1] * 3)
        self.assertEqual([r['udp_echoes'] for r in stable], [2] * 9)
        self.assertEqual([r['drops'] for r in stable], [0, 0, 3, 0, 2, 7, 0, 1, 5])
        cuts = [row for row in rows if 'stopped' in row]
        self.assertEqual([r['stopped'] for r in cuts], [1, 2] * 3)
        self.assertEqual([r['host'] for r in cuts], ['100.64.7.2', 'fd01:7::2'] * 3)
        self.assertEqual([r['tcp_bytes_each'] for r in cuts], [524319] * 6)
        self.assertEqual([r['tcp_finish_ms'] for r in cuts], [1184, 1182, 1149, 1158, 1183, 1132])
        self.assertEqual([r['udp_sent'] for r in cuts], [[8, 8]] * 6)
        for key in ('udp_delivered', 'udp_echoed'):
            self.assertEqual([r[key] for r in cuts], [[0, 8], [2, 8]] + [[0, 8]] * 4)

    def test_dual_stack_streams_survive_two_outages_and_half_close(self):
        text = (DIRECT / 'windows-052-derper-stream.txt').read_text(encoding='ascii')
        streams, single = text.split('Separate --in-flight trials')
        self.assertIn(CANCEL_DLL.replace(' ', '  '), streams)
        for name in ('check_derp_stream.py', 'check_derper.py', 'check_mesh_upgrade.py'):
            self.assertIn(f'{previous_relay_script(name)}  scripts/{name}', streams)
        rows = [json.loads(s) for s in streams.splitlines() if s.startswith('{')]
        self.assertEqual(len(rows), 4)
        self.assertEqual([r.pop('regional_drops') for r in rows], [[0, 1, 5], [0, 0, 4]] * 2)
        first, second = zip(*(r.pop('finish_ms') for r in rows), strict=True)
        self.assertEqual((min(first), median(first), max(first)), (3178, 3197, 3211))
        self.assertEqual((min(second), median(second), max(second)), (1146, 1201.5, 1241))
        self.assertEqual(rows, [dict(families=[4, 6], selected=[1, 2, 1], tcp_connections=2,
                                     bytes_each_way_per_cut=262175, client_tail_bytes=97, both_fins=True)] * 4)
        rows = [json.loads(s) for s in single.splitlines() if s.startswith('{')]
        self.assertEqual(len(rows), 15)
        self.assertEqual([r['drops'] for r in rows[4::5]], [0, 4, 3])
        cuts = [r for r in rows if 'stopped' in r]
        self.assertEqual([r['stopped'] for r in cuts], [1, 2] * 3)
        self.assertEqual([r['tcp_bytes_each'] for r in cuts], [524319] * 6)
        self.assertEqual([r['udp_sent'] for r in cuts], [[8, 8]] * 6)
        for key in ('udp_delivered', 'udp_echoed'):
            self.assertEqual([sum(r[key][group] for r in cuts) for group in range(2)], [8, 48])

    def test_derper_loss_during_duplex_transfer_keeps_udp_outcomes_separate(self):
        text = (DIRECT / 'windows-052-derper-transfer.txt').read_text(encoding='ascii')
        active, steady = text.split('Without --in-flight.')
        header, *runs = active.split('trial=')
        self.assertIn(IPV6_DLL.replace(' ', '  '), header)
        for name in ('check_derper.py', 'check_mesh_upgrade.py'):
            self.assertIn(f'{previous_relay_script(name)}  scripts/{name}', header)
        self.assertEqual(len(runs), 4)

        def records(section):
            return [json.loads(line) for line in section.splitlines() if line.startswith('{')]

        stable = records(steady)
        self.assertEqual(stable, [dict(connected=regions, selected=selected, udp_echoes=2, drops=0)
                                  for regions, selected in [({'1': 1, '2': 1}, 1), ({'2': 1}, 2), ({'1': 2}, 1)]])
        transfers = []
        for i, (run, drops) in enumerate(zip(runs, [[0, 0, 1], [0, 2, 2], [0, 0, 0], [0, 1, 6]], strict=True), 1):
            self.assertEqual(run.splitlines()[0], str(i))
            rows = records(run)
            self.assertEqual(rows[::2], [dict(row, drops=d) for row, d in zip(stable, drops, strict=True)])
            self.assertEqual([(row['stopped'], row['host']) for row in rows[1::2]], [(1, '100.64.7.2'), (2, 'fd01:7::2')])
            transfers.extend(rows[1::2])
        self.assertEqual([row['tcp_bytes_each'] for row in transfers], [524319] * 8)
        self.assertEqual([row['tcp_finish_ms'] for row in transfers], [1198, 1185, 1196, 1185, 1160, 1181, 1181, 1196])
        self.assertEqual([row['udp_sent'] for row in transfers], [[8, 8]] * 8)
        for field in ('udp_delivered', 'udp_echoed'):
            self.assertEqual([row[field] for row in transfers], [[0, 8]] * 2 + [[6, 8]] + [[0, 8]] * 5)

    def check_derper(self, path, trials, count, dll=ROUTING_DLL):
        text = path.read_text(encoding='utf-8')
        self.assertNotRegex(text, r'(?i)privkey:|nodekey:|BEGIN .*PRIVATE KEY|test result: failed')
        header, *runs = text.split('trial=')
        self.assertIn(DERPER, header)
        self.assertIn('tailscale.com@v1.104.4', header)
        self.assertEqual(len(runs), trials)
        self.check_derper_suite(runs[0], count)
        if count == 19:
            self.assertIn(dll, header)
        for i, run in enumerate(runs, 1):
            self.assertEqual(run.splitlines()[0], str(i))
            rows = [json.loads(line) for line in run.splitlines() if line.startswith('{')]
            self.check_derper_round(rows, upgrades=i <= 3)

    def check_derper_suite(self, output, count):
        self.assertIn(f'test result: ok. {count} passed; 0 failed; 0 ignored;', output)
        tests = {line for line in output.splitlines() if line.startswith('test ') and line.endswith(' ... ok')}
        self.assertEqual(len(tests), count)
        if count == 19:
            self.assertTrue(any('while_publisher_primary_is_registering' in t for t in tests))
        return tests

    def check_derper_round(self, rows, *, upgrades, drops=(0, 0, 0)):
        direct, changes = rows[:-3], rows[-3:]
        self.assertEqual([r['scenario'] for r in direct], ['reply', 'request', 'ipv6'] if upgrades else [])
        for row in direct:
            self.assertEqual(row['udp_echoes'], 2)
            self.assertTrue(0 < row['elapsed_ms'] < 24000)
            expected = (4, 2, 6) if row['scenario'] == 'ipv6' else (2, 0, 4)
            self.assertEqual((row['mapped'], row['blocked_v4'], row['direct_family']), expected)
        regions = [({'1': 1, '2': 1}, 1), ({'2': 1}, 2), ({'1': 2}, 1)]
        self.assertEqual(changes, [dict(connected=connected, selected=selected, udp_echoes=2, drops=count)
                                   for (connected, selected), count in zip(regions, drops, strict=True)])

    def linux_dual_logs(self):
        text = (DIRECT / 'linux-052-dual.txt').read_text(encoding='ascii')
        self.assertNotRegex(text, r'(?i)privkey:|nodekey:|BEGIN .*PRIVATE KEY|test result: failed|Traceback')
        header, *chunks = re.split(r'\n\[([\w-]+)\]\n', text)
        self.assertIn('7f903c2f2a5125b83481d3cd8b9610e50ca8afcc0a8c9137b56729bfcb5bf331  guest-052-dual.tar.gz', header)
        self.assertIn('tailscale.com@v1.104.4 h1:3UXjZjDdD3o3FTYcdFARD1ZLyHOHdhQYqdYOjvbHSpk=', header)
        for program in (DUAL_SO, DUAL_SUITE, LINUX_DERPER, LINUX_SING_BOX):
            digest, name = program.split()
            path = 'target/debug/' + name if program == DUAL_SO else name
            self.assertIn(f'{digest}  {path}', header)
        for name in ('derper', 'derp_stream', 'derp_idle', 'mesh_upgrade', 'mesh_guide', 'profile_paths',
                     'ipv6_proxies', 'tunnel_peers'):
            script = f'check_{name}.py'
            self.assertIn(f'{previous_relay_script(script)}  scripts/{script}', header)
        logs = {}
        for name, contents in zip(chunks[::2], chunks[1::2], strict=True):
            self.assertNotIn(name, logs)
            files = [f'{name}-{i}' for i in (1, 2, 3)] if name in ('profile', 'ipv6', 'guide') else [name]
            *stamps, raw = contents.split('\n', len(files))
            digest = sha256(raw.encode()).hexdigest()
            self.assertEqual(stamps, [f'{digest}  linux-052-dual-{f}.log' for f in files])
            logs[name] = raw
        self.assertEqual(len(logs), 16)
        return header, logs

    def test_linux_dual_stack_profiles_and_documented_mesh_match_windows(self):
        header, logs = self.linux_dual_logs()
        self.check_profile_results(logs['profile'].splitlines(), [DUAL_SO, LINUX_SING_BOX])
        ipv6 = (DIRECT / 'windows-052-ipv6-native.txt').read_text(encoding='ascii')
        self.assertEqual(logs['ipv6'].splitlines(), [DUAL_SO, LINUX_SING_BOX, *ipv6.splitlines()[7:]])
        guide = (DIRECT / 'windows-052-mesh-guide.txt').read_text(encoding='ascii')
        for line in guide.splitlines():
            if line.endswith('(publisher and client YAML)'):
                self.assertIn(line, header)
        self.assertEqual(logs['guide'], DUAL_SO + '\n' + guide.split(NATIVE_DLL + '\n')[1])

    def test_linux_official_derp_suite_in_guest_and_private_namespace(self):
        _, logs = self.linux_dual_logs()
        original = (DIRECT / 'windows-052-derper-native.txt').read_text(encoding='ascii')
        expected = self.check_derper_suite(original, 19)
        upgrades = []
        for name in ('relay-1', 'relay-2', 'relay-3', 'ci-net'):
            section = logs[name]
            self.assertEqual(section.splitlines()[:2], [LINUX_DERPER, DUAL_SO])
            if name in ('relay-1', 'ci-net'):
                self.assertEqual(section.splitlines()[2], DUAL_SUITE)
                self.assertEqual(self.check_derper_suite(section, 19), expected)
            rows = [json.loads(line) for line in section.splitlines() if line.startswith('{')]
            self.check_derper_round(rows, upgrades=True)
            if name != 'ci-net':
                upgrades.append([r['elapsed_ms'] for r in rows[:3]])
        self.assertEqual(list(map(median, zip(*upgrades, strict=True))), [532, 6553, 1297])
        idle = []
        for n in (1, 2, 3):
            library, peer, row = logs[f'idle-{n}'].splitlines()
            self.assertEqual((library, peer), (DUAL_SO, LINUX_DERPER))
            status = json.loads(row)
            idle.append((status['idle_ms'], status['exchange_ms'][1]))
            self.check_idle_regions(status)
        self.assertEqual(idle, [(100399, 18), (100264, 19), (100233, 20)])

    def test_linux_relay_preserves_duplex_tcp_and_records_udp_loss(self):
        _, logs = self.linux_dual_logs()
        cuts, streams = [], []
        for n, drops in enumerate([(0, 1, 11), (0, 1, 5), (0, 1, 2)], 1):
            library, peer, data = logs[f'stream-{n}'].splitlines()
            self.assertEqual((library, peer), (DUAL_SO, LINUX_DERPER))
            streams.append(json.loads(data))
            peer, library, *data = logs[f'cut-{n}'].splitlines()
            self.assertEqual((library, peer), (DUAL_SO, LINUX_DERPER))
            rows = list(map(json.loads, data))
            self.check_derper_round(rows[::2], upgrades=False, drops=drops)
            self.assertEqual([(r['stopped'], r['host']) for r in rows[1::2]], [(1, '100.64.7.2'), (2, 'fd01:7::2')])
            cuts.extend(rows[1::2])
        self.assertEqual([r.pop('finish_ms') for r in streams], [[1107, 1161], [2092, 1161], [3115, 3105]])
        self.assertEqual([r.pop('regional_drops') for r in streams], [[0, 0, 2], [0, 1, 2], [0, 1, 11]])
        self.assertEqual(streams, [dict(families=[4, 6], selected=[1, 2, 1], tcp_connections=2,
                                        bytes_each_way_per_cut=262175, client_tail_bytes=97, both_fins=True)] * 3)
        self.assertEqual([r['tcp_bytes_each'] for r in cuts], [524319] * 6)
        times = [r['tcp_finish_ms'] for r in cuts]
        self.assertEqual(times, [1174, 1171, 1127, 1136, 1164, 1177])
        self.assertEqual((min(times), median(times), max(times)), (1127, 1167.5, 1177))
        self.assertEqual([r['udp_sent'] for r in cuts], [[8, 8]] * 6)
        self.assertEqual([r['udp_delivered'] for r in cuts], [[0, 8], [0, 8], [1, 7], [0, 8], [0, 8], [1, 8]])
        self.assertEqual([r['udp_echoed'] for r in cuts], [[0, 8], [0, 8], [1, 7], [0, 8], [0, 8], [0, 8]])
        for r in cuts:
            for delivered, echoed in zip(r['udp_delivered'], r['udp_echoed'], strict=True):
                self.assertTrue(0 <= echoed <= delivered <= 8)
        self.assertEqual([sum(r['udp_delivered'][i] for r in cuts) for i in range(2)], [2, 47])
        self.assertEqual([sum(r['udp_echoed'][i] for r in cuts) for i in range(2)], [1, 47])

    def test_derp_direct_upgrade_trials(self):
        folder = log_path('').parent / '2026-12-29-direct'
        log = (folder / 'windows-052-ice.txt').read_text(encoding='utf-8')
        before, *runs = log.split('trial=')
        self.assertIn('test result: FAILED. 1 passed; 1 failed;', before)
        self.assertEqual(before.count('"verified_direct": [false, false]'), 2)
        self.assertIn('ipv6 timed out, mappings=4, blocked_v4=2', before)
        self.assertEqual(before.count('test result: ok. 7 passed; 0 failed; 0 ignored;'), 6)
        self.assertEqual(before.count('test result: ok. 9 passed; 0 failed; 0 ignored;'), 6)
        self.assertIn('test result: ok. 109 passed; 0 failed; 0 ignored;', before)
        self.assertIn('9ecef96886758c799908c33bf7947f51dabfa2b9b02c5dea024773b52031b3fa  suite-052-ice.exe', before)
        addition = before.split('Added tests relative to the 104-test joint run in windows-052-derp.txt\n')[1]
        added = addition.split('test result:')[0].splitlines()
        self.assertEqual(len(set(added)), 5)
        for name in added:
            self.assertTrue('::private_mesh_' in name or '::mesh_upgrade_' in name)
            self.assertGreaterEqual(before.splitlines().count(name), 2)
        self.assertIn('3d4a69d0009d532af58f2b237d64c141def60990e0c5e9cef7b00b15c7450e1e corduit-052-ice.dll', before)
        self.assertEqual(len(runs), 3)
        elapsed = []
        for i, run in enumerate(runs, 1):
            number, *data = run.strip().splitlines()
            self.assertEqual(number, str(i))
            cases = list(map(json.loads, data))
            self.assertEqual([r['scenario'] for r in cases], ['reply', 'request', 'ipv6'])
            elapsed.append([r.pop('elapsed_ms') for r in cases])
            for row in cases:
                name = row.pop('scenario')
                if name == 'ipv6':
                    self.assertEqual(row, dict(mapped=4, blocked_v4=2, regions=[[2], [2]], direct_family=6, udp_echoes=2))
                else:
                    self.assertEqual(row, dict(mapped=2, blocked_v4=0, regions=[[2], [1, 2]], direct_family=4, udp_echoes=2))
        self.assertEqual(elapsed, [[543, 6577, 1306], [578, 6605, 1370], [571, 6625, 1324]])

    def test_public_speed_results_are_complete_and_redacted(self):
        path = log_path('').parent / '2026-12-29-direct' / 'windows-052-speed.txt'
        lines = path.read_text(encoding='utf-8').splitlines()
        rpc, flutter = (DIRECT / 'windows-052-speed-hosts.txt').read_text(encoding='utf-8').split('ArcadiaPlus Flutter')
        lines.extend(rpc.splitlines())
        lines.extend((DIRECT / 'windows-052-speed-cancel.txt').read_text(encoding='utf-8').splitlines())
        rows = [i for i, line in enumerate(lines) if line.startswith('{')]
        self.assertEqual([lines[i-2] for i in rows], [
            '39d46e7c7a45635b6f8742feed1c6260d033eddd899da964c8a14e87ccb30215 speed-test-host.dll',
            '3d4a69d0009d532af58f2b237d64c141def60990e0c5e9cef7b00b15c7450e1e corduit-052-ice.dll', ROUTING_DLL,
            IPV6_DLL, CANCEL_DLL])
        self.assertEqual([json.loads(lines[i])['same_exit'] for i in rows], [False, True, True, False, False])
        self.assertEqual([[r['colo'] for r in json.loads(lines[i])['results']] for i in rows],
                         [['HKG', 'LAX'], ['HKG', 'HKG'], ['HKG', 'HKG'], ['LAX', 'HKG'], ['HKG', 'LAX']])
        for i in rows:
            self.assertRegex(lines[i - 2], r'^[a-f0-9]{64} [\w-]+\.dll$')
            self.assertEqual(lines[i - 1], SING_BOX)
            row = json.loads(lines[i])
            self.assertEqual(set(row), {'results', 'same_exit', 'direct_connects', 'proxy_connects'})
            self.assertIs(type(row['same_exit']), bool)
            self.assertEqual((row['direct_connects'], row['proxy_connects']), (0, 1))
            self.assertEqual([r['path'] for r in row['results']], ['direct', 'proxy'])
            for result in row['results']:
                self.assertEqual(set(result), {'path', 'server_operator', 'server_city', 'colo', 'download_bytes',
                                 'upload_bytes', 'download_mbps', 'upload_mbps', 'latency_ms', 'exit_family',
                                 'exit_isp_present', 'exit_city_present'})
                self.assertEqual(result['server_operator'], 'Cloudflare')
                self.assertTrue(result['server_city'].strip())
                self.assertRegex(result['colo'], '^[A-Z]{3}$')
                self.assertIn(result['exit_family'], (4, 6))
                self.assertIs(result['exit_isp_present'], True)
                self.assertIs(result['exit_city_present'], True)
                self.assertEqual((result['download_bytes'], result['upload_bytes']), (8 << 20, 2 << 20))
                for metric in ('download_mbps', 'upload_mbps', 'latency_ms'):
                    self.assertTrue(isfinite(result[metric]) and result[metric] > 0)
        app = (DIRECT / 'windows-052-arcadia.txt').read_text(encoding='utf-8')
        failed, retried = app.split('Isolated public retest')
        self.assertIn('Actual: SpeedTestPhase:<SpeedTestPhase.unavailable>', failed)
        self.assertIn('+56 -1: Some tests failed.', failed)
        self.assertNotIn('"isp_present"', failed)
        flutter += retried + (DIRECT / 'windows-052-arcadia-pinned.txt').read_text(encoding='utf-8')
        readings = [json.loads(line) for line in flutter.splitlines() if line.startswith('{')]
        self.assertEqual(flutter.count('+1: All tests passed!'), 5)
        self.assertEqual([(r['path'], r['connects']) for r in readings], [('direct', 0), ('proxy', 1)] * 5)
        for row in readings:
            self.assertEqual(set(row), {'path', 'connects', 'site', 'family', 'isp_present', 'city_present',
                                        'down_mbps', 'up_mbps', 'latency_us'})
            self.assertIn(row['site'], ('Cloudflare · Hong Kong · HKG', 'Cloudflare · Los Angeles · LAX'))
            self.assertEqual(row['family'], 'IPv6')
            self.assertIs(row['isp_present'], True)
            self.assertIs(row['city_present'], True)
            for key in ('down_mbps', 'up_mbps', 'latency_us'):
                self.assertTrue(isfinite(row[key]) and row[key] > 0)

    def test_public_speed_preserves_failures_and_separate_ipv4_retests(self):
        text = (DIRECT / 'windows-052-speed-ack.txt').read_text(encoding='utf-8')
        self.assertNotRegex(text, r'"(ip|isp|city|organization|location)"\s*:')
        self.assertEqual(text.count('fixture_dns=https://223.5.5.5/dns-query family=IPv4'), 3)
        self.assertIn(SING_BOX.replace(' ', '  '), text)
        self.assertIn(SPEED_DIGEST, text)
        rpc, app = text.split('ArcadiaPlus tests use the Rust bridge.')
        for dll in [RACE_DLL, ACK_DLL]:
            self.assertIn(dll.replace(' ', '  '), rpc)
        self.assertIn('RuntimeError: direct failed, direct connect: timed out', rpc)
        rows = [json.loads(s) for s in rpc.splitlines() if s.startswith('{')]
        self.assertEqual(len(rows), 3)
        self.assertEqual([(r['direct_connects'], r['proxy_connects']) for r in rows], [(0, 1)] * 3)
        failed = [r for row in rows[:2] for r in row['results']]
        self.assertTrue(rows[2]['same_exit'])
        self.assertEqual([r['path'] for r in rows[2]['results']], ['direct', 'proxy'])
        for r in rows[2]['results']:
            self.assertEqual((r['server_operator'], r['server_city'], r['colo']), ('Cloudflare', 'Hong Kong', 'HKG'))
            self.assertEqual((r['download_bytes'], r['upload_bytes'], r['exit_family']), (8 << 20, 2 << 20, 4))
            self.assertTrue(r['exit_isp_present'] and r['exit_city_present'])
            for k in ('download_mbps', 'upload_mbps', 'latency_ms'):
                self.assertTrue(isfinite(r[k]) and r[k] > 0)
        attempts = [json.loads(s) for s in app.splitlines() if s.startswith('{')]
        self.assertEqual(app.count('Some tests failed.'), 3)
        self.assertEqual(app.count('+1: All tests passed!'), 2)
        failed.extend(attempts[:5])
        pair = [('direct', 'connect'), ('proxy', 'tls')]
        self.assertEqual([(r['path'], r['failure']) for r in failed], pair * 2 + pair[:1] + pair * 2)
        for r in failed:
            self.assertEqual(set(r), {'path', 'failure', 'elapsed_ms'})
            self.assertGreater(r['elapsed_ms'], 0)
        self.assertEqual([(r['path'], r['connects']) for r in attempts[5:]], [('direct', 0), ('proxy', 1)] * 2)
        self.assertEqual([r['site'].split(' · ')[-1] for r in attempts[5:]], ['HKG', 'HKG', 'LHR', 'HKG'])
        for r in attempts[5:]:
            self.assertEqual(r['family'], 'IPv4')
            self.assertTrue(r['isp_present'] and r['city_present'])
            for k in ('down_mbps', 'up_mbps', 'latency_us'):
                self.assertTrue(isfinite(r[k]) and r[k] > 0)

    def test_native_public_speed_separates_system_dns_and_explicit_ipv4(self):
        text = (DIRECT / 'windows-052-speed-native.txt').read_text(encoding='utf-8')
        header, rpc, default, full = re.split(r'\n(?:rpc|default|all)\n', text)
        self.assertIn(NATIVE_DLL.replace(' ', '  '), rpc)
        self.check_public_speed(text, header, rpc, default, full, 'native', True,
                                ['HKG', 'HKG'], ['LHR', 'HKG'], ['HKG', 'LHR'])

    def test_recovery_public_speed_uses_the_tested_libraries(self):
        for batch, same_exit, rpc_sites, default_sites in [
            ('hot15', True, ['HKG', 'HKG'], ['LHR', 'HKG']),
            ('hot24', False, ['LHR', 'HKG'], ['HKG', 'LHR']),
        ]:
            with self.subTest(batch=batch):
                text = (RECOVERY / f'windows-{batch}-speed.txt').read_text(encoding='utf-8')
                header, rpc, default, full = re.split(r'\n\[(?:rpc|default|all)\]\n', text)
                network = (RECOVERY / f'windows-{batch}-network.txt').read_text(encoding='utf-8')
                bridge = (RECOVERY / f'windows-{batch}-arcadia.txt').read_text(encoding='utf-8')
                _, standard, extended, _ = re.split(r'\n\[(?:default|all|application)\]\n', bridge)
                for section, source in [(rpc, network), (default, standard), (full, extended)]:
                    digest, name = section.splitlines()[0].split()
                    self.assertRegex(source, rf'(?m)^{digest} +{re.escape(name)}$')
                self.check_public_speed(text, header, rpc, default, full, batch, same_exit,
                                        rpc_sites, default_sites, ['LHR', 'LHR'])

    def check_public_speed(self, text, header, rpc, default, full, batch, same_exit,
                           rpc_sites, default_sites, full_sites):
        self.assertNotRegex(text, r'"(ip|isp|city|organization|location)"\s*:')
        self.assertIn(SING_BOX.replace(' ', '  '), header)
        self.assertIn(SPEED_DIGEST, header)
        fixture = 'fixture_dns=https://223.5.5.5/dns-query family=IPv4\n'

        def records(section):
            return [json.loads(line) for line in section.splitlines() if line.startswith('{')]

        def check_failure(pair):
            self.assertEqual([(r['path'], r['failure']) for r in pair], [('direct', 'connect'), ('proxy', 'tls')])
            for row in pair:
                self.assertEqual(set(row), {'path', 'failure', 'elapsed_ms'})
                self.assertGreater(row['elapsed_ms'], 0)

        system, ali = rpc.split(fixture)
        failed, = records(system)
        passed, = records(ali)
        check_failure(failed['results'])
        self.assertIn('RuntimeError: one or more speed paths failed', system)
        for result in (failed, passed):
            self.assertEqual((result['direct_connects'], result['proxy_connects']), (0, 1))
        self.assertIs(passed['same_exit'], same_exit)
        self.assertEqual([r['path'] for r in passed['results']], ['direct', 'proxy'])
        cities = {'HKG': 'Hong Kong', 'LHR': 'London'}
        for row, site in zip(passed['results'], rpc_sites, strict=True):
            self.assertEqual((row['server_operator'], row['server_city'], row['colo']),
                             ('Cloudflare', cities[site], site))
            self.assertEqual((row['download_bytes'], row['upload_bytes'], row['exit_family']), (8 << 20, 2 << 20, 4))
            self.assertTrue(row['exit_isp_present'] and row['exit_city_present'])
            for key in ('download_mbps', 'upload_mbps', 'latency_ms'):
                self.assertTrue(isfinite(row[key]) and row[key] > 0)
        for name, section, sites in [('default', default, default_sites), ('all', full, full_sites)]:
            system, ali = section.split(f'arcadia-{batch}-{name}-ali-1.log\n')
            self.assertNotIn(fixture, system)
            self.assertTrue(ali.startswith(fixture))
            if batch == 'native':
                self.assertIn(f'arcadia-native-{name}-live-1.log', system)
                self.assertIn('Some tests failed.', system)
                check_failure(records(system))
            else:
                self.assertEqual(records(system), [])
            self.assertIn('+1: All tests passed!', ali)
            rows = records(ali)
            self.assertEqual([(r['path'], r['connects']) for r in rows], [('direct', 0), ('proxy', 1)])
            self.assertEqual([r['site'] for r in rows], [f'Cloudflare · {cities[site]} · {site}' for site in sites])
            for row in rows:
                self.assertEqual(set(row), {'path', 'site', 'connects', 'family', 'isp_present', 'city_present',
                                            'down_mbps', 'up_mbps', 'latency_us'})
                self.assertEqual(row['family'], 'IPv4')
                self.assertTrue(row['isp_present'] and row['city_present'])
                for key in ('down_mbps', 'up_mbps', 'latency_us'):
                    self.assertTrue(isfinite(row[key]) and row[key] > 0)

    def test_arcadia_pinned_dll_matches_native_and_public_trials(self):
        checks = (DIRECT / 'windows-052-arcadia-ack.txt').read_text(encoding='ascii')
        self.assertIn('No issues found!', checks)
        self.assertIn('+761 ~14: All tests passed!', checks)
        self.assertIn('courierust 1.1.4: one checksummed crates.io package', checks)
        checks = (DIRECT / 'windows-052-arcadia-native.txt').read_text(encoding='ascii')
        self.assertIn('courierust 1.1.4: one checksummed crates.io package', checks)
        self.assertIn('cargo fmt --manifest-path rust/Cargo.toml --all -- --check', checks)
        self.assertRegex(checks, r'exit=0\n[0-9a-f]{64}  arcadia-native-python.log\nRan 111 tests in [\d.]+s\nOK\n$')
        for build in ('race', 'ack', 'native'):
            record = 'native' if build == 'native' else 'ack'
            public = (DIRECT / f'windows-052-speed-{record}.txt').read_text(encoding='utf-8')
            text = (DIRECT / f'windows-052-bridge-{build}.txt').read_text(encoding='ascii')
            self.assertIn('rustc 1.97.0 ', text)
            self.assertIn('--all-targets --all-features --quiet --message-format short -- -D warnings', text)
            header, default, full = re.split(r'\n(?:default|all)\n', text)
            self.assertIn('exit=0', header)
            digests = set()
            for kind, section, count in [('default', default, 14), ('all', full, 15)]:
                digest, = re.findall(r'^([a-f0-9]{64})  rust_lib_arcadiaplus.dll$', section, re.M)
                digests.add(digest)
                self.assertIn(f'suites={count} passed=65 failed=0 ignored=5', section)
                self.assertIn('+56: All tests passed!', section)
                if kind == 'default' or build != 'race':
                    label = kind if build == 'native' else f'{build}-{kind}'
                    self.assertIn(f'\n{label}\n{digest}  rust_lib_arcadiaplus.dll', public)
            self.assertEqual(len(digests), 2)

    def test_arcadia_routes_on_both_saved_dlls_before_and_after_reload(self):
        bridge = (DIRECT / 'windows-052-bridge-native.txt').read_text(encoding='ascii')
        text = (DIRECT / 'windows-052-arcadia-routes.txt').read_text(encoding='utf-8')
        self.assertIn('744a06c3e080e5938966e07306900ff3cd682b33b3bdf3f3e77928eb2867f9da'
                      '  ArcadiaPlus/test/ordered_routes_test.dart', text)
        wasm, = re.findall(r'^\w{64}  corduit_profile_policy\.wasm$', bridge, re.M)
        self.assertIn(wasm, text)
        integrations, workspace = text.split('Separate Flutter workspace run')
        _, default, full = re.split(r'\n(?:default|all)\n', integrations)
        for mode, section in [('default', default), ('all', full)]:
            library, = re.findall(r'^[a-f0-9]{64}  rust_lib_arcadiaplus\.dll$', section, re.M)
            self.assertIn(library, bridge.split(f'\n{mode}\n', 1)[1].split('\nall\n')[0])
            self.assertEqual([json.loads(s) for s in section.splitlines() if s.startswith('{')], [
                {'request': 'ss', 'routes': ['front/ss-local', 'ss-in/DIRECT']},
                {'request': 'snell', 'routes': ['front/snell-local', 'snell-in/DIRECT']},
                {'request': 'local', 'routes': ['front/DIRECT']},
            ])
            self.assertIn('+56: All tests passed!', section)
            self.assertIn('packaged WASM policy and native transport validation', section)
            self.assertIn('+1: All tests passed!', section)
        self.assertIn('courierust 1.1.4: one checksummed crates.io package', workspace)
        self.assertIn('No issues found!', workspace)
        self.assertIn('+761 ~14: All tests passed!', workspace)

    def test_android_runtime_mesh_and_both_official_derp_regions(self):
        text = (DIRECT / 'android-052-runtime.txt').read_text(encoding='utf-8')
        self.assertNotRegex(text, r'(?i)privkey:|nodekey:|BEGIN .*PRIVATE KEY|\x1b|[A-Z]:\\Users\\')
        history, final = text.split('Android retest on a fresh emulator using a separate ADB server.')
        for issue in ('PermissionDenied', 'DNS cache directory must be owned', 'failed discovery via Gossip',
                      'handle_packet disallowed connect'):
            self.assertIn(issue, history)
        self.assertEqual(history.count('exited with status 255'), 2)
        self.assertEqual(history.count('test result: ok. 1 passed;'), 5)
        self.assertIn('API 35 abi x86_64 network wlan0', final)
        self.assertIn('Snapshot fixture: shell UID 2000, only ln used su', final)
        binary, = re.findall(r'^([0-9a-f]{64} corduit-[0-9a-f]+)$', final, re.M)
        self.assertGreaterEqual(history.count(binary), 3)
        self.assertNotRegex(final, r'FAILED|panicked|Traceback|not found')
        suite, derp = final.split(DERPER)
        first, main = re.split(r'(?=^(?:\w+::)+\w+$)', suite, maxsplit=1, flags=re.M)
        self.assertEqual([name.split('::')[-1] for name in check_android_runtime.checked_tests(first)],
                         [check_android_runtime.FIRST_HANDOVER])
        tests = re.findall(r'^(?:\w+::)+\w+$', main, re.M)
        self.assertEqual(len(tests), 66)
        self.assertEqual(len(set(tests)), len(tests))
        self.assertIn('test result: ok. 66 passed; 0 failed; 0 ignored;', main)
        for required in check_android_runtime.TESTS + check_android_runtime.MESH_TESTS:
            self.assertTrue(any(required in name for name in tests), required)
        official, repeats = derp.split('Discovery repetitions on the same guest')
        windows = (DIRECT / 'windows-052-derper-native.txt').read_text(encoding='ascii')
        self.assertCountEqual(check_android_runtime.checked_tests(official), check_android_runtime.checked_tests(windows))
        self.assertEqual(re.findall(r'^repeat (\d+) elapsed_ms \d+', repeats, re.M), list('12345'))
        for run in repeats.split('\nrepeat ')[1:]:
            name, = check_android_runtime.checked_tests(run)
            self.assertTrue(name.endswith('::private_mesh_three_devices_discover_each_other_over_udp'))
        self.assertTrue(repeats.strip().endswith('ADB reverse mappings restored'))

    def check_android_probes(self, probes, apk, network, require_routes=False):
        for row in probes:
            self.assertEqual((row['model'], row['sdk'], row['rounds']), ('sdk_gphone64_x86_64', '35', 2))
            self.assertEqual(row['apk_sha256'], apk)
            self.assertTrue(row['passed'] and row['vpn_owner_confirmed'])
            self.assertFalse(row['timed_out'])
            self.assertTrue(row['output'].endswith('RESULT failures=0'))
            checks = re.findall(r'^VPN uid=(\d+) network=(\d+) interface=(\w+) OK$', row['output'], re.M)
            self.assertEqual(len(checks), 3)
            self.assertEqual(len(set(checks)), 1)
            self.assertEqual(checks[0][1:], (network, 'tun0'))
        targets = ['224.0.0.167', '224.0.0.251', '224.0.0.252', '239.255.255.250', '255.255.255.255']
        discovery = [row for row in probes if 'lan_discovery' in row]
        for row, interface in zip(discovery, ['wlan0', 'eth0'], strict=True):
            self.assertEqual(row['lan_discovery'], {'tun': 0, **dict.fromkeys(targets, 2)})
            expected = ['192.0.2.7 captured', '2001:db8::7 captured', 'ff02::fb excluded',
                        *(f'{ip} excluded sent={interface}' for ip in targets)]
            self.assertEqual(re.findall(r'^ROUTE (.*) OK$', row['output'], re.M), expected * 2)
            if require_routes or 'expected_interface' in row or 'ipv4_default_interfaces' in row:
                self.assertEqual(row['expected_interface'], interface)
                self.assertEqual(set(row['ipv4_default_interfaces']), {'before', 'after'})
                for names in row['ipv4_default_interfaces'].values():
                    self.assertEqual(names, sorted(set(names)))
                    self.assertIn(interface, names)
                    self.assertTrue(set(names) <= {'wlan0', 'eth0'})

    def test_android_apk_dual_stack_fake_ip_and_discovery_across_handover(self):
        text = (DIRECT / 'android-052-arcadia.txt').read_text(encoding='ascii')
        self.assertIn('bytes=389028815', text)
        self.check_android_handover(text)

    def test_android_debug_apk_matches_the_package_and_both_vpn_sessions(self):
        packaging = (RECOVERY / 'android-hot19-packaging.txt').read_text(encoding='ascii')
        package, = [json.loads(line) for line in packaging.splitlines() if line.startswith('{')]
        libs = re.findall(r'^[a-f0-9]{64}  lib/[^/]+/librust_lib_arcadiaplus\.so$', packaging, re.M)
        self.assertEqual(len(libs), 3)
        self.check_android_build('hot15', package['previous'], package['previous_bytes'], libs)
        self.check_android_build('hot19', package['apk_sha256'], package['apk_bytes'], libs)

    def test_android_handover_routes_match_the_vpn_and_probe_digests(self):
        text = (RECOVERY / 'android-hot19-routes.txt').read_text(encoding='ascii')
        runs = re.findall(r'^\[([\w-]+)\]\n([^\[]+)', text, re.M)
        # The first strict run preceded the external route snapshots.
        self.assertEqual([name.split('-')[0] for name, _ in runs], ['hot15', 'hot19', 'hot19'])
        for (name, body), mode in zip(runs, ('arcadia', 'arcadia', 'strict'), strict=True):
            batch = name.split('-')[0]
            source = (RECOVERY / f'android-{batch}-{mode}.txt').read_text(encoding='ascii')
            suffix = 'vpn' if mode == 'arcadia' else 'strict'
            for filename in ('app-debug.apk', f'{name}-{suffix}.log', 'wifi-discovery.json', 'cellular-discovery.json'):
                entry, = re.findall(rf'^[a-f0-9]{{64}}  {re.escape(filename)}$', body, re.M)
                self.assertIn(entry, source)
            if mode == 'arcadia':
                self.assertIn('Cellular network connected before APK installation', body)
                self.assertIn('Removed probe and verified empty reverse mappings and counter chains', body)
                if batch == 'hot19':
                    self.assertIn('Phone service and SIM ready', body)
                    self.assertIn('Verified both physical networks before installing VPN', body)
            vpn, = re.findall(r'preserved (?:the Fake-IP lease on |strict )VPN network (\d+)', source)
            self.assertEqual(re.findall(r'^VPN network (\d+)$', body, re.M), [vpn, vpn])
            self.assertEqual(re.findall(r'^[0-9a-f]{64}  (\w+)-underlay\.json$', body, re.M), ['wlan0', 'eth0'])
            defaults = re.findall(r'^(\w+) default network (\d+)\ndefault via 10\.0\.2\.2 dev (\w+) table \3 ',
                                  body, re.M)
            self.assertEqual([(kind, dev) for kind, _, dev in defaults], [('WIFI', 'wlan0'), ('MOBILE', 'eth0')])
            self.assertEqual(len({vpn, *(net for _, net, _ in defaults)}), 3)
            self.assertNotIn('linkdown', body)

    def check_android_build(self, batch, apk, size, libs):
        normal = (RECOVERY / f'android-{batch}-arcadia.txt').read_text(encoding='ascii')
        strict = (RECOVERY / f'android-{batch}-strict.txt').read_text(encoding='utf8')
        self.assertIn(f'{apk}  app-debug.apk\nbytes={size}\n', normal)
        for entry in libs:
            self.assertIn(entry, normal)
        self.check_android_handover(normal, require_routes=True)
        self.check_android_strict(strict, normal)
        for mode, text in [('corduit', normal), ('strict', strict)]:
            filename = f'2026-12-30-android-api35-{mode}-0.5.2-{batch}.json'
            self.assertRegex(text.strip().splitlines()[-1], rf'^[a-f0-9]{{64}}  {re.escape(filename)}$')
        for phase in ('wifi', 'cellular'):
            for text in (normal, strict):
                self.assertRegex(text, rf'(?m)^[a-f0-9]{{64}}  {phase}-discovery\.json$')

    def check_android_handover(self, text, require_routes=False):
        apk, = re.findall(r'^([0-9a-f]{64})  app-debug\.apk$', text, re.M)
        self.assertIn('Verified using v2 scheme (APK Signature Scheme v2): true', text)
        for abi in ('arm64-v8a', 'x86_64', 'armeabi-v7a'):
            self.assertRegex(text, rf'(?m)^[a-f0-9]{{64}}  lib/{abi}/librust_lib_arcadiaplus.so$')
            self.assertIn(f'PASS {abi}: classifier, VPN service JNI, profile and speed test exports verified', text)
        libs = re.findall(r'^PASS app-debug.apk: (lib/.*\.so)$', text, re.M)
        self.assertEqual(len(set(libs)), 19)
        self.assertEqual({path.split('/')[1] for path in libs}, {'arm64-v8a', 'x86_64'})
        network, = re.findall(r'preserved the Fake-IP lease on VPN network (\d+) and released the VPN on stop\.', text)
        *probes, fixture = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
        self.check_android_probes(probes, apk, network, require_routes)
        before, _, after, _ = probes
        self.assertIsNone(before['previous_fake_ip'])
        lease = before['fake_ip']
        self.assertRegex(lease, r'^198\.18\.\d+\.\d+$')
        self.assertEqual((after['previous_fake_ip'], after['fake_ip']), (lease, lease))
        for row, retained in [(before, 1), (after, 2)]:
            output = row['output']
            self.assertEqual(output.count(f'RETAINED address={lease} OK'), retained)
            self.assertEqual(output.count(f'TCP host={lease} result=ViaRule OK'), 2 + retained)
            for host in ['192.0.2.7', '2001:db8::7']:
                self.assertEqual(output.count(f'TCP host={host} result=ViaRule OK'), 2)
            self.assertEqual(output.count('TCP host=198.51.100.77 result=RST OK'), 2)
            for transport in ['UDP', 'TCP']:
                self.assertEqual(output.count(f'DNS {transport} server=198.18.0.2 host=handover.example.org rcode=0 OK'), 2)
        self.assertLess(after['output'].index('RETAINED '), after['output'].index('DNS '))
        targets = {'handover.example.org:8443': 7, '192.0.2.7:8443': 4, '[2001:db8::7]:8443': 4}
        self.assertEqual(fixture, {'connect': targets, 'echo': targets})

    def test_android_strict_dns_captures_unicast_but_keeps_discovery_on_the_lan(self):
        text = (DIRECT / 'android-052-strict.txt').read_text(encoding='utf-8')
        normal = (DIRECT / 'android-052-arcadia.txt').read_text(encoding='ascii')
        self.assertIn("Cannot find ('Import from URL'", text)
        self.check_android_strict(text, normal)

    def check_android_strict(self, text, normal):
        apk, = re.findall(r'^([0-9a-f]{64})  app-debug\.apk$', normal, re.M)
        self.assertIn(apk + '  app-debug.apk', text)
        self.assertIn('UI saved requireEncryptedDns=true', text)
        settings, = re.findall(r'^VPN (\{.*\})$', text, re.M)
        self.assertEqual(json.loads(settings), {'protectDns': 'true', 'allowLan': 'false', 'interceptDns': 'true'})
        network, = re.findall(r'preserved strict VPN network (\d+), stopped the VPN and removed counter chains '
                              r'and ADB reverse mappings\.', text)
        probes = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
        self.check_android_probes(probes, apk, network)
        dns, _, _ = probes
        self.assertTrue(dns['dns_boundary'])
        expected = [f'DNS {transport} server={ip} host={name} rcode={code} OK'
                    for ip in ('10.0.2.2', 'fd00::53') for transport in ('UDP', 'TCP')
                    for name, code in [('vpn-dns-check.test', 0), ('failed-vpn-check.test', 2)]]
        self.assertEqual(re.findall(r'^DNS .*$', dns['output'], re.M), expected * 2)
        self.assertEqual(dns['guard_received'], {'tcp_control': 2, 'udp_control': 2, 'tcp_853': 0, 'udp_853': 0})
        counters = dns['dns_wire_outside_tun']
        self.assertEqual(set(counters), {'ipv4', 'ipv6'})
        for counts in counters.values():
            self.assertEqual(len(counts), 14)
            required = {'tcp_53_packets', 'udp_53_packets', 'vpn-dns-check.test', 'failed-vpn-check.test'}
            self.assertTrue(required <= counts.keys())
            self.assertFalse(any(counts.values()))
        self.assertEqual(re.findall(r'^throw (\S+) (?:dev lo )?table tun0 ', text, re.M),
                         ['224.0.0.0/4', '255.255.255.255', 'ff00::/8'] * 2)
        self.assertEqual(text.count('default dev tun0 table tun0 '), 4)

    def test_arcadia_flutter_ffi_and_unsigned_hap(self):
        text = (DIRECT / 'windows-052-arcadia.txt').read_text(encoding='utf-8')
        for summary in ('+761 ~14:', '+56:', '+151:'):
            self.assertIn(summary + ' All tests passed!', text)
        self.assertIn('suites=15 passed=65 failed=0 ignored=5', text)
        self.assertIn('d1b2084de231f9bfe3f671a28daf5119bd941dc11f639b2097d8eef84048179a  entry-default-unsigned.hap', text)
        self.assertIn('bytes=159532857', text)
        self.assertIn('ARM64, 339 Flutter assets', text)
        self.assertIn('speed commands, VPN archive and Rust bridge checks passed', text)
        self.assertIn('hdc list targets returned [Empty]', text)

    def test_arm_cross_checks_preserve_initial_diagnostics_and_soft_float_fallback(self):
        text = (DIRECT / 'windows-052-arm-checks.txt').read_text(encoding='ascii')
        initial, retry = text.split('With NEON gated on the target ABI')
        self.assertIn('warning: unexpected `cfg` condition value: `pmull`', initial)
        self.assertIn('Failed to check aarch64-unknown-none-softfloat', initial)
        self.assertEqual(initial.count('unsound due to ABI issues'), 3)
        self.assertEqual(re.findall(r'^Checking (.+)\nFinished ', retry, re.M), [
            'aarch64-unknown-none', 'aarch64-unknown-none-softfloat', 'aarch64-unknown-linux-ohos',
            'aarch64-linux-android', 'aarch64-apple-ios', 'aarch64-pc-windows-msvc',
            'aarch64-unknown-none with -Ctarget-feature=+aes'])
        self.assertIn('--features tailscale-core,wireguard-core,solidtcp-core,tls13-core --lib --target '
                      'aarch64-unknown-linux-ohos\nFinished ', retry)
        self.assertIn('--all-features --lib --tests --target aarch64-unknown-linux-ohos\nFinished ', retry)
        soft, baseline, aes = [json.loads(s) for s in retry.splitlines() if s.startswith('{')]
        self.assertEqual(soft['target'], 'aarch64-unknown-none-softfloat')
        self.assertEqual(baseline['target'], aes['target'])
        self.assertEqual(aes['rustflags'], '-D warnings -Ctarget-feature=+aes')
        for instruction in ('aese', 'aesd', 'pmull'):
            self.assertEqual(soft[instruction], 0)
            self.assertGreater(aes[instruction], 0)

    def test_pinned_harmonyos_bridge_and_unsigned_packages(self):
        for suffix, size, digest in [
            ('', 159748601, 'c366cfa5174534905a662038da843e47e3efac9be95ed885a370bc0a14191767'),
            ('-race', 159701017, '4c7858cbd905d0c461100c5e7c0181c2f67264c2399396c439046c5b1bedb16d'),
            ('-ack', 159781129, '6d318eef3614bb4bfa441aac71b7c97409fda88b2541f8d92f7b826034d41734'),
            ('-native', 159751241, 'c78dd35beab8781417e6052047de4b8497a2a82944952a1b0cf409eee119c927'),
            ('-arm', 159751241, '8a1fd5c3c33985efcc9c8b44a8340f4d6fd4fcee4906e45c73493790a52c5cd7'),
        ]:
            text = (DIRECT / f'windows-052-arcadia{suffix}-ohos.txt').read_text(encoding='utf-8')
            self.assertIn('Rust 1.97.0, aarch64-unknown-linux-ohos', text)
            self.assertIn(f'{digest}  entry-default-unsigned.hap\nbytes={size}\n', text)
            self.assertIn('No issues found!', text)
            self.assertIn('+151: All tests passed!', text)
            self.assertIn('ARM64, 339 Flutter assets', text)
            self.assertIn('speed commands, VPN archive and Rust bridge checks passed', text)
            self.assertIn('reviewed QuickJS WASM guest and its license', text)
            self.assertIn('hdc list targets returned [Empty]', text)
            if suffix in ('-native', '-arm'):
                self.assertIn('Both native libraries contain /etc/security/certificates', text)
            if suffix == '-native':
                self.assertIn('warning: unexpected `cfg` condition value: `pmull`', text)
            if suffix == '-arm':
                self.assertNotIn('warning:', text)
                self.assertIn('Rust release build completed with no warnings.', text)
            for binary in ['librust_lib_arcadiaplus.a', 'librust_lib_arcadiaplus.so',
                           'libs/arm64-v8a/libarcadia_core.so', 'libs/arm64-v8a/librust_lib_arcadiaplus.so']:
                self.assertRegex(text, rf'(?m)^[0-9a-f]{{64}}  {re.escape(binary)}$')

    def test_pinned_arcadia_builds_record_the_loaded_dll_for_each_run(self):
        text = (DIRECT / 'windows-052-arcadia-pinned.txt').read_text(encoding='utf-8')
        self.assertIn('rustc 1.97.0 ', text)
        self.assertIn('suites=15 passed=65 failed=0 ignored=5', text)
        self.assertIn('+761 ~14: All tests passed!', text)
        self.assertIn('courierust 1.1.4: one checksummed crates.io package', text)
        self.assertIn('No issues found!', text)
        full, default = text.split('Default features rebuilt')
        for part, digest in [(full, '9983126762266c90fba1de70e270939518bdfd9a525d1a029ccb1c673fd837a2'),
                             (default, '2023b2fe3784f7280f9fbb2fb4b29625a00801b56cef12c8041e3174b34c6447')]:
            self.assertIn(digest + '  rust_lib_arcadiaplus.dll', part)
            self.assertEqual(part.count('+56: All tests passed!'), 1)
            self.assertEqual(part.count('+1: All tests passed!'), 1)

    def test_official_derp_batches_and_dual_stack_echoes(self):
        folder = log_path('').parent / '2026-12-29-direct' / 'windows-052-paired'
        def records(name):
            return [json.loads(line) for line in (folder / name).read_text(encoding='ascii').splitlines()]

        builds, *batches = records('derp-batches.jsonl')
        echo_builds, *echoes = records('derp-echo.jsonl')
        self.assertEqual(echo_builds, {k: builds[k] for k in ('peer', 'wake')})
        self.assertEqual(len(set(builds.values())), 3)
        for digest in builds.values():
            self.assertRegex(digest, r'^[a-f0-9]{64}$')
        samples = {'poll': [], 'wake': [], 'echo': []}
        order = [(i, name) for i in range(1, 7) for name in (('poll', 'wake') if i % 2 else ('wake', 'poll'))]
        self.assertEqual([(s['round'], s['mode']) for s in batches], order)
        self.assertEqual([s['round'] for s in echoes], [1, 2, 3])
        for row in batches:
            self.assertIsNotNone(datetime.fromisoformat(row['start']).tzinfo)
            for key in ('before', 'after'):
                self.assertLessEqual(set(row[key]), TRIAL_PROCESSES)
                self.assertTrue(set(row[key]) & BUILD_PROCESSES)
            self.assertEqual((row['packets'], row['size']), (8, 1420))
        for row in echoes:
            self.assertEqual(row['size'], 1200)
        for row in batches + echoes:
            ns = row['round_trip_ns']
            self.assertEqual(len(ns), 128)
            self.assertTrue(all(type(t) is int and t > 0 for t in ns))
            samples[row.get('mode', 'echo')].extend(ns)
        for mode, expected in [('poll', (15554150, 17030700, 17672000, 11961835900)),
                               ('wake', (1898300, 3334900, 6034300, 1578031000)),
                               ('echo', (1433250, 2255800, 2627700, 571811200))]:
            ns = sorted(samples[mode])
            p99 = ns[(len(ns) * 99 - 1) // 100]
            self.assertEqual((median(ns), p99, max(ns), sum(ns)), expected)

    def test_fresh_tcp_pairs_keep_slow_trials_and_clean_shutdowns(self):
        folder = log_path('').parent / '2026-12-29-direct' / 'windows-052-paired'
        dns = (folder / 'dns-second.txt').read_text().splitlines()
        for prefix, busy, vms, wins, rates, memory in [
            ('tcp-fresh', 16, 16, (5, 4), (1038.39, 1124.80), (3590144, 3596288)),
            ('tcp-second', 10, 0, (4, 5), (1918.32, 1836.99), (3612672, 3602432)),
        ]:
            def read(suffix):
                return (folder / (prefix + suffix)).read_text(encoding='utf-8-sig').splitlines()

            lines = read('.txt')
            self.assertEqual(lines[0], 'mode=proxy-pair proxy_mask=255 driver_mask=65280 '
                                       'reference_mode=fresh candidate_mode=fresh')
            self.assertEqual([s.split()[-1] for s in lines[1:4]], [dns[i].split('=')[1] for i in (1, 3, 3)])
            rows = parse_tcp_pair(lines, 8)
            observed = check_process_samples(lines, read('-processes.csv'), read('-starts.csv'))
            self.assertEqual(len(observed), busy)
            self.assertEqual(sum('qemu-system-x86_64' in entry for _, _, entry in observed), vms)
            exits = check_shutdown_samples(lines, read('-shutdown.csv'))
            for phase, count in zip(('download', 'duplex'), wins, strict=True):
                self.assertEqual(sum(winning_rounds(rows['candidate'], rows['reference'], phase + '_MiB_s')), count)
            for i, name in enumerate(('candidate', 'reference')):
                self.assertEqual(len(exits[name]), 8)
                self.assertEqual(median(r['loaded_private'] for r in rows[name]), memory[i])
                elapsed = sum(r['download_ns'] for r in rows[name])
                self.assertAlmostEqual(2048e9 / elapsed, rates[i], places=2)

    def test_direct_load_builds_and_process_boundaries(self):
        for build, digest in LOAD_BUILDS.items():
            folder = DIRECT / f'windows-052-{build}'

            def read(file):
                return (folder / file).read_text(encoding='utf-8').splitlines()

            info = read('environment.txt')
            self.assertIn(f'driver_sha256={digest.upper()}', info)
            self.assertIn(f'baseline=6a6464f baseline_sha256={BASELINE.upper()}', info)
            dns = read('dns-rotation.txt')
            self.assertEqual([line.split('=')[1].lower() for line in dns[1:4]],
                             [BASELINE, 'd4b69d3fc3114862694b2f5580054f026b8217b2d1fef3a5675d57f27be2de20', digest])
            previous = datetime.fromisoformat(info[0].removeprefix('started='))
            for prefix in ['tcp-fresh', 'tcp-reused', 'udp']:
                lines = read(prefix + '.txt')
                starts, ends = read(prefix + '-starts.csv'), read(prefix + '-processes.csv')
                samples = check_process_samples(lines, ends, starts)
                if build in ('race', 'ack', 'native'):
                    counts = {
                        'race': {'tcp-fresh': (14, 14, 0), 'tcp-reused': (16, 16, 11), 'udp': (18, 15, 18)},
                        'ack': {'tcp-fresh': (8, 8, 0), 'tcp-reused': (13, 13, 0), 'udp': (5, 5, 0)},
                        'native': {'tcp-fresh': (7, 7, 0), 'tcp-reused': (0, 0, 0), 'udp': (0, 0, 0)},
                    }
                    tools = [set(detail.replace(',', '').split()) for _, _, detail in samples]
                    self.assertEqual((len(samples), sum(bool(t & BUILD_PROCESSES) for t in tools),
                                      sum('qemu-system-x86_64' in t for t in tools)), counts[build][prefix])
                    if build == 'ack' and prefix != 'udp':
                        affected = {i for i, _, _ in samples}
                        self.assertEqual(set(range(1, 9)) - affected,
                                         {1, 2, 3, 4} if prefix == 'tcp-fresh' else {5})
                    if build == 'native' and prefix == 'tcp-fresh':
                        self.assertEqual({i for i, _, _ in samples}, {1, 2, 3, 4})
                else:
                    observed = [(3, 'reference', 'end cargo rustc rustc')] if (build, prefix) == ('default', 'tcp-fresh') else []
                    self.assertEqual(samples, observed)
                self.assertLessEqual(previous, datetime.fromisoformat(starts[0].split(',')[0]))
                previous = datetime.fromisoformat(ends[-1].split(',')[0])
                if prefix == 'udp':
                    self.assertEqual([line.split()[-1].lower() for line in lines[:2]], [digest, BASELINE])
                    self.assertEqual(len(parse(lines, 6, udp_baseline=True)['v0.1.1+3']['udp']), 18)
                    continue
                mode = prefix.removeprefix('tcp-')
                self.assertEqual(lines[0], 'mode=proxy-pair proxy_mask=255 driver_mask=65280 '
                                 f'reference_mode={mode} candidate_mode={mode}')
                self.assertEqual([line.split()[-1].lower() for line in lines[1:4]], [BASELINE, digest, digest])
                rows = parse_tcp_pair(lines, 8)
                exits = check_shutdown_samples(lines, read(prefix + '-shutdown.csv'))
                for key in ('candidate', 'reference'):
                    self.assertEqual(len(exits[key]), 8)
                    self.assertTrue(all(set(TCP_MIB) <= {k[:-3] for k in row if k.endswith('_ns')} for row in rows[key]))
            self.assertLessEqual(previous, datetime.fromisoformat(next(s[9:] for s in info if s.startswith('finished='))))
            rules = read('rules.txt')
            self.assertEqual(rules[0].split()[-1].lower(), digest)
            self.assertEqual(lines[2].split()[-1].lower(), rules[1].split()[-1].lower())
            self.assertEqual(len(parse(rules, 4, route_only=True)['v0.1.1+3']['route']), 16)

    def test_ice_transfer_sensitivity_keeps_the_slowest_download(self):
        folder = DIRECT / 'windows-052-ice'
        rows = parse_tcp_pair((folder / 'tcp-fresh.txt').read_text().splitlines(), 8)
        candidate, baseline = ([row['upload_ns'] for row in samples] for samples in rows.values())
        self.assertEqual(sum(a < b for a, b in zip(candidate, baseline, strict=True)), 1)
        deltas = [100 * ((sum(baseline) - b) / (sum(candidate) - a) - 1)
                  for a, b in zip(candidate, baseline, strict=True)]
        self.assertAlmostEqual(min(deltas), -27.77, places=2)
        self.assertAlmostEqual(max(deltas), -16.98, places=2)
        self.assertEqual(max(row['download_ns'] for row in rows['candidate']), 592092600)

    def test_reused_upload_comparisons_include_both_launch_orders(self):
        for build, delta, limits, wins in [('routing', -23.94, (-30.14, -17.91), (1, 0)),
                                           ('hosts', -22.99, (-27.46, -8.82), (0, 3)),
                                           ('default', 15.84, (3.41, 21.06), (2, 2)),
                                           ('ack', 24.28, (14.10, 34.43), (2, 2)),
                                           ('native', 14.78, (6.77, 22.90), (2, 3))]:
            lines = (DIRECT / f'windows-052-{build}' / 'tcp-reused.txt').read_text(encoding='ascii').splitlines()
            rows = parse_tcp_pair(lines, 8)
            c, b = ([r['upload_ns'] for r in rows[key]] for key in ('candidate', 'reference'))
            self.assertAlmostEqual((sum(b) / sum(c) - 1) * 100, delta, places=2)
            omitted = [100 * ((sum(b) - y) / (sum(c) - x) - 1) for x, y in zip(c, b, strict=True)]
            self.assertAlmostEqual(min(omitted), limits[0], places=2)
            self.assertAlmostEqual(max(omitted), limits[1], places=2)
            earlier = ['name=candidate ' in line for line in lines[4::2]]
            self.assertEqual(tuple(sum(x < y for x, y, first in zip(c, b, earlier, strict=True) if first == order)
                                   for order in (True, False)), wins)

    def test_default_build_keeps_busy_pair_and_reused_download_regression(self):
        folder = DIRECT / 'windows-052-default'
        for mode, expected in [('fresh', (2.31, 4.63, 10.15, 5.51)), ('reused', (15.84, -15.10, -4.77, -3.02))]:
            lines = (folder / f'tcp-{mode}.txt').read_text(encoding='ascii').splitlines()
            rows = parse_tcp_pair(lines, 8)
            for i, stage in enumerate(('upload', 'download', 'duplex', 'parallel')):
                c, b = ([r[stage + '_ns'] for r in rows[key]] for key in ('candidate', 'reference'))
                self.assertAlmostEqual(100 * (sum(b) / sum(c) - 1), expected[i], places=2)
                omitted = [100 * ((sum(b) - y) / (sum(c) - x) - 1) for x, y in zip(c, b, strict=True)]
                if mode == 'fresh':
                    self.assertAlmostEqual(omitted[2], (-6.62, 3.10, 2.51, 0.71)[i], places=2)
                elif stage == 'download':
                    self.assertAlmostEqual(min(omitted), -20.64, places=2)
                    self.assertAlmostEqual(max(omitted), -1.92, places=2)

    def test_tcp_builds_keep_all_pairs_and_separate_compiler_samples(self):
        for build, mode, all_pairs, unobserved, omitted_ranges in [
            ('ack', 'fresh', (6.35, 18.08, -4.96, -0.38), (-6.92, 120.02, 13.46, 3.50), {}),
            ('ack', 'reused', (24.28, -4.08, 4.08, 3.78), (-20.53, -3.27, 1.72, 33.92),
             {'download': (-6.22, -1.89)}),
            ('native', 'fresh', (7.41, -5.64, -0.03, 6.68), (33.06, 6.29, -1.57, 21.87),
             {'upload': (-0.38, 15.35), 'download': (-9.94, 0.20)}),
            ('native', 'reused', (14.78, -15.70, -4.89, -5.32), (14.78, -15.70, -4.89, -5.32),
             {'download': (-20.03, -9.81), 'duplex': (-6.07, -3.03), 'parallel': (-12.28, 0.40)}),
        ]:
            folder = DIRECT / f'windows-052-{build}'

            def read(suffix):
                return (folder / f'tcp-{mode}{suffix}').read_text(encoding='ascii').splitlines()

            lines = read('.txt')
            observed = {i for i, _, _ in check_process_samples(lines, read('-processes.csv'), read('-starts.csv'))}
            rows = parse_tcp_pair(lines, 8)
            for i, stage in enumerate(('upload', 'download', 'duplex', 'parallel')):
                c, b = ([r[stage + '_ns'] for r in rows[key]] for key in ('candidate', 'reference'))
                self.assertAlmostEqual(100 * (sum(b) / sum(c) - 1), all_pairs[i], places=2)
                partial = [sum(ns for n, ns in enumerate(series, 1) if n not in observed) for series in (c, b)]
                self.assertAlmostEqual(100 * (partial[1] / partial[0] - 1), unobserved[i], places=2)
                if stage in omitted_ranges:
                    omitted = [100 * ((sum(b) - y) / (sum(c) - x) - 1) for x, y in zip(c, b, strict=True)]
                    low, high = omitted_ranges[stage]
                    self.assertAlmostEqual(min(omitted), low, places=2)
                    self.assertAlmostEqual(max(omitted), high, places=2)

    def test_paired_trace_is_separate_from_the_transfer_trials(self):
        folder = DIRECT / 'windows-052-routing'
        info = dict(line.split('=', 1) for line in (folder / 'environment.txt').read_text(encoding='utf-8').splitlines()
                    if line.startswith(('finished=', 'trace_finished=')))

        def read(suffix):
            return (folder / 'diagnostics' / ('tcp-trace' + suffix)).read_text(encoding='ascii').splitlines()

        lines = read('.txt')
        starts, ends = read('-starts.csv'), read('-processes.csv')
        self.assertEqual(check_process_samples(lines, ends, starts), [])
        self.assertLessEqual(datetime.fromisoformat(info['finished']), datetime.fromisoformat(starts[0].split(',')[0]))
        self.assertLessEqual(datetime.fromisoformat(ends[-1].split(',')[0]), datetime.fromisoformat(info['trace_finished']))
        exits = check_shutdown_samples(lines, read('-shutdown.csv'))
        formal = (folder / 'tcp-fresh.txt').read_text(encoding='ascii').splitlines()
        self.assertEqual(lines[:4], formal[:4])
        series = parse_parallel_trace(lines, 8)
        for name, rows in series.items():
            self.assertEqual((len(exits[name]), len(rows)), (8, 8))
            for row in rows:
                for phase in ('upload', 'download'):
                    for op in ('read', 'write'):
                        self.assertTrue(0 < row[f'{phase}_{op}_max_ns'] <= row[f'{phase}_ns'])
                self.assertEqual('relay_io' in row, name == 'candidate')
        for row in series['candidate']:
            self.assertEqual(row['relay_io']['written_bytes'], 1_342_178_630)
        with self.assertRaises(ValueError):
            parse_parallel_trace(formal, 8)
        for case in (lines, [line for line in lines if not line.startswith('diagnostic=')], formal + lines[6:7]):
            with self.assertRaises(ValueError):
                parse_tcp_pair(case, 8)

    def test_reused_traces_preserve_environment_and_counts(self):
        parent = DIRECT / 'windows-052-routing'
        formal = (parent / 'tcp-reused.txt').read_text(encoding='ascii').splitlines()
        for name, expected in [('reused-busy', [(3, 'reference', 'end cargo')]), ('reused-clean', [])]:
            folder = parent / 'diagnostics' / name
            def read(suffix):
                return (folder / ('tcp-reused-trace' + suffix)).read_text(encoding='ascii').splitlines()

            lines = read('.txt')
            self.assertEqual(lines[:4], formal[:4])
            self.assertEqual(check_process_samples(lines, read('-processes.csv'), read('-starts.csv')), expected)
            exits = check_shutdown_samples(lines, read('-shutdown.csv'))
            series = parse_parallel_trace(lines, 8)
            for engine in ('reference', 'candidate'):
                self.assertEqual((len(exits[engine]), len(series[engine])), (8, 8))
            for row in series['candidate']:
                self.assertEqual(row['relay_io']['written_bytes'], 1_342_178_624)
            with self.assertRaises(ValueError):
                parse_tcp_pair(lines, 8)

    def test_paired_trace_rejects_incomplete_or_mismatched_measurements(self):
        path = DIRECT / 'windows-052-routing' / 'diagnostics' / 'tcp-trace.txt'
        lines = path.read_text(encoding='ascii').splitlines()[:7]
        parse_parallel_trace(lines, 1)

        def invalid(label, case):
            with self.subTest(case=label), self.assertRaises(ValueError):
                self.assertNotEqual(case, lines)
                parse_parallel_trace(case, 1)

        invalid('missing counters', lines[:-1])
        invalid('extra counters', lines + lines[-1:])
        invalid('swapped trials', lines[:4] + [lines[5], lines[4], lines[6]])
        invalid('truncated record', lines[:-1] + [lines[-1][:-1]])
        invalid('wrong round', lines[:-1] + [lines[-1].replace('diagnostic=1', 'diagnostic=2')])
        invalid('mismatched modes', [lines[0].replace('candidate_mode=fresh', 'candidate_mode=reused'), *lines[1:]])
        invalid('wrong mode for byte count', [lines[0].replace('fresh', 'reused'), *lines[1:]])
        for index in (2, 3):
            case = lines.copy()
            case[index] = case[index].rsplit(' ', 1)[0] + ' ' + lines[1].split()[-1]
            invalid(f'digest {index}', case)
        for field, replacement in [('upload_write_max_chunk', 4096), ('download_read_max_chunk', -1),
                                   ('upload_read_start_ns', 2**64), ('download_write_done_ns', 0),
                                   ('download_write_max_ns', 0), ('upload_read_done_ns', None),
                                   ('stream_7_read_max_chunk', 512), ('stream_0_write_start_ns', None),
                                   ('stream_4_write_max_ns', 2**64), ('parallel_first', 0)]:
            case = lines.copy()
            word = next(part for part in case[5].split() if part.startswith(field + '='))
            case[5] = case[5].replace(word, '' if replacement is None else f'{field}={replacement}')
            invalid(field, case)

        prefix, raw = lines[6].split('relay_io=')
        prefix += 'relay_io='
        invalid('repeated counter', [*lines[:6], prefix + '{"read_calls":1,' + raw[1:]])
        for key, value in [('read_calls', None), ('ready_samples', True), ('read_calls', 2**64),
                           ('written_bytes', 1_342_178_629), ('blocked_writes', -1), ('write_calls', 0),
                           ('backlog_max_ns', 2**63), ('ready_total_ns', 2**63), ('unknown', 0)]:
            counters = json.loads(raw)
            if value is None:
                del counters[key]
            else:
                counters[key] = value
            invalid(f'{key}={value}', [*lines[:6], prefix + json.dumps(counters)])

    def test_rule_associations_recovery_and_mixed_load(self):
        def fields(line):
            parts = line.split()
            row = dict(word.split('=') for word in parts)
            self.assertEqual(len(row), len(parts))
            return row

        for build in LOAD_BUILDS:
            lines = (DIRECT / f'windows-052-{build}' / 'runtime.txt').read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(lines), 23)
            for i in range(3):
                self.assertEqual(lines[2 * i], f'udp_trial={i + 1}')
                row = fields(lines[2 * i + 1])
                self.assertEqual(row.pop('mode'), 'rule')
                for key in ('first_batch_p99_us', 'elapsed_ms', 'proxy_cpu_ms'):
                    self.assertGreater(int(row.pop(key)), 0)
                self.assertEqual(row, dict(udp_clients='8', destinations='8', associations='512', requests='4096'))
            check_recovery(fields(lines[6]), '', 7)
            self.assertRegex(lines[7], r'^backpressured_bytes=4194304 reverse_half_close_us=[1-9]\d*$')
            self.assertRegex(lines[8], r'^solidtcp_pid=[1-9]\d*$')
            self.assertEqual(lines[9:11], ['idle_checkpoint=1', 'idle_checkpoint=2'])
            losses, elapsed = lines[11].split(' recovery_us=')
            self.assertEqual(losses, 'injected_losses=8')
            samples = json.loads(elapsed)
            self.assertEqual(len(samples), 8)
            self.assertTrue(all(type(n) is int and n > 0 for n in samples))
            solid = fields(lines[12])
            self.assertEqual((solid['connections'], solid['echo_bytes_per_direction']), ('128', '16777216'))
            self.assertEqual(int(solid['idle_private']) - int(solid['warm_private']), int(solid['delta_private']))
            for mode, start in [('raw', 13), ('socks', 18)]:
                for i in range(4):
                    lane = fields(lines[start + i])
                    self.assertEqual((lane['mode'], lane['lane']), (mode, str(i)))
                    self.assertTrue(0 < int(lane['connect_us']) <= int(lane['first_payload_us']))
                row = fields(lines[start + 4])
                self.assertEqual((row['mode'], row['lanes'], row['workload_ms']), (mode, '4', '15000'))
                self.assertEqual((row['short_tcp_failed'], row['dns_failed']), ('0', '0'))
                self.assertGreaterEqual(int(row['origin_retransmitted_bytes']), 0)
                if build == 'native':
                    self.assertEqual(int(row['origin_retransmitted_bytes']), 130990 if mode == 'raw' else 0)
                    self.assertEqual(int(row['bytes']), 77790314496 if mode == 'raw' else 62642520064)
                for k in ('bytes', 'short_tcp_ok', 'dns_ok', 'short_tcp_p99_us', 'dns_p99_us', 'elapsed_ms'):
                    self.assertGreater(int(row[k]), 0)

    def test_dns_rotations_include_all_orders_queries_and_environment_samples(self):
        folder = log_path('').parent / '2026-12-29-direct'
        builds = ('baseline', 'heap', 'fast')
        activity = {'race': (36, 36), 'ack': (25, 0)}
        for name, compilers, vms in [('windows-052-bounded/dns-rotation.txt', 21, 36),
                                     ('windows-052-paired/dns-rotation.txt', 36, 36),
                                     ('windows-052-paired/dns-second.txt', 36, 0),
                                     *((f'windows-052-{build}/dns-rotation.txt', *activity.get(build, (0, 0)))
                                       for build in LOAD_BUILDS)]:
            lines = (folder / name).read_text(encoding='utf-8-sig').splitlines()
            self.assertEqual(len(lines), 94)
            self.assertEqual(lines[0], 'Workload: relay --tun-dns, 65536 checked queries per trial')
            for kind, header in zip(builds, lines[1:4], strict=True):
                self.assertRegex(header, rf'^{kind} sha256=[0-9A-F]{{64}}$')
            self.assertEqual(len({s.split('=')[1] for s in lines[1:4]}), 3)
            orders, tools = [], []
            for index in range(4, len(lines), 5):
                start, pid, idle, metrics, end = lines[index:index + 5]
                trial, before = start.split(' start_background_processes=')
                after = end.removeprefix(trial + ' end_background_processes=')
                self.assertNotEqual(after, end)
                for sample in (before, after):
                    names = set(sample.lower().split(',')) if sample else set()
                    self.assertLessEqual(names, TRIAL_PROCESSES)
                    tools.append(names)
                turn, build = trial.split(' build=')
                self.assertEqual(turn, f'round={(index - 4) // 15 + 1}')
                orders.append(build)
                self.assertRegex(pid, r'^dns_pid=[1-9]\d*$')
                self.assertEqual(idle, 'dns_idle_checkpoint')
                row = {k: int(v) for k, v in (item.split('=') for item in metrics.split())}
                self.assertEqual(len(row), len(metrics.split()))
                self.assertEqual((row['names'], row['queries'], row['batch']), (16384, 65536, 32))
                self.assertGreater(row['queries_per_s'], 0)
                # The driver truncates milliseconds and rounds the rate to the nearest query/s.
                self.assertLessEqual(row['elapsed_ms'] * (row['queries_per_s'] - .5), 65536000)
                self.assertGreater((row['elapsed_ms'] + 1) * (row['queries_per_s'] + .5), 65536000)
                for phase in ('warm', 'loaded', 'idle', 'cleared'):
                    for field in ('rss', 'private'):
                        self.assertGreater(row[phase + '_' + field], 0)
            self.assertEqual({tuple(orders[i:i + 3]) for i in range(0, 18, 3)}, set(permutations(builds)))
            self.assertEqual(sum(bool(s & BUILD_PROCESSES) for s in tools), compilers)
            self.assertEqual(sum('qemu-system-x86_64' in s for s in tools), vms)

    def test_wintun_udp_admission_and_discovery_accounting(self):
        folder = log_path('').parent / '2026-12-29-direct'
        lines = (folder / 'windows-052-unicast.txt').read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[-1], 'fixture_complete')
        self.assertEqual(lines.count('exit=0'), 11)
        self.assertEqual(sum(s.startswith('test result: ok. 1 passed;') for s in lines), 3)
        starts = [i for i, line in enumerate(lines) if line.startswith('trial=')]
        drivers = ['relay.exe', 'updated.exe']
        expected = [f'trial={n} driver={d}' for n in range(1, 5)
                    for d in (drivers if n % 2 else reversed(drivers))]
        self.assertEqual([lines[i] for i in starts], expected)
        private = {d: [] for d in drivers}
        for start, end in zip(starts, starts[1:] + [len(lines)], strict=True):
            driver = lines[start].split('driver=')[1]
            trial = lines[start + 1:end]
            self.assertEqual(trial[0], f'running={driver} --mixed-direct tun 15')
            self.assertEqual(trial.count('exit=0'), 1)
            samples = [json.loads(line.removeprefix('wintun_io=')) for line in trial
                       if line.startswith('wintun_io=')]
            self.assertIn(len(samples), (14, 15))
            totals = {}
            for i, sample in enumerate(samples, 1):
                self.assertEqual(sample['sample'], i)
                for name, amount in sample['interval'].items():
                    self.assertGreaterEqual(amount, 0)
                    totals[name] = totals.get(name, 0) + amount
                self.assertEqual(totals, sample['totals'])
            for name in ('ingress_queue_full', 'egress_queue_full', 'egress_oversized',
                         'driver_send_ring_full', 'driver_send_errors'):
                self.assertEqual(totals[name], 0)
            row = {k: int(v) for line in trial if line.startswith(('mode=tun lanes=', 'tun_'))
                   for k, v in (field.split('=', 1) for field in line.split()) if v.isdigit()}
            self.assertEqual(row['lanes'], 4)
            self.assertEqual(row['short_tcp_failed'] + row['dns_failed'] + row['tun_egress_drops'], 0)
            self.assertEqual(row['tun_dns_queries'], row['tun_dns_responses'])
            self.assertEqual(row['tun_dns_queries'], row['dns_ok'] + 1)
            self.assertEqual(row['tun_stack_drops'], 20)
            private[driver].append(row['private'])
            if driver == 'updated.exe':
                self.assertEqual(row['tun_udp_non_unicast_drops'], row['tun_stack_drops'])
                self.assertEqual(row['tun_udp_packets'], row['tun_dns_queries'] + row['tun_stack_drops'])
                self.assertEqual(row['tun_udp_opened'] + row['tun_udp_lease_drops'] + row['tun_udp_admission_drops'], 0)
            else:
                self.assertEqual(row['tun_udp_opened'], 1024)
                self.assertEqual(row['tun_udp_admission_drops'], 8)
        self.assertEqual([median(private[d]) for d in drivers], [147812352, 13576192])

    def test_published_workloads(self):
        for name, routes in [('concord-paired', False), ('policies', True), ('network', True),
                             ('owned', True), ('paired-c306efd', True)]:
            lines = log(name)
            rows = parse(lines, 8, require_routes=routes)
            releases = {'v0.1.0+3', 'v0.1.1+3'} if name in ('concord-paired', 'policies') else {'v0.1.1+3'}
            self.assertEqual(set(rows), releases)
            for version in releases:
                header = next(line for line in log('policies') if line.startswith(f'Concord {version} SHA-256:'))
                self.assertIn(header, lines)
            for group in rows.values():
                self.assertEqual(len(group['udp']), 16)
                self.assertEqual(len(group['tcp']), 16)
                self.assertEqual(len(group.get('route', [])), 32 if routes else 0)

    def test_four_engine_tcp(self):
        original = log('four-tcp')
        self.assertEqual(original[1].split()[0], driver('owned'))
        current = log('four-tcp-c306efd')
        self.assertEqual(current[1].split()[0], driver('paired-c306efd'))
        self.assertEqual(sha256(log_path('paired-c306efd').read_bytes()).hexdigest(),
                         '6313510bde3e15444000142cfc95fb1ba6d2b6cd158810d2196f1fd9d151d1b7')
        self.assertNotEqual(current[1].split()[0], original[1].split()[0])
        self.assertEqual(current[2], original[2])
        self.assertIn('-MihomoVersion 1.19.36 -SingBoxVersion 1.14.11', current[0])
        runner = Path(__file__).with_name('compare-relay.ps1').read_text(encoding='utf-8')
        for name, lines, digest in [
            ('four-tcp', original, '879e4f4d9e4ea540e4cab5ad51e1c17014d2a392c717200d53bc87e4ee72d6b9'),
            ('four-tcp-c306efd', current, 'aee46d731fcae44afdc49c67fe1d90376043b5c159282a9724abfd74d8e9b395'),
        ]:
            self.assertEqual(sha256(log_path(name).read_bytes()).hexdigest(), digest)
            for line in lines[2:5]:
                self.assertIn(line.split()[0], runner)
            series = parse_four_tcp(lines, 8)
            self.assertEqual([len(samples) for samples in series.values()], [8] * 4)
            self.assertEqual(parse_four_tcp([s for s in lines if s.startswith('round=')], 8), series)
        rows = [line for line in current if line.startswith('round=')]
        for invalid in [rows[:-1], rows + rows[-1:], [rows[1], rows[0], *rows[2:]],
                        [*rows, 'time="today" level=error msg="startup failed"']]:
            with self.assertRaises(ValueError):
                parse_four_tcp(invalid, 8)
        with self.assertRaises(ValueError):
            parse_four_tcp(rows[:12], 3)
        for old, new in [('round=1', 'round=2'), ('name=corduit', 'name=corduit name=corduit'),
                         ('connections=128', 'connections=127'), ('parallel_downloads=8', 'stream_0_ns=1')]:
            with self.subTest(field=old), self.assertRaises(ValueError):
                parse_four_tcp([rows[0].replace(old, new), *rows[1:]], 8)

    def test_shadowsocks_requires_the_remote_destination_and_complete_rounds(self):
        path = log_path('hardening-shadowsocks', date='2026-12-27')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        series = parse_shadowsocks_idle(lines, 5)
        self.assertEqual([len(samples) for samples in series.values()], [5] * 5)
        first = next(index for index, line in enumerate(lines) if line.startswith('round='))
        with self.assertRaises(ValueError):
            parse_shadowsocks_idle(lines[:-1], 5)
        for old, new in [('corduit-relay-bench.invalid', '127.0.0.1'), ('name=corduit ', ''),
                         ('cpu_ms=', 'cpu_ms=0.'), ('idle_private=', 'idle_private=18446744073709551616'),
                         ('warm_rss=', 'warm_rss=1.'),
                         ('verified_connections=400', 'verified_connections=399'),
                         ('threads=20', 'threads=0'), ('idle_seconds=', 'duration='),
                         ('threads=20', 'threads=20 bogus=0')]:
            invalid = [*lines[:first], lines[first].replace(old, new), *lines[first + 1:]]
            with self.subTest(field=old), self.assertRaises(ValueError):
                parse_shadowsocks_idle(invalid, 5)
        wrong_backend = [s.split(' via sing-box ')[0] + ' via sing-box 1.0.0' if s.startswith('Shadowsocks ')
                         else s for s in lines]
        with self.assertRaisesRegex(ValueError, 'conflicting Shadowsocks workload'):
            parse_shadowsocks_idle(wrong_backend, 5)
        for invalid in (lines[1:], lines[:1] + lines[2:], [lines[1], *lines], [*lines, 'proxy failed to stop'],
                        lines[:2] + lines[3:], [lines[2], *lines],
                        [lines[0].replace(lines[0].split()[-1], lines[3].split()[-1]), *lines[1:]]):
            with self.assertRaises(ValueError):
                parse_shadowsocks_idle(invalid, 5)

    def test_four_udp_requires_rotated_trials_and_two_verified_replies_per_request(self):
        headers = ['Processor masks proxy=0 driver=0']
        for i, engine in enumerate(('Corduit driver', 'Concord v1', 'mihomo v1', 'sing-box v1')):
            headers.append(f'{engine} SHA-256: {str(i) * 64}')
        sample = ('warm_private=200 loaded_private=210 closed_private=140 clients=8 destinations=2 '
                  'payload=256 batches=512 requests=4096 replies=8192 requests_s=1000.0 batch_p50_us=10 '
                  'batch_p95_us=20 batch_p99_us=30 cpu_ms=31 warm_rss=310 loaded_rss=320 closed_rss=300')
        names = ('corduit', 'concord', 'mihomo', 'sing-box')
        rows = [f'round={i+1} name={names[(i+j) % 4]} {sample}' for i in range(4) for j in (0, 1, 3, 2)]
        series = parse_four_peers(headers + rows, 4, 'udp')
        self.assertEqual([len(series[name]) for name in names], [4] * 4)
        self.assertEqual(winning_rounds([{'requests_s': 3}], [{'requests_s': 2}], 'requests_s'), [True])
        for invalid in (headers + rows[:-1], headers + rows[::-1], headers[1:] + rows,
                        headers + rows[:-1] + [rows[-1].replace('8192', '8191')]):
            with self.assertRaises(ValueError):
                parse_four_peers(invalid, 4, 'udp')

    def test_tcp_baseline_requires_balanced_rounds_and_unique_binaries(self):
        path = log_path('four-relay-workers-tcp', date='2026-12-27')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        full = parse_five_tcp(lines, 10, baseline=True)
        second_block = next(index for index, line in enumerate(lines) if line.startswith('round=6 '))
        first = lines[:second_block]
        self.assertEqual(parse_five_tcp(first, 5, baseline=True),
                         {engine: samples[:5] for engine, samples in full.items()})
        with self.assertRaises(ValueError):
            parse_five_tcp(first[:-1], 5, baseline=True)
        driver = next(line.split()[-1] for line in lines if line.startswith('Corduit driver SHA-256:'))
        duplicate = [f'Corduit baseline SHA-256: {driver}' if line.startswith('Corduit baseline SHA-256:')
                     else line for line in lines]
        with self.assertRaisesRegex(ValueError, 'repeated executable digest'):
            parse_five_tcp(duplicate, 10, baseline=True)
        with self.assertRaises(ValueError):
            parse_five_tcp([*lines, 'time="today" level=error msg="proxy terminated"'], 10, baseline=True)
        masks = next(line for line in lines if line.startswith('Processor masks '))
        for invalid in (lines[:lines.index(masks)] + lines[lines.index(masks) + 1:], [masks, *lines]):
            with self.assertRaisesRegex(ValueError, 'processor masks'):
                parse_five_tcp(invalid, 10, baseline=True)

    def test_parallel_throughput_and_connection_history(self):
        lines = log_path('relay-followup-tcp', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        legacy = parse_five_tcp(lines, 5, baseline=True)
        self.assertEqual(sorted(row['parallel_MiB_s'] for row in legacy['corduit'])[2], 1951.6)
        updated = []
        for line in lines:
            if line.startswith('round='):
                rate = float(line.split('parallel_MiB_s=')[1])
                line += f' parallel_first=1 parallel_bytes=268435456 parallel_ns={round(256e9 / rate)}'
            updated.append(line)
        measured = parse_five_tcp(updated, 5, baseline=True)
        for engine, rows in measured.items():
            for row, original in zip(rows, legacy[engine], strict=True):
                self.assertGreater(row.pop('parallel_ns'), 0)
                self.assertEqual(row, original)
        i = next(i for i, line in enumerate(updated) if line.startswith('round=2 '))
        for src, dst in [('parallel_first=1', 'parallel_first=0'), ('parallel_first=1', 'parallel_first=2'),
                         ('parallel_bytes=268435456', 'parallel_bytes=33554432'),
                         ('parallel_ns=', 'parallel_ns=999'), ('parallel_ns=', 'stream_1_ns=')]:
            bad = updated.copy()
            bad[i] = bad[i].replace(src, dst)
            with self.subTest(field=src), self.assertRaises(ValueError):
                parse_five_tcp(bad, 5, baseline=True)
        updated[i] = lines[i]
        with self.assertRaisesRegex(ValueError, 'mixed parallel workloads'):
            parse_five_tcp(updated, 5, baseline=True)

    def check_flow_trials(self, label, digests, *, observed=None, sidecars=None, start_digests=None, date='2026-12-27'):
        results = {}
        expected_headers = None
        for mode, digest in digests.items():
            prefix = f'flow-{label}-{mode}'
            path = log_path(prefix, date=date)
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)
            lines = path.read_text(encoding='utf-8-sig').splitlines()
            headers = {line.replace('Corduit baseline ', 'Baseline ') for line in lines if ' SHA-256: ' in line}
            if expected_headers is None:
                expected_headers = headers
            self.assertEqual(headers, expected_headers)
            self.assertEqual(len(headers), 5)
            if mode in ('ss', 'ss22'):
                self.assertIn('Processor masks proxy=255 driver_and_server=65280', lines)
                method = 'aes-128-gcm' if mode == 'ss' else '2022-blake3-aes-128-gcm'
                self.assertIn(f'Shadowsocks {method} outbound via sing-box 1.14.11', lines)
                results[mode] = parse_shadowsocks_idle(lines, 5)
            else:
                self.assertIn('Processor masks proxy=255 driver=65280', lines)
                recovery = mode == 'recovery'
                results[mode] = parse_five_tcp(lines, 5 if recovery else 10, baseline=True, recovery=recovery)
                self.assertFalse(any('failure' in r for group in results[mode].values() for r in group))
                if mode == 'tcp':
                    self.assertTrue(all(' parallel_first=1 ' in line for line in lines if line.startswith('round=')))
            process_log = log_path(prefix + '-processes', date=date)
            samples = process_log.read_text().splitlines()
            starts = None
            if start_digests is not None:
                start_path = log_path(prefix + '-starts', date=date)
                self.assertEqual(sha256(start_path.read_bytes()).hexdigest(), start_digests[mode])
                starts = start_path.read_text().splitlines()
                self.assertEqual(starts[0].split('T')[0], date)
            builders = [(turn, name) for turn, name, _ in check_process_samples(lines, samples, starts)]
            self.assertEqual(len(builders), len(set(builders)))
            self.assertEqual(set(builders), (observed or {}).get(mode, set()))
            if sidecars is not None:
                shutdown = log_path(prefix + '-shutdown', date=date)
                self.assertEqual(tuple(sha256(p.read_bytes()).hexdigest() for p in (process_log, shutdown)),
                                 sidecars[mode])
                stops = check_shutdown_samples(lines, shutdown.read_text().splitlines())
                self.assertEqual(set(stops), {'corduit', 'baseline'})
                for engine, times in stops.items():
                    self.assertEqual(len(times), len(results[mode][engine]))
                    self.assertTrue(all(t % 100 == 0 for t in times))  # TimeSpan ticks converted to ns
            for invalid in (samples[:-1], [samples[1], samples[0], *samples[2:]],
                            [samples[0] + 'rustc', *samples[1:]]):
                with self.assertRaises(ValueError):
                    check_process_samples(lines, invalid)
        return results

    def test_windows_flow_control_trials(self):
        results = self.check_flow_trials('burst', {
            'tcp': 'cfe233d4a85205a8533950f05001e3a51a5f0d705afb62787f0ca3337ee5ae48',
            'recovery': '37047c36a3dea06540f30f7d579ea683a4651359a8d54b64ce7f6c91a5ae7513',
        }, observed={'tcp': {(3, 'concord'), (8, 'baseline')}})
        for name, rate, aggregate in [('corduit', 5508.40, 5622.84), ('concord', 4620.95, 3633.46),
                                      ('mihomo', 5692.90, 4921.36)]:
            rows = results['tcp'][name]
            self.assertAlmostEqual(median(row['parallel_MiB_s'] for row in rows), rate)
            self.assertAlmostEqual(2560e9 / sum(row['parallel_ns'] for row in rows), aggregate, places=2)
            self.assertTrue(all('upload_ns' in row for row in rows))
        self.assertEqual(max(r['reconnect_max_ns'] for r in results['recovery']['corduit']), 22_780_300)

    def test_selected_address_and_reclaimed_queues(self):
        results = self.check_flow_trials('selected', {
            'tcp': '496f96f535855ba16fdfe87ea6250ee39e45cb439051cb8ff9d254932177e3f2',
            'recovery': 'b30d337dae1a5daa2030aeb7eab2d361f816b377b8a0c13967da2e092109e8f5',
        })
        for name, rate, aggregate in [('corduit', 5395.65, 5273.52), ('concord', 6460.80, 5446.14),
                                      ('mihomo', 6095.65, 6098.52)]:
            rows = results['tcp'][name]
            self.assertAlmostEqual(median(row['parallel_MiB_s'] for row in rows), rate)
            self.assertAlmostEqual(2560e9 / sum(row['parallel_ns'] for row in rows), aggregate, places=2)
        self.assertEqual(max(r['reconnect_max_ns'] for r in results['recovery']['corduit']), 891_700)

    def test_segment_aware_initial_trials_keep_all_concurrent_builds(self):
        engines = ('corduit', 'concord', 'mihomo', 'sing-box', 'baseline')
        busy = {(n, name) for n in (2, 3, 4, 10) for name in engines}
        busy.update({(1, 'concord'), (1, 'baseline'), (1, 'sing-box'), (5, 'baseline'), (5, 'corduit')})
        results = self.check_flow_trials('segment-aware', {
            'tcp': '2ab3da60eab0b3833f2c95d7540b2fcd0b6ffe16d0d2091df47490e1152f452f',
            'recovery': '5fc96baa84a1d10d5d3d7bb79cc570ce00be8bb04e23b2f2176c9dfa0f9b76ab',
        }, observed={
            'tcp': busy,
            'recovery': {(n, name) for n in range(1, 5) for name in engines},
        }, sidecars={
            'tcp': ('c24f5ee55cbeefecaa01472efaaea6f3d8ceb84141ace7f20c6fef0f8f197fd4',
                    '9f9985877168fbe2a77b859bd0329283def294301e1b499bb05b7829ca6523bd'),
            'recovery': ('b4fd8b1741c6d2478ef54a46b4e36f88a1969c7793107ab7500510efd03e4985',
                         '7a058c75a95139da8a4702597065a77f128acf8661d1b714aed5916b217131a3'),
        })
        unaffected = [i for i in range(10) if not any(n == i + 1 for n, _ in busy)]
        self.assertEqual(unaffected, [5, 6, 7, 8])
        for engine, overall, subset in [('corduit', 5434.17, 5883.04), ('concord', 4516.86, 4987.31),
                                        ('mihomo', 4171.69, 5344.49)]:
            times = [r['parallel_ns'] for r in results['tcp'][engine]]
            self.assertAlmostEqual(2560e9 / sum(times), overall, places=2)
            self.assertAlmostEqual(1024e9 / sum(times[i] for i in unaffected), subset, places=2)
        self.assertEqual(max(r['reconnect_max_ns'] for r in results['recovery']['corduit']), 1_293_600)

    def test_second_segment_run_keeps_the_same_build_and_all_ten_rounds(self):
        engines = ('corduit', 'concord', 'mihomo', 'sing-box', 'baseline')
        busy = {(n, name) for n in (3, 8, 9, 10) for name in engines}
        busy.update((4, name) for name in engines if name != 'concord')
        busy.update({(1, 'corduit'), (1, 'concord'), (1, 'baseline'), (2, 'sing-box'), (2, 'baseline'),
                     (7, 'mihomo'), (7, 'concord')})
        rows = self.check_flow_trials('segment-confirm', {
            'tcp': '4ce0cc7bb62c798908f38a3cb5d9894a72098fa49b2b52c3d4708c80a685d481',
        }, observed={'tcp': busy}, sidecars={
            'tcp': ('e7010d146bd80369ff94de4951fe5b877e5db3d2f041355d72e8c1204ed0f0bb',
                    'af52b2aa096b1eeb6ef863beb79eba505cdd1bba5f350f89f15653fbda8eace3'),
        })['tcp']
        def header(label):
            path = log_path(f'flow-segment-{label}-tcp', date='2026-12-27')
            return path.read_text(encoding='utf-8-sig').split('round=', 1)[0]
        self.assertEqual(header('confirm'), header('aware'))
        self.assertEqual(set(range(1, 11)) - {n for n, _ in busy}, {5, 6})
        for engine, rate, total in [('corduit', 5135.30, 5234.58), ('concord', 4698.00, 2914.99),
                                    ('mihomo', 3772.20, 3484.90)]:
            self.assertAlmostEqual(median(r['parallel_MiB_s'] for r in rows[engine]), rate)
            self.assertAlmostEqual(2560e9 / sum(r['parallel_ns'] for r in rows[engine]), total, places=2)

    def test_interrupted_tcp_run_cannot_be_reported_as_a_complete_comparison(self):
        def archived(suffix, digest):
            p = log_path('flow-guarded-interrupted' + suffix, date='2026-12-27')
            self.assertEqual(sha256(p.read_bytes()).hexdigest(), digest)
            return p.read_text(encoding='utf-8-sig').splitlines()

        lines = archived('', '9944da6892b83cd40d953f212be28ede2c4827092835628130a331f39d6a25a4')
        starts = archived('-starts', '0e4bd46db7a5a5c09bbc9853ea6037217250c04c8a360231030d713192f9eb74')
        ends = archived('-processes', '28c634f510ac7c7ec54e5f86266ccb13e2a0072b8fcba136916be385a348ab48')
        stops = archived('-shutdown', '4286f0e4afa02168655dafeed417a58f9a8cf8b93d1f5b8c8e244e1489261a35')
        self.assertEqual((len(starts), len(ends)), (45, 44))
        self.assertEqual(starts[-1].split(',')[1:3], ['9', 'sing-box'])
        with self.assertRaises(ValueError):
            parse_five_tcp(lines, 10, baseline=True)
        with self.assertRaises(ValueError):
            check_process_samples(lines, ends, starts)
        busy = check_process_samples(lines, ends, starts[:-1])
        self.assertEqual((len(busy), {n for n, _, _ in busy}), (25, set(range(1, 10)) - {4}))
        self.assertEqual({name: len(times) for name, times in check_shutdown_samples(lines, stops).items()},
                         {'corduit': 9, 'baseline': 9})
        series = {}
        for line in lines:
            if not line.startswith('round='):
                continue
            fields = dict(kv.split('=', 1) for kv in line.split())
            engine, n = fields.pop('name'), int(fields.pop('round'))
            row = check_samples(fields, 'tcp', n)
            if n <= 8:
                series.setdefault(engine, []).append(row)
        self.assertEqual([len(rows) for rows in series.values()], [8] * 5)
        self.assertAlmostEqual(median(r['parallel_MiB_s'] for r in series['corduit']), 5241.70)

    def test_guarded_repeat_keeps_the_slow_duplex_round_and_all_external_builds(self):
        engines = ('corduit', 'concord', 'mihomo', 'sing-box', 'baseline')
        busy = {(n, name) for n in range(1, 6) for name in engines}
        results = self.check_flow_trials('guarded-repeat', {
            'tcp': '846f4c1aa82a4c0cf466306ba4fb152c8999a0c838e21a26c766dd4833c142fe',
            'recovery': '186e0f29c52c006db43e3620ca32d20118788fed3464e3c5771f59c85087a4ae',
            'ss': '22f06fa781655a6a1b8372c8d8481536860dd9ccbca26138d1cb3b4071234be1',
            'ss22': '5c5e95a5a8f127d1d63ec9da175e75fec59d84eb67df12ff43d9041516cc6cf5',
        }, date='2026-12-28', observed={
            'tcp': {(n, name) for n in range(1, 11) for name in engines},
            'recovery': busy, 'ss': busy, 'ss22': busy,
        }, start_digests={
            'tcp': '4c98370138c13903133179358f8947118d4a2171db4d57387ed5256d2e29265c',
            'recovery': '9273fbd51cffea9a3bc242373a6478342fb83e43cf494c274b446f10b8bf9380',
            'ss': '34c977f00a3c49167f001197979cb3900fa2f74a0539a42f50da9171e2a91336',
            'ss22': '9e269ddc12eeafef75727710ed40ef6ec287d22718403cf109af9d18d11b3363',
        }, sidecars={
            'tcp': ('faf7d46519e1c2430743da070796f6c755b79a4b7b2a7938dea4d058e6ea5285',
                    '8dd29b40569e4e8a3bf4f85a312a1449a9c699064c8470935c1ea1da09d89041'),
            'recovery': ('41583086a05658b90b19f84da6f936d7423a53c6c7b742ea5575a227e1ff19ff',
                         '7c6f56308313149497d2a3d51af642f378a9f40e6d62104a4fea34d41f57a471'),
            'ss': ('f50acb20f219d0fccdc06dc14733159688c4fbb3c430393d31e89705f242a267',
                   '151fc259d566257a037dfe098869bd84defcfd0f254873802ecf0c42fd59c153'),
            'ss22': ('fd445866e24039e42f4bab24b2be770bb6c3066eb6584d523e9b9e5ef00002d6',
                     '2ba9df3f0a8660e8bc654a3cf319f9e7a41b3ad7a7113411d439cf8efd5d8a3f'),
        })
        tcp = results['tcp']
        primary = tcp['corduit']
        self.assertEqual(primary[3]['duplex_ns'], 3_797_096_800)
        self.assertEqual(max(r['duplex_ns'] for r in primary), primary[3]['duplex_ns'])
        for engine, duplex, parallel in [('corduit', 493.36, 2281.04), ('concord', 558.07, 1366.44),
                                          ('mihomo', 414.65, 1125.72)]:
            self.assertAlmostEqual(5120e9 / sum(r['duplex_ns'] for r in tcp[engine]), duplex, places=2)
            self.assertAlmostEqual(2560e9 / sum(r['parallel_ns'] for r in tcp[engine]), parallel, places=2)
        metrics = ['upload_MiB_s', 'download_MiB_s', 'duplex_MiB_s', 'parallel_MiB_s', 'rtt_p99_us']
        for peer, wins in [('concord', [8, 9, 8, 9, 9]), ('mihomo', [9, 10, 7, 8, 10])]:
            self.assertEqual([sum(winning_rounds(primary, tcp[peer], key)) for key in metrics], wins)
        path = log_path('flow-guarded-repeat-tcp', date='2026-12-28')
        with patch('builtins.print') as out:
            report_launch_order(tcp, path.read_text().splitlines())
        out.assert_any_call('| mihomo | duplex_MiB_s | 5/5 | 2/5 |')
        self.assertEqual(max(r['reconnect_max_ns'] for r in results['recovery']['corduit']), 2_654_400)
        for method, p99, worst, wins in [('ss', 500.2, 3124.9, [4, 2, 3, 3]),
                                        ('ss22', 1698.8, 11690.3, [3, 2, 4, 3])]:
            rows = results[method]
            values = [r['rtt_p99_us'] for r in rows['corduit']]
            self.assertEqual((median(values), max(values)), (p99, worst))
            self.assertEqual([sum(winning_rounds(rows['corduit'], rows[name], 'rtt_p99_us'))
                              for name in engines[1:]], wins)

    def test_framing_trials_include_every_slow_round_and_reconnection(self):
        names = ('corduit', 'concord', 'mihomo', 'sing-box', 'baseline')
        results = self.check_flow_trials('framing', {
            'tcp': '82470ced8ea4b2cf7d2c2232d797e906f179d1c0bc244b5b696b1e2c4bc35ce4',
            'recovery': 'd42e25dfcc3e9fd14cfe46c3e385d97befcbb7ae488ebbdd66ff38cf6d46f804',
            'ss': '3eb159e3f42815cf2bb3a01290fd9602c03f813f4fdce84e4d82697b6cc27bc9',
            'ss22': '09eb7f1d74682014506e28d43eca9c3cc5adce460a7f4b7713bfd84557a637e8',
        }, date='2026-12-28', observed={
            'tcp': {(n, name) for n in range(1, 11) for name in names},
            'recovery': {(n, name) for n in range(1, 6) for name in names},
            'ss': {(n, name) for n in range(1, 6) for name in names},
            'ss22': {(n, name) for n in range(1, 6) for name in names},
        }, start_digests={
            'tcp': '37955e3e8331e6110523c0d93e6d293120bbddcb67aab78a83fa02ea8e72d426',
            'recovery': '43aeaa54fa6480b709ebf8c69428fd3bba160e33423bcb8a00c98af70eee4929',
            'ss': '3c41779853283b91b8d93d87bd087fde105e2f892c6946c3e094991f2a81af2d',
            'ss22': 'c320b8b2ee2ff1a623a369fc19a02b088df4a269533d6b8cbb9902a92fafa5dc',
        }, sidecars={
            'tcp': ('b75993e23058159acb63f1aded8eb009b2717a47d5427ad5bf946fe4972dc546',
                    '7fb4f12e3f16b4846cbfd111cc4b1b153422e2826b84ce367cef4a40c5f863fb'),
            'recovery': ('325d4ea2f9d859ac68818934937cece8f4cc932ef596b37be14dcf6c6612c380',
                         '449f3854a8eb058f87c700ede70d05f124a062fd920ce969b308726708d88c04'),
            'ss': ('82c9c985617b245a1f740357751e977adc19fd14815d5d1aba9790de8a130c66',
                   '90804860c6e11d5128ca4b7479e568649fd11338c23338a2012d6faa81267e19'),
            'ss22': ('454fcdadadda39675d8c168ad8b733b9cfd9754e2846460723f5a188f67688a4',
                     '15d8deaf4bdef9c2bf1362526740e12e1fade8442d0199f5950c9746037ae2c4'),
        })
        tcp = results['tcp']
        primary = tcp['corduit']
        metrics = ('upload_MiB_s', 'download_MiB_s', 'duplex_MiB_s', 'parallel_MiB_s', 'rtt_p99_us', 'cpu_ms_per_GiB')
        self.assertEqual([round(median(r[key] for r in primary), 2) for key in metrics],
                         [1183, 1006.75, 865.15, 3648.55, 144.5, 1075.2])
        for name, wins in [('concord', [9, 9, 4, 4, 5, 7]), ('mihomo', [9, 10, 3, 9, 9, 9]),
                           ('sing-box', [10, 10, 10, 10, 8, 6]), ('baseline', [8, 8, 5, 3, 5, 5])]:
            self.assertEqual([sum(winning_rounds(primary, tcp[name], key)) for key in metrics], wins)
        self.assertEqual(sum(r['duplex_ns'] for r in primary), 5_880_327_900)
        self.assertEqual(sum(r['parallel_ns'] for r in primary), 684_025_600)
        self.assertEqual(max(r['parallel_ns'] for r in primary), 89_891_600)
        self.assertEqual(max(r['rtt_p99_us'] for r in primary), 210)
        recovery = results['recovery']
        self.assertEqual([median(r['reconnect_median_ns'] for r in recovery[name]) for name in names],
                         [712_500, 659_650, 1_993_300, 847_000, 648_700])
        self.assertEqual(max(r['reset_max_ns'] for r in recovery['corduit']), 650_100)
        ss = results['ss']
        self.assertEqual([median(r['rtt_p99_us'] for r in ss[name]) for name in names],
                         [268, 206.5, 348.3, 337.3, 262.4])
        self.assertEqual(max(r['rtt_p99_us'] for r in ss['corduit']), 326.2)
        self.assertEqual([sum(winning_rounds(ss['corduit'], ss[name], 'rtt_p99_us')) for name in names[1:]],
                         [2, 5, 5, 3])
        ss22 = results['ss22']
        self.assertEqual([median(r['rtt_p99_us'] for r in ss22[name]) for name in names],
                         [212.3, 245.1, 209.3, 232.2, 205.1])
        self.assertEqual(max(r['rtt_p99_us'] for r in ss22['corduit']), 275.2)
        self.assertEqual([sum(winning_rounds(ss22['corduit'], ss22[name], 'rtt_p99_us')) for name in names[1:]],
                         [3, 2, 4, 4])
        # The VM observations were uneven across engines. Remove complete rounds
        # for this second calculation, leaving every trial in the primary result.
        for mode, affected, count in [('tcp', {7, 8}, 5), ('recovery', {5}, 3), ('ss', {1}, 2), ('ss22', {3, 4, 5}, 7)]:
            prefix = 'flow-framing-' + mode
            lines, starts, ends = [log_path(prefix + suffix, date='2026-12-28').read_text().splitlines()
                                   for suffix in ('', '-starts', '-processes')]
            observations = check_process_samples(lines, ends, starts)
            vm = [i for i, _, procs in observations if 'qemu-system-x86_64' in procs]
            self.assertEqual((set(vm), len(vm)), (affected, count))
            if mode == 'tcp':
                for metric, expected in [('duplex_MiB_s', [806.7, 863.55, 946.65, 217.2, 777.45]),
                                         ('parallel_MiB_s', [3434.35, 4103.75, 2993.1, 1640.5, 4137.45])]:
                    self.assertEqual([round(median(r[metric] for i, r in enumerate(tcp[name], 1)
                                                   if i not in affected), 2) for name in names], expected)

    def test_bounded_transfer_keeps_the_slow_tenth_round_and_all_vm_observations(self):
        names = ('corduit', 'concord', 'mihomo', 'sing-box', 'baseline')
        results = self.check_flow_trials('bounded', {
            'tcp': 'f66b27cd2c7ce5285b869795fde0d76f77f572b276429672696d19e7c2d4ceb5',
            'recovery': '72feeff521ef6579da7bd9441f576a81469a980d763a2fb799c654c46e4d5d08',
        }, date='2026-12-28', observed={
            'tcp': {(n, name) for n in range(1, 11) for name in names},
            'recovery': {(n, name) for n in range(1, 6) for name in names},
        }, start_digests={
            'tcp': 'bb7bcdbb9276359c3aebbb4389cc1a3fa9f18c8062e07cb14168efbdefa26f64',
            'recovery': 'e1dea957af6e3401172b7986db44a5246b343de2761f116aae21292a4853733a',
        }, sidecars={
            'tcp': ('485501bba4f55978957c67d222ba1c6047cc237cd7e9abd19b138c1259074b9a',
                    '9bcae8a230c0ef23ab2f6af5ee59bff23e7c42e463b235fe679a3179e666353f'),
            'recovery': ('fcbb343b00bcafbc2368ee4acb706f72767a526fed41c615ed7fde68cba3dfc3',
                         'e608adb48ae2f80e85c4f0e243d6df831a84073e7adfbda4efc6b894a5467f27'),
        })
        rows = results['tcp']
        primary = rows['corduit']
        for mode in ('tcp', 'recovery'):
            for boundary in ('starts', 'processes'):
                path = log_path(f'flow-bounded-{mode}-{boundary}', date='2026-12-28')
                self.assertTrue(all('qemu-system-x86_64' in line for line in path.read_text().splitlines()))
        metrics = ('upload_MiB_s', 'download_MiB_s', 'duplex_MiB_s', 'parallel_MiB_s', 'rtt_p99_us', 'cpu_ms_per_GiB')
        self.assertEqual([round(median(r[k] for r in primary), 2) for k in metrics],
                         [1653.90, 1475.55, 1238.85, 4863.50, 139.20, 825.20])
        for name, wins in zip(names[1:], ([8, 8, 8, 8, 4, 9], [7, 9, 4, 9, 7, 9],
                                          [10, 10, 10, 10, 7, 4], [6, 5, 6, 7, 4, 5]), strict=True):
            self.assertEqual([sum(winning_rounds(primary, rows[name], key)) for key in metrics], wins)
        self.assertEqual([sum(r[key + '_ns'] for r in primary) for key in ('upload', 'download', 'duplex', 'parallel')],
                         [2_017_509_800, 2_492_687_800, 5_175_736_100, 512_888_500])
        self.assertEqual(primary[-1]['duplex_ns'], 1_070_111_900)
        self.assertEqual([max(r['rtt_p99_us'] for r in rows[name]) for name in names],
                         [194.5, 169.9, 23663.9, 10459.5, 757.6])
        with patch('builtins.print') as output:
            report_round_sensitivity(rows)
        output.assert_any_call('| concord | duplex | -0.28% | -4.80% | +14.19% |')
        output.assert_any_call('| mihomo | duplex | +5.73% | -3.98% | +16.07% |')
        output.assert_any_call('| baseline | download | -19.33% | -31.27% | -5.67% |')
        recovery = results['recovery']
        self.assertEqual([median(r['reconnect_median_ns'] for r in recovery[name]) for name in names],
                         [612_000, 713_200, 2_100_600, 800_100, 721_900])
        self.assertEqual([max(r['reset_max_ns'] for r in recovery[name]) for name in names],
                         [688_500, 678_700, 4_174_300, 3_153_200, 701_100])
        self.assertEqual(max(r['reconnect_max_ns'] for r in recovery['corduit']), 1_084_400)

    def test_interrupted_shadowsocks_retains_every_recorded_boundary(self):
        prefix = 'flow-bounded-ss-interrupted'
        paths = [log_path(prefix + suffix, date='2026-12-28')
                 for suffix in ('', '-starts', '-processes', '-shutdown')]
        self.assertEqual([sha256(p.read_bytes()).hexdigest() for p in paths], [
            '6d8c1892b4a7dcde8ec46ad7d00952c5d197f1b4026f098544d3424afc921662',
            '1dc84b3bbb4bce1a93d46641769db5ea389459a8dbcd213c3639a6c0bf529a77',
            'c2deff0abf5dfe42517249f2d789c0ece5f0e96007bd936ae0540a54b539714f',
            '6795bcf9c2f02a2391861cfbe6ec9dad9c8abfb5b75082cbce4c4462c2e7b57d',
        ])
        raw, starts, ends, shutdown = [p.read_text(encoding='utf-8-sig').splitlines() for p in paths]
        self.assertEqual((len(starts), len(ends)), (23, 22))
        self.assertEqual(starts[-1].split(',')[1:3], ['5', 'concord'])
        with self.assertRaisesRegex(ValueError, 'expected 5 complete Shadowsocks rounds'):
            parse_shadowsocks_idle(raw, 5)
        with self.assertRaises(ValueError):
            check_process_samples(raw, ends, starts)
        self.assertEqual(len(check_process_samples(raw, ends, starts[:-1])), 22)
        self.assertEqual({name: len(samples) for name, samples in check_shutdown_samples(raw, shutdown).items()},
                         {'corduit': 5, 'baseline': 5})

    def test_rebuilt_transfer_retains_duplex_and_eight_stream_regressions(self):
        names = ('corduit', 'concord', 'mihomo', 'sing-box', 'baseline')
        results = self.check_flow_trials('bounded-safe', {
            'tcp': 'ae316a5bc401d2225b0858e5692b456434775788564a4e8862f2b1c6b7a4a09f',
            'recovery': 'e62d4fe53f2362bca73a699ab88586c83bc11feab8e32a8b3bbd8ea9a115266a',
        }, date='2026-12-28', observed={
            'tcp': {(n, name) for n in range(1, 11) for name in names},
            'recovery': {(n, name) for n in range(1, 6) for name in names},
        }, start_digests={
            'tcp': '2d89604a737b6bf42206bea69bb7d84ccd89a1b5894286cff1724d41217e7a95',
            'recovery': '7dfa183c024fefabbb606b51d6c87c5bc771ebeb5643299676543393eb8ddb69',
        }, sidecars={
            'tcp': ('128ab01e5c5b5ea97783923999ef92b7282fb05dfbb78bf54802330d09323f09',
                    'e563834fd22d7b439bef0676bbc9d9c0f0bd63dfcb433dcc00f78d9dae7b6a9b'),
            'recovery': ('540c5573ac8572cc4f0b8dd8f375d602e476f95007b3b97642f6b959e8965c1a',
                         'f295fa8ee401ec6854f28a0d946fb03f66393c1d3f6b4db520c303cde73d0bbe'),
        })
        rows = results['tcp']
        primary = rows['corduit']
        phases = ('upload', 'download', 'duplex', 'parallel')
        self.assertEqual([sum(row[phase + '_ns'] for row in primary) for phase in phases],
                         [2_722_278_300, 2_747_463_500, 6_524_747_900, 652_196_500])
        self.assertEqual(max(row['rtt_p99_us'] for row in primary), 154.3)
        for name, expected in [('concord', [8, 8, 3, 4]), ('mihomo', [8, 9, 4, 9]), ('baseline', [5, 4, 3, 3])]:
            self.assertEqual([sum(winning_rounds(primary, rows[name], phase + '_MiB_s')) for phase in phases], expected)
        prefix = 'flow-bounded-safe-tcp'
        raw, starts, ends, stops = [log_path(prefix + suffix, date='2026-12-28').read_text().splitlines()
                                    for suffix in ('', '-starts', '-processes', '-shutdown')]
        observed = check_process_samples(raw, ends, starts)
        vm = [(n, name) for n, name, procs in observed if 'qemu-system-x86_64' in procs]
        self.assertEqual((len(vm), {n for n, _ in vm}), (26, set(range(1, 7))))
        self.assertEqual(max(check_shutdown_samples(raw, stops)['corduit']), 292_322_500)
        with patch('builtins.print') as output:
            report_round_sensitivity(rows)
        output.assert_any_call('| concord | duplex | -6.13% | -12.83% | -1.64% |')
        output.assert_any_call('| baseline | parallel | -17.68% | -21.27% | -14.24% |')

        recovery = results['recovery']
        self.assertEqual([median(r['reconnect_median_ns'] for r in recovery[name]) for name in names],
                         [528_950, 584_650, 1_895_200, 617_250, 635_550])
        self.assertEqual([max(r['reset_max_ns'] for r in recovery[name]) for name in names],
                         [495_000, 179_300, 220_800, 161_300, 530_100])

    def test_shadowsocks_udp_bind_failure_is_preserved_as_a_startup_failure(self):
        prefix = 'flow-bounded-safe-ss-interrupted'
        paths = [log_path(prefix + suffix, date='2026-12-28')
                 for suffix in ('', '-starts', '-processes', '-shutdown')]
        self.assertEqual([sha256(p.read_bytes()).hexdigest() for p in paths], [
            'be57b81f0c4af07a4c29c6db72b525cb6e52385ecb9ee056c00d6b29076f2a88',
            '4dbc4a4b18a2cc8a33d19406afb46f3ff01a492fc40d9f4706794615b36346fa',
            '86d2bc2bd0b59bc3e49a898a2141c64f44065adc1b4ac56e8ce6bdf2cfd27b00',
            'de1b74c9f1b106914131eb922a96d115880dae901293799de24e6542353bde32',
        ])
        raw, starts, ends, shutdown = [p.read_text(encoding='utf-8-sig').splitlines() for p in paths]
        self.assertEqual(sum(' verified_connections=400 ' in line for line in raw), 6)
        self.assertIn('listen udp 127.0.0.1:49683: bind:', raw[-2])
        self.assertTrue(raw[-1].startswith('round=2 name=mihomo failed=1 reason='))
        self.assertEqual((len(starts), len(ends), len(shutdown)), (7, 7, 2))
        self.assertEqual(len(check_process_samples(raw, ends, starts)), 5)
        with self.assertRaises(ValueError):
            parse_shadowsocks_idle(raw, 5)

    def test_shutdown_samples_match_only_the_corduit_processes_in_order(self):
        lines = ['round=1 name=corduit resets=32', 'round=1 name=concord resets=32',
                 'round=1 name=baseline resets=32']
        samples = ['round=1 name=corduit elapsed_ns=1000000 exit=0', 'round=1 name=baseline elapsed_ns=2000000 exit=0']
        for prefix in ('', 'protocol=udp '):
            self.assertEqual(check_shutdown_samples([prefix + line for line in lines], samples),
                             {'corduit': [1_000_000], 'baseline': [2_000_000]})
        for invalid in [[], samples[:-1], samples[::-1], samples * 2]:
            with self.assertRaises(ValueError):
                check_shutdown_samples(lines, invalid)
        for key, value in (('exit=0', 'exit=timeout'), ('exit=0', 'exit=1'), ('round=1', 'round=2'),
                           ('1000000', '0'), ('1000000', str(2**64)), ('name=corduit', 'name=concord')):
            with self.assertRaises(ValueError):
                check_shutdown_samples(lines, [samples[0].replace(key, value), samples[1]])

    def test_paired_tcp_shutdown_uses_the_same_order_as_the_trials(self):
        labels = ['reference', 'candidate', 'candidate', 'reference']
        order = [f'round={i // 2 + 1} name={label}' for i, label in enumerate(labels)]
        lines = ['mode=proxy-pair proxy_mask=255 driver_mask=65280 reference_mode=fresh candidate_mode=fresh']
        lines.extend(f'{entry} parallel_first=1' for entry in order)
        stops = [f'{entry} elapsed_ns={100 * i} exit=0' for i, entry in enumerate(order, 1)]
        self.assertEqual(check_shutdown_samples(lines, stops), {'reference': [100, 400], 'candidate': [200, 300]})
        for invalid in [stops[::-1], stops[:-1], stops[:2] + stops[2:][::-1]]:
            with self.assertRaises(ValueError):
                check_shutdown_samples(lines, invalid)

    def test_process_samples_reject_bad_counts_clock_reversal_and_missing_timezone(self):
        lines = ['round=1 name=corduit resets=32', 'round=1 name=concord resets=32']
        first = '2026-12-27T22:35:22.1009494+08:00,1,corduit,0,'
        second = '2026-12-27T22:35:31.1078531+08:00,1,concord,3,cargo rustc rustc'
        for prefix in ('', 'protocol=udp '):
            self.assertEqual(check_process_samples([prefix + line for line in lines], [first, second]),
                             [(1, 'concord', 'cargo rustc rustc')])
        for old, new in (('31.107', '21.107'), ('+08:00', ''), (',3,', ',2,'), ('concord', 'corduit'),
                         ('rustc', 'rustcrustc')):
            with self.subTest(field=old), self.assertRaises(ValueError):
                check_process_samples(lines, [first, second.replace(old, new)])

    def test_process_sensitivity_keeps_whole_rounds_and_preserves_the_primary_series(self):
        original = {'corduit': [1, 2, 3], 'concord': [4, 5, 6]}
        samples = [(2, 'corduit', 'cargo'), (2, 'concord', 'rustc')]
        with patch('summarize_relay.report_tcp') as rates, patch('summarize_relay.report_parallel_pairs') as totals, \
                patch('builtins.print'):
            report_process_sensitivity(original, [])
            report_process_sensitivity(original, [(i, 'corduit', 'cargo') for i in range(1, 4)])
            rates.assert_not_called()
            totals.assert_not_called()
            report_process_sensitivity(original, samples)
            for report in rates, totals:
                report.assert_called_once_with({'corduit': [1, 3], 'concord': [4, 6]})
        self.assertEqual(original, {'corduit': [1, 2, 3], 'concord': [4, 5, 6]})

    def test_sensitivity_uses_the_workload_report_for_non_throughput_series(self):
        rows = {'corduit': [10, 11, 12], 'concord': [20, 21, 22]}
        reports = []
        with patch('builtins.print'):
            report_process_sensitivity(rows, [(1, 'corduit', 'start cargo'), (3, 'concord', 'end link')], reports.append)
        self.assertEqual(reports, [{'corduit': [11], 'concord': [21]}])

    def test_compiler_and_vm_observations_use_distinct_whole_rounds(self):
        rows = {'corduit': [1, 2, 3, 4], 'concord': [10, 20, 30, 40]}
        busy = [(1, 'corduit', 'start cargo cargo, end rustc'),
                (2, 'concord', 'end qemu-system-x86_64'),
                (3, 'corduit', 'start QEMU-SYSTEM-X86_64, end CLANG++'),
                (3, 'concord', 'start rustc, end link')]
        reports = []
        with patch('builtins.print') as out:
            report_process_sensitivity(rows, busy, reports.append)
        self.assertEqual(reports, [
            {'corduit': [4], 'concord': [40]},
            {'corduit': [2, 4], 'concord': [20, 40]},
            {'corduit': [1, 4], 'concord': [10, 40]},
        ])
        out.assert_any_call('\nbuild observations in 3 trials across 2 rounds.')
        out.assert_any_call('\nVM observations in 2 trials across 2 rounds.')
        with patch('builtins.print'):
            report_process_sensitivity(rows, [*busy, (4, 'corduit', 'start rustc')], reports.append)
        self.assertEqual(reports[3:], [{'corduit': [2], 'concord': [20]}, {'corduit': [1, 4], 'concord': [10, 40]}])

    def test_launch_order_uses_the_recorded_sequence_and_unrounded_times(self):
        lines = log_path('flow-crowded', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        with patch('builtins.print') as out:
            report_launch_order(parse_tcp_pair(lines, 10), lines)
            out.assert_any_call('| reference | parallel_MiB_s | 4/5 | 4/5 |')
            out.assert_any_call('| reference | upload_MiB_s | 4/5 | 2/5 |')
        a = {'upload_MiB_s': 2000.0, 'upload_ns': 128000000}
        b = {'upload_MiB_s': 2000.0, 'upload_ns': 128000100}
        self.assertEqual(winning_rounds([a, b, a], [b, a, a], 'upload_MiB_s'), [True, False, False])
        self.assertEqual(winning_rounds([{'upload_MiB_s': 2000.1}], [a], 'upload_MiB_s'), [True])
        with self.assertRaises(ValueError):
            parse_tcp_pair(lines[:4], 0)

    def test_sensitivity_omits_one_matching_round_from_both_time_totals(self):
        series = {'candidate': [{'parallel_ns': n} for n in (20, 30, 150)],
                  'reference': [{'parallel_ns': n} for n in (80, 40, 80)]}
        with patch('builtins.print') as out:
            report_round_sensitivity({key: rows[:2] for key, rows in series.items()})
            report_round_sensitivity({'candidate': [{'parallel_MiB_s': 1}] * 4})
            out.assert_not_called()
            report_round_sensitivity(series)
            out.assert_any_call('| reference | parallel | +0.00% | -33.33% | +140.00% |')
            self.assertEqual(out.call_count, 3)
        self.assertEqual(series['candidate'][2], {'parallel_ns': 150})

    def test_recovery_and_idle_reports_use_their_own_launch_orders(self):
        def lines(job):
            return log_path(f'flow-framing-{job}', date='2026-12-28').read_text(encoding='utf-8-sig').splitlines()

        recovery, idle = lines('recovery'), lines('ss22')
        with patch('builtins.print') as out:
            report_launch_order(parse_five_tcp(recovery, 5, baseline=True, recovery=True), recovery, RECOVERY_TIMES)
            report_launch_order(parse_shadowsocks_idle(idle, 5), idle, ('rtt_p99_us',))
            out.assert_any_call('| baseline | rtt_p99_us | 0/1 | 4/4 |')
            self.assertEqual(sum('reconnect_median_ns' in c.args[0] for c in out.call_args_list), 4)

    def test_process_boundaries_are_chronological_and_count_each_trial_once(self):
        lines = ['round=1 name=corduit resets=32', 'round=1 name=concord resets=32']
        starts = ['2026-12-27T21:00:01+08:00,1,corduit,1,rustc', '2026-12-27T21:00:03+08:00,1,concord,1,cargo']
        ends = ['2026-12-27T21:00:02+08:00,1,corduit,0,', '2026-12-27T21:00:04+08:00,1,concord,1,link']
        self.assertEqual(check_process_samples(lines, ends, starts), [
            (1, 'corduit', 'start rustc'), (1, 'concord', 'start cargo, end link')])
        for invalid in (starts[:-1], starts[::-1], [starts[0], starts[1].replace(':03+', ':01+')],
                        [starts[0], starts[1].replace(':03+', ':05+')]):
            with self.assertRaises(ValueError):
                check_process_samples(lines, ends, invalid)

    def test_original_trace_uses_last_verified_stream(self):
        lines = log_path('relay-followup-parallel-trace', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        rows = parse_parallel_trace(lines, 4)
        self.assertEqual([r['parallel_MiB_s'] for r in rows['corduit']], [5489.6, 2044.3, 4271.8, 2551.7])
        i = next(i for i, line in enumerate(lines) if line.startswith('round='))
        for src, dst in [('stream_1_ns=', 'stream_1_ns=99'), ('stream_0_ns=', 'stream_2_ns='),
                         ('name=corduit', 'name=concord')]:
            bad = lines.copy()
            bad[i] = bad[i].replace(src, dst)
            with self.subTest(field=src), self.assertRaises(ValueError):
                parse_parallel_trace(bad, 4)
        with self.assertRaises(ValueError):
            parse_parallel_trace(lines[:-1], 4)

    def test_all_tcp_transfer_times_must_match_the_reported_rates(self):
        path = log_path('socket-tcp', date='2026-12-27')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        first = next(i for i, line in enumerate(lines) if line.startswith('round='))
        original = lines[first]
        for i, line in enumerate(lines):
            if line.startswith('round='):
                fields = dict(item.split('=', 1) for item in line.split())
                for phase, mib in [('upload', 256), ('download', 256), ('duplex', 512)]:
                    elapsed = round(mib * 1e9 / float(fields[phase + '_MiB_s']))
                    lines[i] += f' {phase}_ns={elapsed}'
        rows = parse_five_tcp(lines, 10, baseline=True)
        for phase in ('upload', 'download', 'duplex'):
            field = phase + '_ns'
            value = rows['corduit'][0][field]
            for replacement in ('', f' {field}=0', f' {field}={value * 2}'):
                bad = lines.copy()
                bad[first] = bad[first].replace(f' {field}={value}', replacement)
                with self.subTest(field=field, replacement=replacement), self.assertRaises(ValueError):
                    parse_five_tcp(bad, 10, baseline=True)
        lines[first] = original
        with self.assertRaisesRegex(ValueError, 'mixed parallel workloads'):
            parse_five_tcp(lines, 10, baseline=True)

    def test_parallel_review_preserves_tails_and_validates_chunk_timings(self):
        path = log_path('parallel-tcp', date='2026-12-27')
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         '9eeacf7c91f57228f064237f094c2246084b101ed8e3ca597135e349c53b138f')
        trials = parse_five_tcp(path.read_text(encoding='utf-8-sig').splitlines(), 10, baseline=True)
        for name, rate, aggregate in [('corduit', 5040.70, 2949.98), ('baseline', 3581.60, 3111.64)]:
            self.assertAlmostEqual(median(row['parallel_MiB_s'] for row in trials[name]), rate)
            self.assertAlmostEqual(2560e9 / sum(row['parallel_ns'] for row in trials[name]), aggregate, places=2)
        for label, first in [('parallel-trace', 1), ('parallel-reuse-trace', 0), ('parallel-reviewed-trace', 1)]:
            lines = log_path(label, date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
            self.assertEqual(len(parse_parallel_trace(lines, 4)['corduit']), 4)
            i = next(i for i, line in enumerate(lines) if line.startswith('round='))
            self.assertIn(f'parallel_first={first} ', lines[i])
            for key, value in [('stream_1_read_max_chunk', 512), ('stream_4_write_max_ns', -1),
                               ('stream_2_read_start_ns', 10**16), ('stream_3_write_ns', 0),
                               ('stream_7_ns', 10**16)]:
                invalid = lines.copy()
                old = next(field for field in lines[i].split() if field.startswith(key + '='))
                invalid[i] = lines[i].replace(old, f'{key}={value}')
                with self.subTest(label=label, key=key), self.assertRaises(ValueError):
                    parse_parallel_trace(invalid, 4)

    def test_final_trace_uses_the_rebuilt_driver(self):
        path = log_path('parallel-reviewed-trace', date='2026-12-27')
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'ee4f45b501f3813bb53174fbee6444e836039dc12ee42f4fb44080f8b62c5c83')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        self.assertEqual(lines[0].split()[-1].lower(),
                         '182a6ff10b00b2e9f48f4472cf0e5e68e23bf0bfd0aee7fb41f44fa4662b9821')
        stale = log_path('probe-cache-reuse-trace', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        self.assertNotEqual(stale[0], lines[0])
        self.assertEqual(stale[1:3], lines[1:3])
        trials = parse_parallel_trace(lines, 4)['corduit']
        self.assertAlmostEqual(trials[1]['last_gap_ms'], 55.8141)
        self.assertAlmostEqual(median(row['parallel_MiB_s'] for row in trials), 3248.60)

    def test_isolated_parallel_probes(self):
        original = ('window-setup', 'retry', 'window-256', 'window-512', 'window-1024', 'ack', 'select',
                    'read-16', 'read-32', 'read-48', 'read-60')
        winsock = ('iocp', 'cache', '32', 'iocp-32', 'completion', 'completion-queue', 'completion-full',
                   'completion-queue-pipeline', 'completion-pipeline', 'completion-queue-hybrid')
        labels = [f'probe-{name}' for name in original] + [f'socket-{name}' for name in winsock]
        for label in labels:
            path = log_path(label, date='2026-12-27')
            lines = path.read_text(encoding='utf-8-sig').splitlines()
            self.assertEqual(lines[1].split()[-1], lines[2].split()[-1])
            self.assertNotEqual(lines[1].split()[-1], lines[3].split()[-1])
            rows = [dict(field.split('=', 1) for field in line.split()) for line in lines[4:]]
            batches = [row for row in rows if 'batch' in row]
            self.assertEqual(len(batches), 4 * 2 * 16)
            for i, row in enumerate(batches):
                turn, pos = divmod(i // 16, 2)
                self.assertEqual(int(row['round']), turn + 1)
                self.assertEqual(row['name'], ('reference', 'candidate')[(turn + pos) % 2])
                self.assertEqual(int(row['batch']), i % 16)
                self.assertAlmostEqual(float(row['parallel_MiB_s']), 256e9 / int(row['ns']), delta=0.050000001)
            if label == 'probe-window-512':
                for name, expected in [('reference', (63, 46, 174)), ('candidate', (64, 26, 77))]:
                    streams = [r for r in rows if r['name'] == name and r.get('kind') == 'dir']
                    self.assertEqual(len(streams), 4 * 128)
                    self.assertTrue(all(int(r['total']) == 32 * 2**20 + 1 for r in streams))
                    by_port = {(r['round'], r['peer']): r for r in streams if r['peer'] != '0'}
                    self.assertEqual(len(by_port), sum(r['peer'] != '0' for r in streams))
                    slow = [by_port.get((r['round'], r['peer'])) for r in batches if r['name'] == name]
                    matched = [r for r in slow if r]
                    self.assertEqual((len(matched), sum(int(r['poll_ns']) > 10**7 for r in matched),
                                      sum(int(r['delays']) for r in matched)), expected)
                    self.assertTrue(all(0 <= int(r['borrow_ns']) for r in matched))

    def test_winsock_pair_checks_the_workload_and_both_rows_of_each_round(self):
        lines = log_path('socket-completion-queue-full', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        series = parse_tcp_pair(lines, 8)
        self.assertAlmostEqual(median(row['parallel_MiB_s'] for row in series['candidate']), 4644.00)
        self.assertAlmostEqual(2048e9 / sum(row['parallel_ns'] for row in series['reference']), 3021.76, places=2)
        for invalid in (lines[:-1], [*lines[:4], lines[5], lines[4], *lines[6:]],
                        [*lines[:3], 'driver SHA-256: missing', *lines[4:]],
                        [*lines[:4], lines[4].replace('parallel_first=1', 'parallel_first=0'), *lines[5:]]):
            with self.assertRaises(ValueError):
                parse_tcp_pair(invalid, 8)

    def check_transfer_records(self, records, streams, batches):
        size = streams + batches
        self.assertTrue(records and len(records) % (2 * size) == 0)
        for i, record in enumerate(records):
            row = dict(field.split('=', 1) for field in record.split())
            self.assertEqual(len(row), len(record.split()))
            turn, position = divmod(i // size, 2)
            self.assertEqual(int(row['round']), turn + 1)
            self.assertEqual(row['name'], ('reference', 'candidate')[(turn + position) % 2])
            if i % size < streams:
                self.assertEqual(int(row['stream']), i % size)
                for phase in ('up', 'dn', 'dx'):
                    gaps, wait, duration = (int(row[phase + '_' + suffix]) for suffix in ('gap', 'wait', 'ns'))
                    self.assertTrue(0 <= gaps <= 4096 and 5_000_000 * gaps <= wait <= duration)
                    self.assertGreater(duration, 0)
                    self.assertEqual(gaps == 0, wait == 0)
            else:
                self.assertEqual(int(row['batch']), i % size - streams)
                self.assertTrue(0 <= int(row['slow']) <= 8)
                self.assertGreater(int(row['ns']), 0)
                if not streams:
                    self.assertTrue(0 <= int(row['spread_ns']) < int(row['ns']))
                self.assertAlmostEqual(float(row['parallel_MiB_s']), 256e9 / int(row['ns']), delta=0.050000001)
        return len(records) // (2 * size)

    def test_windows_receive_window_screening_records(self):
        for label, files, pairs in [('initial', 9, 9), ('dynamic', 10, 20), ('bulk', 6, 12), ('steady', 6, 18),
                                    ('endpoints', 6, 24), ('sizing', 6, 30), ('sized', 7, 35), ('adaptive', 8, 40),
                                    ('duplex', 6, 36)]:
            if label in ('sizing', 'sized', 'adaptive', 'duplex'):
                streams, batches = 1, 3
            else:
                streams, batches = (0, 14) if label == 'steady' else (3, 10)
            lines = log_path('flow-' + label, date='2026-12-27').read_text(encoding='utf-8').splitlines()
            starts = [i for i, line in enumerate(lines) if line.startswith('file=')]
            self.assertEqual((starts[0], len(starts)), (0, files))
            count = 0
            for start, end in zip(starts, starts[1:] + [len(lines)], strict=True):
                group = lines[start + 1:end]
                # Each input file came from Windows PowerShell's UTF-8 writer.
                raw = ('\r\n'.join(group) + '\r\n').encode('utf-8-sig')
                self.assertEqual(sha256(raw).hexdigest(), lines[start].split('sha256=')[1].lower())
                self.assertEqual(group[1].split()[-1], group[2].split()[-1])
                self.assertNotEqual(group[1].split()[-1], group[3].split()[-1])
                count += self.check_transfer_records(group[4:], streams, batches)
            self.assertEqual(count, pairs)

    def test_duplex_read_limits_and_both_sides_ready(self):
        path = log_path('flow-duplex', date='2026-12-27')
        samples = log_path('flow-duplex-processes', date='2026-12-27')
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'd585486dc47eca9b00cb87c15cf974121883e53b78a6c5b4dd4befc437f0489a')
        self.assertEqual(sha256(samples.read_bytes()).hexdigest(),
                         '8f5865b6fc9cac512de950f9111fd6d6bc29837cc1523c4212fef4debde986e9')
        groups = path.read_text(encoding='utf-8').split('file=')[1:]
        observations = samples.read_text(encoding='utf-8-sig').splitlines()
        expected = [('3-4-0', 1758.01, 2063.89, 5, 0), ('2-4-0', 1526.96, 1934.08, 5, 4),
                    ('1-4-0', 1533.25, 1518.18, 3, 0), ('0-2-0', 1746.50, 1578.27, 2, 0),
                    ('0-4-1', 1344.11, 1241.63, 3, 4), ('3-4-1', 1142.37, 1290.66, 5, 4)]
        previous = None
        for group, sample, (mode, ref, test, wins, tools) in zip(groups, observations, expected, strict=True):
            lines = group.splitlines()
            self.assertTrue(lines[1].endswith(f'reference_mode=0-4-0 candidate_mode={mode}'))
            stamp, key, count, names = sample.split(',')
            self.assertEqual((key, int(count), len(names.split())), (mode, tools, tools))
            when = datetime.fromisoformat(stamp)
            self.assertTrue(when.tzinfo and (previous is None or when > previous))
            previous = when
            rows = [dict(kv.split('=', 1) for kv in line.split()) for line in lines[5:] if ' stream=0 ' in line]
            times = [[int(r['dx_ns']) for r in rows if r['name'] == name] for name in ('reference', 'candidate')]
            for group_times, rate in zip(times, (ref, test), strict=True):
                self.assertEqual(len(group_times), 6)
                self.assertAlmostEqual(6 * 512e9 / sum(group_times), rate, places=2)
            self.assertEqual(sum(b < a for a, b in zip(*times, strict=True)), wins)

    def test_duplex_scheduling_checks_both_launch_orders_and_all_downloads(self):
        cases = [
            ('1-4', '0dce9ed54e6983731de45bb341d6fcea4493bf3273143208b12bb9f99ca2acfb',
             (1422.36, 1481.16), (5959.19, 6387.87), (1, 3), (1, 3), 12),
            ('2-4', '5e9223ff7757affd86f5ba131aeef556af231013e77aec3d113dc1dfbb234c32',
             (1091.07, 856.31), (4299.70, 3925.42), (0, 1), (0, 2), 7),
            ('3-4', '061bdc8abef94264c245f0721644d3df02e082796b5b4b8e1f23f7f0df5a95f4',
             (820.26, 839.90), (3821.83, 3552.28), (3, 1), (3, 1), 9),
            ('0-8', '80c3787159477e83568cd91206732c06bc3140fffc655bad2ff17254f4e9c5fa',
             (932.67, 981.42), (4354.64, 4622.29), (1, 2), (2, 1), 10),
        ]
        for mode, digest, duplex, parallel, dx_wins, batch_wins, batches in cases:
            paths = [log_path('flow-turns-' + mode + suffix, date='2026-12-28')
                     for suffix in ('', '-starts', '-processes')]
            self.assertEqual(sha256(paths[0].read_bytes()).hexdigest(), digest)
            lines, starts, ends = [p.read_text(encoding='utf-8-sig').splitlines() for p in paths]
            self.assertTrue(lines[0].endswith('reference_mode=0-4 candidate_mode=' + mode))
            self.assertEqual(lines[1].split()[-1], lines[2].split()[-1])
            self.assertEqual(lines[1].split()[-1], 'A308013DF2613603F1D18C89E3F37BF83AF82794CF4614F23C633D1682C23BB8')
            self.assertEqual(lines[3].split()[-1], '8C0070F25F2B445051C5E8EFC5BD6C5D1120E425D7CFC1DF5C2421FB44B56330')
            self.assertEqual(self.check_transfer_records(lines[4:], 1, 3), 6)
            self.assertEqual(len(check_process_samples(lines[4::4], ends, starts)), 12)
            self.assertTrue(all({'cargo', 'rustc'} <= set(s.split(',')[-1].split()) for s in starts + ends))
            rows = [dict(field.split('=', 1) for field in line.split()) for line in lines[4:]]
            for key, size, rates, wins, group in [('dx_ns', 512, duplex, dx_wins, 1),
                                                   ('ns', 256, parallel, batch_wins, 3)]:
                times = [[int(r[key]) for r in rows if key in r and r['name'] == name]
                         for name in ('reference', 'candidate')]
                for samples, rate in zip(times, rates, strict=True):
                    self.assertAlmostEqual(6 * group * size * 1e9 / sum(samples), rate, places=2)
                if group == 3:
                    self.assertEqual(sum(a > b for a, b in zip(*times, strict=True)), batches)
                a, b = times
                won = [sum(a[i:i + group]) > sum(b[i:i + group]) for i in range(0, len(a), group)]
                self.assertEqual((sum(won[1::2]), sum(won[::2])), wins)

    def test_interrupted_screening_retains_the_completed_pairs(self):
        path = log_path('flow-sizing-interrupted', date='2026-12-27')
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         '7fe645326bdfd8c7617a20fbaf5a129556fbfa942e6d18176e787fdd39fabd92')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        self.assertTrue(lines[0].endswith('reference_mode=1536-131072-4 candidate_mode=1536-131072-4-512'))
        self.assertEqual(self.check_transfer_records(lines[4:], 1, 3), 4)

    def check_duplex_pair(self, label, modes, digests, observed, rates, wins, date='2026-12-27'):
        paths = [log_path('flow-' + label + suffix, date=date) for suffix in ('', '-starts', '-processes')]
        self.assertEqual(tuple(sha256(p.read_bytes()).hexdigest() for p in paths), digests)
        lines, starts, ends = [p.read_text(encoding='utf-8-sig').splitlines() for p in paths]
        reference, candidate = modes
        self.assertEqual(lines[0], 'mode=proxy-pair proxy_mask=255 driver_mask=65280 '
                         f'reference_mode={reference} candidate_mode={candidate}')
        self.assertEqual(lines[1].split()[-1], lines[2].split()[-1])
        self.assertNotEqual(lines[1].split()[-1], lines[3].split()[-1])
        rows = parse_tcp_pair(lines, 10)
        busy = check_process_samples(lines, ends, starts)
        self.assertEqual({(n, name) for n, name, _ in busy}, observed)
        for name, rate in zip(('reference', 'candidate'), rates, strict=True):
            self.assertAlmostEqual(5120e9 / sum(row['duplex_ns'] for row in rows[name]), rate, places=2)
        won = winning_rounds(rows['candidate'], rows['reference'], 'duplex_MiB_s')
        self.assertEqual((sum(won[1::2]), sum(won[::2])), wins)
        return rows

    def test_duplex_limits_keep_both_launch_orders_under_compiler_load(self):
        busy = {(turn, name) for turn in range(1, 11) for name in ('candidate', 'reference')}
        self.check_duplex_pair('duplex-full-3', ('0-4-0', '3-4-0'), (
            'b5357fae8faae9f9a56f2704254aab1e3a12f58a3998468dcc56db1bf99baacc',
            'eb3087d2ed3567dcbc5553b08fc17c7aa10a4a02bbabff27972eed536861c5b1',
            '6404440571437168a9955f3d8952109a2948c11e9bd8bae2c677fafcec108c1e',
        ), busy, (698.49, 774.70), (3, 4))
        self.check_duplex_pair('duplex-full-2', ('0-4-0', '2-4-0'), (
            '3b91ebe4ed94350e3dbff900f2ac683f3eef8757a3fc207ed4e402d316c57431',
            'f55be62fa54ef4b3cfb494a639b107afe0aa457702baab1423486b63c07276be',
            'dcce0b0359a3ab62ad26b08d01f18d266bdd5e2b261ec0d345cf8f517d7e189c',
        ), busy, (379.43, 436.48), (3, 3))

    def test_reversed_duplex_trials_keep_the_parallel_and_latency_regressions(self):
        busy = {(turn, name) for turn in range(1, 11) for name in ('candidate', 'reference')}
        cases = [
            ('2', ('a332c2c6cff09b9284075d915ba9ec41f4c3bc7cf3c9734a0ec6322441c3f0e4',
                   'a2785d5aef6f3d1b856c95b0501e26087dc97ba743ab6c996301250cc9cb078f',
                   'f41eecbbe3e0efddc74bd6e5a3ed2f4ee2645b29c5a79450173cc015ad3234b0'),
             (552.79, 595.52), (3135.65, 2777.38), (164.90, 153.85), (1_685_427_700, 1_344_279_600)),
            ('3', ('ff15fb2bcfaec80dcf07b7f1d32b2aaab7f7b1008c117463cb1176f0088876dc',
                   '0a96cd61a3cc8cff53129ed8bb2bc6d7bbf7b81077d941b56165500a3e113643',
                   '467d646ca566702df27dcd3ddb97adfdec2f707743995241eecc4f23f13ac9a2'),
             (461.42, 523.02), (2670.98, 3033.15), (142.95, 201.75), (1_603_760_200, 1_575_247_200)),
        ]
        for mode, digests, rates, parallel, p99, worst in cases:
            label = 'duplex-repeat-' + mode
            rows = self.check_duplex_pair(label, ('0-4-0', mode + '-4-0'), digests, busy, rates, (3, 3),
                                          date='2026-12-28')
            for i, name in enumerate(('reference', 'candidate')):
                self.assertAlmostEqual(2560e9 / sum(r['parallel_ns'] for r in rows[name]), parallel[i], places=2)
                self.assertAlmostEqual(median(r['rtt_p99_us'] for r in rows[name]), p99[i])
                self.assertEqual(max(r['duplex_ns'] for r in rows[name]), worst[i])
            def headers(run, day):
                return log_path(f'flow-duplex-{run}-{mode}', date=day).read_text(encoding='utf-8-sig').splitlines()[:4]
            self.assertEqual(headers('full', '2026-12-27'), headers('repeat', '2026-12-28'))

    def test_duplex_helper_was_exercised_but_lost_six_pairs(self):
        busy = {(turn, name) for turn in range(1, 11) for name in ('candidate', 'reference')}
        rows = self.check_duplex_pair('paired-full', ('0', '1'), (
            '256b59f20752960dc20c807170dc9371881d2dfdf92b318a47c82b5086e1d7ba',
            '3b068949d45ba321336260aa26ec3c04da00fc9e9236e745be81cc647881d558',
            '956eb34d24720af683ae352f3c211786d4bde900208077d715e4c64e82489f5a',
        ), busy, (515.00, 600.94), (3, 1))
        counters = log_path('flow-paired-full-counters', date='2026-12-27')
        self.assertEqual(sha256(counters.read_bytes()).hexdigest(),
                         'a768cfa85859fea7320764efa16df9b8ce9e91d012065d0390b404a6207dd816')
        counts = [int(s.removeprefix('Duplex bursts on helper: ')) for s in counters.read_text().splitlines()]
        self.assertEqual((len(counts), min(counts), sum(counts)), (10, 213, 2995))
        self.assertAlmostEqual(median(r['duplex_MiB_s'] for r in rows['candidate']), 602.45)

    def test_shared_duplex_buffer_preserves_the_slow_fifth_round(self):
        busy = {(turn, name) for turn in range(1, 11) for name in ('candidate', 'reference')}
        rows = self.check_duplex_pair('turns-full-1-4', ('0-4', '1-4'), (
            '3cfe70c28cdc88414b12e123ecf1f9c65df08f7101785017f7488fa03a5c0ca3',
            'e8c8d6c9a9e18263ad8a047a738ddf196acadabb19e90a1a8d36629a924e763c',
            'c38d213a2ff9e3cf453d33db5fa4b7c917e804a373a5c1337cfe3c98b546b2cf',
        ), busy, (691.66, 916.71), (4, 2), date='2026-12-28')
        fifth = rows['reference'][4]
        self.assertEqual(fifth['duplex_ns'], 2_105_908_000)
        self.assertEqual(fifth['parallel_ns'], 434_015_200)
        for phase in ('upload', 'download', 'duplex', 'parallel'):
            key = phase + '_ns'
            self.assertEqual(fifth[key], max(r[key] for r in rows['reference']))
        observed = set()
        for suffix in ('-starts', '-processes'):
            path = log_path('flow-turns-full-1-4' + suffix, date='2026-12-28')
            for line in path.read_text().splitlines():
                _, turn, proxy, _, tools = line.split(',')
                if 'qemu-system-x86_64' in tools.split():
                    observed.add((int(turn), proxy))
        self.assertEqual(len(observed), 14)
        keep = set(range(1, 11)) - {turn for turn, _ in observed}
        self.assertEqual(keep, {2, 9, 10})
        for i, name in enumerate(('reference', 'candidate')):
            self.assertAlmostEqual(median(r['duplex_MiB_s'] for r in rows[name]), (933.8, 916.35)[i])
            self.assertAlmostEqual(median(r['rtt_p99_us'] for r in rows[name]), (143.5, 134.75)[i])
            partial = [rows[name][turn - 1] for turn in keep]
            self.assertAlmostEqual(768e9 / sum(r['parallel_ns'] for r in partial), (4122.16, 3559.33)[i], places=2)

    def test_dual_notifications_improve_parallel_totals_with_higher_p99_and_cpu(self):
        label = 'both-full'
        busy = {(n, name) for n in range(1, 11) for name in ('reference', 'candidate')}
        rows = self.check_duplex_pair(label, ('0', '1'), (
            'd145e1ac42070ab59acab2530c9c40d1d30f4b61766461ad0d390cf698f11b8b',
            '3a1ae93e4ddd48345eb6a6428c5a57809805dc497631df7e1e975c57e9deb460',
            '43d80f4494eba2ea38757dd005d9e90c0d7e81d7f6bf58ff9441122c1c8dc10d',
        ), busy, (1166.65, 1245.00), (2, 2), date='2026-12-28')
        raw = log_path('flow-both-full-raw', date='2026-12-28')
        self.assertEqual(sha256(raw.read_bytes()).hexdigest(),
                         'e1fd319bb868dfe2ad7282d0378b9376cd73feeb55a15c12f3c1768c04c1d690')
        lines = raw.read_text(encoding='utf-8-sig').splitlines()
        self.assertEqual(len(lines), 44)
        header, trials, counters = lines[:4], lines[4::2], lines[5::2]
        main = log_path('flow-both-full', date='2026-12-28')
        self.assertEqual(header + trials, main.read_text().splitlines())
        totals = {'reference': [0, 0], 'candidate': [0, 0]}
        for trial, count in zip(trials, counters, strict=True):
            turn, name, seen, direct = count.split()
            self.assertEqual([turn, name], trial.split()[:2])
            totals[name.removeprefix('name=')][0] += int(seen.removeprefix('paired_events='))
            totals[name.removeprefix('name=')][1] += int(direct.removeprefix('direct_events='))
        self.assertEqual(totals, {'reference': [5033, 0], 'candidate': [5072, 5072]})
        for name, expected in [('reference', (580_880_300, 116.25, 824.80)),
                               ('candidate', (512_359_400, 132.90, 899.60))]:
            trials = rows[name]
            self.assertEqual((sum(row['parallel_ns'] for row in trials),
                              median(row['rtt_p99_us'] for row in trials),
                              median(row['cpu_ms_per_GiB'] for row in trials)), expected)

    def check_segment_buffers(self, label, digests, raw_digest, borrowed, allocated, rates, wins):
        busy = {(turn, name) for turn in range(1, 11) for name in ('candidate', 'reference')}
        rows = self.check_duplex_pair(label, ('0', '1'), digests, busy, rates['duplex'], wins['duplex'],
                                      date='2026-12-28')
        path = log_path('flow-' + label, date='2026-12-28')
        raw = path.with_name(path.stem + '-raw.txt')
        self.assertEqual(sha256(raw.read_bytes()).hexdigest(), raw_digest)
        lines = raw.read_text(encoding='utf-8-sig').splitlines()
        self.assertEqual(len(lines), 44)
        self.assertEqual(lines[:4] + lines[4::2], path.read_text(encoding='utf-8-sig').splitlines())
        self.assertEqual(lines[1].split()[-1], '4765CFB303E6B8FEE4729C92E0047B493C96F894D866582644FBFC5D61028BE8')
        self.assertEqual(lines[3].split()[-1], '2208A8EBA65A659524D1345ED60D7DC912DCF1B9467FAD16D12ADC6F6814093A')
        counts = {'reference': [], 'candidate': []}
        for record, stats in zip(lines[4::2], lines[5::2], strict=True):
            self.assertEqual(record.split()[:2], stats.split()[:2])
            name = stats.split()[1].split('=')[1]
            data = {k: int(v) for k, v in (field.split('=') for field in stats.split()[2:])}
            self.assertEqual(data['outstanding'], 0)
            self.assertLessEqual(2 * data['kept_full'] + data['kept_half'], 8)
            self.assertEqual(data['half'] > 0, name == 'candidate')
            for size in ('full', 'half'):
                self.assertTrue(0 <= data['kept_' + size] <= data['new_' + size] <= data[size])
            counts[name].append(data)
        for i, (name, series) in enumerate(counts.items()):
            totals = {k: sum(r[k] for r in series) for k in series[0]}
            self.assertEqual((totals['full'], totals['half']), borrowed[i])
            self.assertEqual((totals['new_full'], totals['new_half']), allocated[i])
            for key in ('upload', 'download', 'parallel'):
                duration = sum(r[key + '_ns'] for r in rows[name])
                self.assertAlmostEqual(2560e9 / duration, rates[key][i], places=2)
        for key, split in wins.items():
            won = winning_rounds(rows['candidate'], rows['reference'], key + '_MiB_s')
            self.assertEqual((sum(won[1::2]), sum(won[::2])), split)
        return rows

    def test_segment_buffers_keep_the_allocation_counts_and_slow_downloads(self):
        rows = self.check_segment_buffers('segments-full', (
            'e6f327973f30cac6a062f728e4e2967092f156d429dcae22d689dcc90c97fd9d',
            '553770a052fa73c0def119ab3f325fa5dd1e15391783d31a12c3621eafeb1880',
            'c49bdd5e0d552132ad837d2fd9c8a1eb75759111f4ad3b37cc56914dda419dc5',
        ), 'ecf16501e2cc7c182aa1e688a9d2627b0d80ce5d85b23842efeb388e1ba671c1',
            [(30706, 0), (20674, 10178)], [(92, 0), (41, 80)],
            dict(upload=(998.88, 1176.96), download=(1302.36, 1006.72),
                 duplex=(1156.71, 1158.84), parallel=(4242.57, 4699.33)),
            dict(upload=(3, 3), download=(2, 2), duplex=(2, 3), parallel=(4, 3)))
        for i, name in enumerate(('reference', 'candidate')):
            self.assertEqual(max(r['download_ns'] for r in rows[name]), (367095900, 570614000)[i])
            self.assertEqual(max(r['parallel_ns'] for r in rows[name]), (110016900, 68453800)[i])
            self.assertEqual(max(r['rtt_p99_us'] for r in rows[name]), (171.4, 149.4)[i])

    def test_segment_buffer_repeat_keeps_the_higher_cpu_and_tail_latency(self):
        rows = self.check_segment_buffers('segments-repeat', (
            'b02a6e884738cd8bb7d4db84eeb67f24ffeb4b7eed78ad7d9551fc5cf68dce82',
            '069739e04fd500f6220ae4fad4f9425637a43bf9cbc6c0d4fea001f1a0e24ef0',
            '7a57704b1363f70e54c1226ea5b993ca698811711c4b822140665ac53904d4ff',
        ), 'f869bea53d377e38ef2f4a2be6769302362f0a8d8c4c5fbae6daa44ee6828691',
            [(30620, 0), (20650, 10293)], [(80, 0), (37, 80)],
            dict(upload=(880.14, 782.23), download=(939.77, 741.73),
                 duplex=(905.77, 646.44), parallel=(4365.12, 4388.19)),
            dict(upload=(2, 2), download=(1, 2), duplex=(2, 0), parallel=(3, 2)))
        for i, name in enumerate(('reference', 'candidate')):
            self.assertEqual(max(r['parallel_ns'] for r in rows[name]), (78207100, 102788300)[i])
            self.assertEqual(max(r['rtt_p99_us'] for r in rows[name]), (160.8, 208.3)[i])
            self.assertAlmostEqual(median(r['cpu_ms_per_GiB'] for r in rows[name]), (894.0, 1031.2)[i])

    def test_full_transfer_pairs_after_read_size_screening(self):
        cases = [
            ('segment', 8, '1536-131072-4', '1536-130990-4', 4949.15, 4875.29,
             'e203d6120355ec824019e2dc43b24053c9751dd26afdd7bae47ea0846d7eec9e'),
            ('aligned', 10, '1536-131072-4', '1536-130944-4', 5593.66, 5265.20,
             '7febae59bcc75076879b5465828ec33ab17de2c51fa351bb314c6038ef50a7a4'),
            ('crowded', 10, '0-0-0', '0-1-0', 4997.69, 6892.15,
             'fdd897a11522c22516c78411b652501ee5054ec8d408ed87e4ed6a0154089f92'),
        ]
        for label, rounds, base, mode, reference, candidate, digest in cases:
            with self.subTest(label=label):
                path = log_path('flow-' + label, date='2026-12-27')
                self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)
                lines = path.read_text(encoding='utf-8-sig').splitlines()
                self.assertEqual(lines[0], 'mode=proxy-pair proxy_mask=255 driver_mask=65280 '
                                 f'reference_mode={base} candidate_mode={mode}')
                self.assertEqual(lines[1].split()[-1], lines[2].split()[-1])
                self.assertNotEqual(lines[1].split()[-1], lines[3].split()[-1])
                groups = parse_tcp_pair(lines, rounds)
                for name, aggregate in [('reference', reference), ('candidate', candidate)]:
                    duration = sum(row['parallel_ns'] for row in groups[name])
                    self.assertAlmostEqual(rounds * 256e9 / duration, aggregate, places=2)

    def test_proxy_read_and_write_time_by_tunnel(self):
        path = log_path('flow-costs', date='2026-12-27')
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'f9584547843911b5cb80e9ebec890fcfed37664a54236e6de47cf639ec41e303')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        self.assertEqual(lines[1].split()[-1], lines[2].split()[-1])
        self.assertEqual(lines[3].split()[-1], '5F4BA34096CF43B1E5F229E106483350A4122958B6248711EDA7C2EB8702F211')
        self.assertEqual(self.check_transfer_records([line for line in lines[4:] if 'proxy_stream=' not in line],
                                                     3, 10), 3)
        groups = {}
        for line in lines[4:]:
            if 'proxy_stream=' not in line:
                continue
            row = dict(field.split('=', 1) for field in line.split())
            group = groups.setdefault((int(row.pop('round')), row.pop('name')), set())
            data = {k: int(v) for k, v in row.items()}
            stream = data['proxy_stream']
            self.assertNotIn(stream, group)
            group.add(stream)
            # One verification byte per direction precedes the measured payloads.
            self.assertEqual(data['total'], 1 + (512 if stream < 6 else 32) * 1024**2)
            self.assertEqual(data['active_ns'], data['pump_ns'] + data['wait_read_ns'] + data['wait_write_ns'])
            self.assertTrue(all(v >= 0 for v in data.values()))
            self.assertLessEqual(data['max_read_ns'], data['input_ns'])
            self.assertLessEqual(data['max_send_ns'], data['output_ns'])
            self.assertLessEqual(max(data['full'], data['small']), data['reads'])
        self.assertEqual(set(groups), {(turn, name) for turn in range(1, 4) for name in ('reference', 'candidate')})
        for ids in groups.values():
            self.assertEqual(ids, set(range(6)) | set(range(7, 166, 2)))

    def test_receive_queue_reclamation_pairs(self):
        labels = {'reclaim': 'ad683bcd5382adb206d4e4ee3a351600d984e727e338443ee3f97c7196940f22',
                  'selected': 'd69f5f32d3532c7e7b5b755f4759ef0a1770700e497b0016249dbd6a8b3ecd84'}
        for label, digest in labels.items():
            path = log_path(f'flow-{label}-pairs', date='2026-12-27')
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)
            lines = path.read_text(encoding='utf-8-sig').splitlines()
            progress = log_path(f'flow-{label}-progress', date='2026-12-27').read_text(encoding='utf-8-sig')
            self.assertEqual(lines[1].split()[-1], 'F7449116E9D7E296B3949738301DD2A5FA5D5AF05555A5CD10B996CDC36107D2')
            self.assertEqual(lines[2], progress.splitlines()[2])
            self.assertEqual(lines[3].split()[-1], '5F4BA34096CF43B1E5F229E106483350A4122958B6248711EDA7C2EB8702F211')
            self.assertEqual(len({line.split()[-1] for line in lines[1:4]}), 3)
            self.assertEqual(self.check_transfer_records(lines[4:], 3, 10), 5)

    def test_tcp_progress_keeps_every_lane_and_stall(self):
        for label, pairs in [('burst', 3), ('reclaim', 4), ('selected', 4)]:
            path = log_path(f'flow-{label}-progress', date='2026-12-27')
            lines = path.read_text(encoding='utf-8-sig').splitlines()
            self.assertNotEqual(lines[1].split()[-1], lines[2].split()[-1])
            rows = [dict(field.split('=', 1) for field in line.split()) for line in lines[4:]]
            phases = [('up', 1), ('down', 1), ('duplex', 2)] + [(f'multi{i}', 8) for i in range(6)]
            pos = 0
            for i in range(2 * pairs):
                turn, order = divmod(i, 2)
                name = ('reference', 'candidate')[(turn + order) % 2]
                for phase, lanes in phases:
                    start = pos
                    for lane in range(lanes):
                        first = pos
                        while 'stall_us' in rows[pos]:
                            self.assertGreater(int(rows[pos]['stall_us']), 3500)
                            pos += 1
                        self.assertEqual(int(rows[pos]['bytes']), (32 if lanes == 8 else 256) * 2**20)
                        self.assertEqual(int(rows[pos]['stalls']), pos - first)
                        self.assertTrue(all(int(r['lane']) == lane for r in rows[first:pos + 1]))
                        pos += 1
                    if lanes == 8:
                        self.assertAlmostEqual(float(rows[pos]['parallel_MiB_s']),
                                               256e9 / int(rows[pos]['sampled_ns']), delta=0.050000001)
                        pos += 1
                    self.assertEqual({(int(r['round']), r['name'], r['test']) for r in rows[start:pos]},
                                     {(turn + 1, name, phase)})
            self.assertEqual(pos, len(rows))

    def test_reconnect_stages_cover_the_same_interval(self):
        phases = ('client_ns', 'hello_ns', 'request_ns', 'accept_ns', 'upstream_ns', 'reply_ns')
        trials = {'burst': 3, 'firstbyte-1536-4-96-8': 10, 'selected': 10,
                  **{f'admission-1536-4-{mode}-8': 3 for mode in (36, 40, 48)},
                  **{f'admission-1536-4-{mode}-8': 8 for mode in (4, 8, 16)}}
        for label, pairs in trials.items():
            path = log_path(f'flow-{label}-stages', date='2026-12-27')
            lines = path.read_text(encoding='utf-8-sig').splitlines()
            self.assertEqual(lines[3].split()[-1], 'A9579F1CE626C275783C7856254067F5FCA2F09F4F7F3AFD84158FF94DB63072')
            count = 0
            stalls = {}
            slow = {}
            for line in lines[4:]:
                if ' stall ' in line:
                    row = dict(field.split('=', 1) for field in line.replace(' stall ', ' ').split())
                    stages = ('reply', 'track', 'keepalive', 'setup', 'queue', 'ready', 'forward')
                    self.assertEqual(int(row['total']), sum(int(row[key]) for key in stages))
                    key = (row['name'], row['round'], int(row['seq']))
                    self.assertNotIn(key, stalls)
                    stalls[key] = int(row['track'])
                    continue
                row = dict(field.split('=', 1) for field in line.split())
                turn, order = divmod(count // 192, 2)
                self.assertEqual(int(row['round']), turn + 1)
                self.assertEqual(row['name'], ('reference', 'candidate')[(turn + order) % 2])
                self.assertEqual(int(row['sample']), count % 192)
                self.assertTrue(all(int(row[key]) >= 0 for key in phases))
                self.assertEqual(int(row['elapsed_ns']), sum(int(row[key]) for key in phases))
                if int(row['elapsed_ns']) > 5_000_000:
                    # The reset connection is followed by the timed reconnect.
                    slow[row['name'], row['round'], 2 * int(row['sample']) + 1] = int(row['upstream_ns'])
                count += 1
            self.assertEqual(count, pairs * 384)
            if label.startswith('firstbyte-'):
                self.assertEqual(len(slow), 195)
                for key, elapsed in slow.items():
                    self.assertLess(abs(stalls[key] - elapsed), 600_000)
            if label == 'selected':
                self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                                 '891199dea9a11f8b3b350d52cfac81edb30cb4c4ec0f737836d15a873afa0cc5')
                self.assertEqual(len(slow), 107)
                self.assertEqual({key[0] for key in slow}, {'reference'})

    def test_socket_notifications_and_stall_samples(self):
        lines = log_path('flow-ports', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        samples = parse_tcp_pair(lines, 6)
        self.assertAlmostEqual(1536e9 / sum(r['parallel_ns'] for r in samples['candidate']), 4553.35, places=2)
        for label, expected in [('observe', [(71, 19), (37, 15)]), ('measure-1048576-196608', [(91, 16), (11, 1)])]:
            lines = log_path('flow-' + label, date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
            rows = [dict(field.split('=', 1) for field in line.split()) for line in lines[4:]]
            for name, totals in zip(('reference', 'candidate'), expected, strict=True):
                summaries = [r for r in rows if r['name'] == name and 'stalls' in r]
                gaps = [r for r in rows if r['name'] == name and 'stall_us' in r]
                self.assertEqual(len(summaries), 52)
                self.assertEqual((len(gaps), sum(r['swnd'] == '0' for r in gaps)), totals)
                self.assertTrue(all(int(r['stall_us']) > 3500 for r in gaps))
                for row in summaries:
                    lane = [int(r['stall_us']) for r in gaps if r['lane'] == row['lane'] and r['test'] == row['test']]
                    self.assertEqual((len(lane), sum(lane)), (int(row['stalls']), int(row['blocked_us'])))

    def test_recovery_keeps_peer_failures_and_checks_successful_trials(self):
        lines = log_path('socket-tcp', date='2026-12-27').read_text(encoding='utf-8-sig').splitlines()
        lines = lines[:next(i for i, line in enumerate(lines) if line.startswith('round=6 '))]
        result = (' resets=32 recovered=32 half_closes=8 reply_bytes=16777216 reset_median_ns=50000'
                  ' reset_max_ns=90000 reconnect_median_ns=500000 reconnect_max_ns=800000')
        for i, line in enumerate(lines):
            if line.startswith('round='):
                lines[i] = ' '.join(line.split()[:2]) + result
        failure = next(i for i, line in enumerate(lines) if line.startswith('round=1 name=concord '))
        lines[failure] = 'round=1 name=concord failed=1 reason=short response bytes=2'
        series = parse_five_tcp(lines, 5, baseline=True, recovery=True)
        self.assertEqual(series['concord'][0], {'failure': 'short response bytes=2'})
        self.assertEqual(series['corduit'][0]['reconnect_max_ns'], 800000)
        for bad in (lines[:-1], [*lines[:-1], lines[-1].replace('recovered=32', 'recovered=31')],
                    [*lines[:-1], lines[-1].replace('reset_max_ns=90000', 'reset_max_ns=1')]):
            with self.assertRaises(ValueError):
                parse_five_tcp(bad, 5, baseline=True, recovery=True)

    def test_read_limit_confirmation_uses_the_full_tcp_workload(self):
        path = log_path('probe-read-32-confirm', date='2026-12-27')
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         '95541518ee644fd7b44fe64132861c86b64dc781e732d5b082d6dd0222221314')
        lines = path.read_text(encoding='utf-8-sig').splitlines()
        self.assertEqual(lines[1].split()[-1], lines[2].split()[-1])
        self.assertIn('candidate_mode=read-32768', lines[0])
        self.assertEqual(len(lines[4:]), 16)
        for i, line in enumerate(lines[4:]):
            row = dict(field.split('=', 1) for field in line.split())
            self.assertEqual(row.pop('name'), ('reference', 'candidate')[(i // 2 + i) % 2])
            self.assertEqual(int(row.pop('round')), i // 2 + 1)
            self.assertEqual(row['parallel_first'], '1')
            check_samples(row, 'tcp', i + 5)

    def test_solidtcp_pairs(self):
        early = log('solidtcp-2k', 'jsonl')
        final = log('solidtcp', 'jsonl')
        for lines in [early, final]:
            samples = compare_solidtcp.parse(lines, 8)
            self.assertEqual([len(rows) for rows in samples.values()], [8, 8])
        self.assertEqual(json.loads(early[0])['base'], json.loads(final[0])['base'])
        self.assertEqual(json.loads(final[0])['candidate'], driver('owned'))
        repeat = log('solidtcp-repeat', 'jsonl')
        self.assertEqual(json.loads(repeat[0]), json.loads(final[0]))
        self.assertEqual(len(compare_solidtcp.parse(repeat, 16)['candidate']), 16)
        for invalid in [final[:-1], final + final[-1:], [final[0], final[2], final[1], *final[3:]]]:
            with self.assertRaises(ValueError):
                compare_solidtcp.parse(invalid, 8)
        for field in ['connections', 'echo_bytes_per_direction', 'idle_private', 'delta_private', 'elapsed_ms']:
            row = json.loads(final[1])
            row[field] = '-1'
            with self.subTest(field=field), self.assertRaises(ValueError):
                compare_solidtcp.parse([final[0], json.dumps(row), *final[2:]], 8)

    def test_quic_datagram_allocations(self):
        lines = log('quic-datagrams')
        results = compare_quic_datagrams.parse(lines)
        self.assertEqual(len(results), 8)
        for case, pair in results.items():
            if case == 'encode-v5-1024':
                self.assertEqual(pair, [(4, 2103), (1, 1041)])
            elif case.endswith('-2400'):
                self.assertEqual(pair, [(5, 5088), (4, 4200)])
            else:
                self.assertEqual(pair, [(1, 1024), (0, 0)])
        for invalid in [lines[:-1], lines + lines[-1:], lines[:4] + lines[5:6] + lines[5:]]:
            with self.assertRaises(ValueError):
                compare_quic_datagrams.parse(invalid)
        for index, value in [(2, '0' * 64), (3, lines[12]), (4, 'dispatch-v4-1024 0 0 0'),
                             (4, 'dispatch-v4-1024 4096 0 1024'), (4, 'dispatch-v4-1024 4096 1 0')]:
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                compare_quic_datagrams.parse([*lines[:index], value, *lines[index + 1:]])

    def test_protected_datagram_allocations(self):
        lines = log('quic-protected')
        self.assertEqual(sha256(log_path('quic-protected').read_bytes()).hexdigest(),
                         '96c41522af73f3f6a18bf737d76a67f033d96b1bb73f46430f672e4f1751cff2')
        workload = compare_quic_datagrams.PROTECTED
        results = compare_quic_datagrams.parse(lines, workload)
        savings = {'implicit': 1024, 'short': 63, 'explicit': 1024, 'wide': 1024, 'full': 1168}
        for case, ((calls, size), (after_calls, after_size)) in results.items():
            with self.subTest(case=case):
                self.assertGreater(after_calls, 0)
                self.assertEqual(calls - after_calls, int(case in savings))
                self.assertEqual(size - after_size, savings.get(case, 0))
        for invalid in [log('quic-datagrams'), lines[:-1], [*lines[:4], lines[5], *lines[5:]],
                        [*lines[:3], lines[12], *lines[4:]]]:
            with self.assertRaises(ValueError):
                compare_quic_datagrams.parse(invalid, workload)
        with self.assertRaises(ValueError):
            compare_quic_datagrams.parse(lines)

    def test_hysteria_address_allocations(self):
        workload = compare_quic_datagrams.ADDRESSES
        lines = log('hysteria-addresses')
        self.assertEqual(sha256(log_path('hysteria-addresses').read_bytes()).hexdigest(),
                         '5c72986d003361088737fae78000139c563430baeb208b925d4bc638128184d5')
        results = compare_quic_datagrams.parse(lines, workload)
        for label, host, port in [('ipv4', '127.0.0.1', 53), ('ipv6', '2001:db8::1', 443),
                                  ('name', 'example.com', 443), ('long', 'a' * 255, 65535)]:
            address = f'[{host}]:{port}' if label == 'ipv6' else f'{host}:{port}'
            for protocol, header in [('h1', 14 + len(host)), ('h2', 8 + (1 if len(address) < 64 else 2) + len(address))]:
                with self.subTest(protocol=protocol, label=label):
                    before, after = results[f'{protocol}-{label}']
                    self.assertGreater(before[0], after[0])
                    self.assertGreater(before[1], after[1])
                    self.assertEqual(after, (1, header + 800))
        for invalid in [log('quic-protected'), lines[:-1], [*lines[:4], lines[5], *lines[5:]]]:
            with self.assertRaises(ValueError):
                compare_quic_datagrams.parse(invalid, workload)

    def test_quic_receive_pairs(self):
        lines = log('quic-receive')
        results = compare_quic_receive.parse(lines)
        self.assertEqual(len(results), 5)
        for capacity, pairs in results.values():
            self.assertEqual(len(pairs), 12)
            self.assertLessEqual(capacity[3], capacity[2])
        first, second = log('quic-tiny-1'), log('quic-tiny-2')
        self.assertEqual(first[0], second[0])
        self.assertEqual(first[0].split()[:3], lines[0].split()[:3])
        self.assertNotEqual(first[0].split()[3], lines[0].split()[3])
        self.assertNotEqual(first[1:], second[1:])
        for retest in (first, second):
            for case, (capacity, _) in compare_quic_receive.parse(retest).items():
                self.assertEqual(capacity, results[case][0])
        for invalid in [lines[:-1], lines + lines[-1:], [*lines[:3], lines[4], lines[3], *lines[5:]]]:
            with self.assertRaises(ValueError):
                compare_quic_receive.parse(invalid)
        for index, column in [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]:
            invalid = lines.copy()
            fields = invalid[index].split()
            fields[column] = '0'
            invalid[index] = ' '.join(fields)
            with self.subTest(index=index), self.assertRaises(ValueError):
                compare_quic_receive.parse(invalid)

    def test_solidtcp_recorder(self):
        lines = log('solidtcp', 'jsonl')[:5]
        binaries = {'base': Path('old.exe'), 'candidate': Path('new.exe')}
        digests = list(json.loads(lines[0]).values())
        output = [' '.join(f'{k}={v}' for k, v in json.loads(line).items() if k in compare_solidtcp.FIELDS)
                  for line in lines[1:]]
        with (
            patch('compare_solidtcp.digest', side_effect=digests * 2),
            patch('subprocess.check_output', side_effect=output) as run,
        ):
            self.assertEqual(compare_solidtcp.record(binaries, 2), lines)
            order = [binaries[k] for k in ('base', 'candidate', 'candidate', 'base')]
            self.assertEqual([call.args[0] for call in run.call_args_list], [[p, '--solidtcp'] for p in order])
        with (
            patch('compare_solidtcp.digest', side_effect=digests + digests[::-1]),
            patch('subprocess.check_output', side_effect=output),
            self.assertRaisesRegex(ValueError, 'changed'),
        ):
            compare_solidtcp.record(binaries, 2)
        for invalid in ['no measurements', output[0] + ' cpu_ms=1', output[0] + ' round=2']:
            with (
                patch('compare_solidtcp.digest', side_effect=digests),
                patch('subprocess.check_output', return_value=invalid),
                self.assertRaises(ValueError),
            ):
                compare_solidtcp.record(binaries, 1)

    def test_discarded_tcp_experiments(self):
        early = json.loads(log('solidtcp-2k', 'jsonl')[0])
        for name in ['tcp-window', 'tcp-burst']:
            hashes, *trials = [json.loads(line, object_pairs_hook=compare_solidtcp.unique)
                               for line in log(name, 'jsonl')]
            self.assertEqual(hashes['driver'], driver('network'))
            self.assertEqual(hashes['original'], early['base'])
            self.assertEqual(len(set(hashes.values())), 3)
            self.assertRegex(hashes['candidate'], r'^[0-9a-f]{64}$')
            if name == 'tcp-window':
                self.assertEqual(hashes['candidate'], early['candidate'])
            self.assertEqual(len(trials), 24)
            for i, trial in enumerate(trials):
                self.assertEqual(trial['round'], 1 + i // 2)
                self.assertEqual(trial['name'], ('original', 'candidate')[(i // 2 + i) % 2])
                check_samples(trial['row'], 'tcp', i + 2)

    def test_excludes_diagnostic_timing_from_formal_trials(self):
        for protocol, field in [('tcp', 'stream_0_ns'), ('route', 'p99_total_ns')]:
            lines = log('network')
            index = next(i for i, line in enumerate(lines) if line.startswith(f'protocol={protocol} '))
            lines[index] += f' {field}=1000'
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, 'diagnostic'):
                parse(lines, 8, require_routes=True)
        lines = log('network')
        lines[-1] += ' extra=1'
        with self.assertRaisesRegex(ValueError, 'unexpected measurement fields'):
            parse(lines, 8, require_routes=True)

    def test_three_way_udp(self):
        lines = log('grouped-udp')
        samples = parse(lines, 12, udp_baseline=True)['v0.1.1+3']['udp']
        # The prior server and the pinned peer must be the same binaries used
        # for the earlier scripted-policy comparison.
        earlier = log('policies')
        driver = next(line.split()[-1] for line in earlier if line.startswith('Corduit server and'))
        self.assertIn('Corduit baseline SHA-256: ' + driver, lines)
        self.assertIn(next(line for line in earlier if line.startswith('Concord v0.1.1+3 SHA-256:')), lines)
        orders = [tuple(row[0] for row in samples[i:i + 3]) for i in range(0, len(samples), 3)]
        self.assertEqual(len(set(orders)), 6)
        self.assertTrue(all(orders.count(order) == 2 for order in orders))
        for i in range(0, len(samples), 3):
            self.assertEqual({row[0] for row in samples[i:i + 3]}, {'corduit', 'baseline', 'concord'})

    def test_rejects_inconsistent_udp_records(self):
        lines = log('grouped-udp')
        first = next(i for i, line in enumerate(lines) if line.startswith('protocol='))
        driver = next(line.split()[-1] for line in lines if line.startswith('Corduit server and'))
        previous = next(i for i, line in enumerate(lines) if line.startswith('Corduit baseline SHA-256:'))
        for case in [lines[:-1], lines + [lines[-1]], lines[:previous] + lines[previous + 1:],
                     lines[:previous] + ['Corduit baseline SHA-256: ' + driver] + lines[previous + 1:],
                     lines[:first] + [lines[first + 1], lines[first]] + lines[first + 2:]]:
            with self.assertRaises(ValueError):
                parse(case, 12, udp_baseline=True)
        for src, dst in [('replies=8192', 'replies=8191'), ('round=1 ', 'round=2 '),
                         ('batch_p95_us=', 'batch_p95_us=9999999'), ('cpu_ms=', 'cpu_ms=-'),
                         ('loaded_private=', 'missing='), ('warm_rss=', 'warm_rss=-'),
                         ('name=baseline', 'name=baseline name=baseline')]:
            case = lines.copy()
            case[first] = case[first].replace(src, dst)
            with self.subTest(field=src), self.assertRaises(ValueError):
                parse(case, 12, udp_baseline=True)

    def test_rejects_invalid_samples_and_reused_peers(self):
        lines = log('policies')
        for field, invalid in [('delta_private', '0'), ('delta_bytes', '0'), ('cpu_ms_per_GiB', '1'),
                               ('requests_s', '0'), ('parallel_MiB_s', 'nan'), ('connect_p99_us', 'inf')]:
            case = lines.copy()
            index = next(i for i, line in enumerate(case) if f' {field}=' in line)
            value = next(part for part in case[index].split() if part.startswith(field + '='))
            case[index] = case[index].replace(value, f'{field}={invalid}')
            with self.subTest(field=field), self.assertRaises(ValueError):
                parse(case, 8, require_routes=True)
        first, second = [i for i, line in enumerate(lines) if line.startswith('Concord v')]
        lines[second] = lines[second].rsplit(' ', 1)[0] + ' ' + lines[first].split()[-1]
        with self.assertRaises(ValueError):
            parse(lines, 8, require_routes=True)


if __name__ == '__main__':
    unittest.main()
