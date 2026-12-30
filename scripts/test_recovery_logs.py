"""Verify relay, interoperability, application and performance results against the recorded trials."""

from datetime import datetime
from hashlib import sha256
import json
import re
from statistics import median
import unittest

import check_android_runtime as android
from benchmark_records import RECOVERY_PATH, historical_root
from check_derper import DERP_TESTS, checked_tests
from check_tunnel_peers import RELEASES
from summarize_relay import TCP_MIB, check_process_samples, check_shutdown_samples, parse_tcp_pair


RECORDS = historical_root() / RECOVERY_PATH


def trials(text):
    return [json.loads(line) for line in text.splitlines() if line.startswith('{')]


def sections(text):
    parts = re.split(r'^\[([\w-]+)\]\n', text, flags=re.MULTILINE)
    names = parts[1::2]
    if len(set(names)) != len(names):
        raise ValueError('duplicate log section')
    return dict(zip(names, parts[2::2], strict=True))


class RecoveryLogs(unittest.TestCase):
    def check_suites(self, rows, counts):
        results = [row for row in rows if row.startswith('test result:')]
        totals = [0, 0, 0]
        for row in results:
            found = re.match(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;', row)
            self.assertIsNotNone(found, row)
            for i, n in enumerate(found.groups()):
                totals[i] += int(n)
        self.assertEqual((len(results), *totals), counts)
        self.assertEqual([row for row in rows if row.startswith('suites=')],
                         ['suites=%d passed=%d failed=%d ignored=%d' % counts])

    def check_workspace(self, sections_by_name, prefix, expected):
        for feature, counts in zip(('default', 'all'), expected, strict=True):
            rows = sections_by_name[prefix + feature].strip().splitlines()
            self.assertEqual('--all-features' in rows[0], feature == 'all')
            self.assertRegex(rows[1], r'^[0-9a-f]{64}  \S+\.log$')
            self.assertEqual(len(rows), counts[0] + 3)
            self.check_suites(rows[2:], counts)

    def test_arcadia_dll_routes_tsubasa_and_protocol_directory(self):
        for batch in ('hot15', 'hot24'):
            with self.subTest(batch=batch):
                self.check_arcadia_bridge(batch)

    def check_arcadia_bridge(self, batch):
        record = (RECORDS / f'windows-{batch}-arcadia.txt').read_text(encoding='utf8')
        blocks = sections(record)
        libraries = set()
        for feature, suites in [('default', 14), ('all', 15)]:
            block = blocks[feature]
            dll, = re.findall(r'^([0-9a-f]{64})  rust_lib_arcadiaplus\.dll$', block, re.M)
            libraries.add(dll)
            self.check_suites(block.splitlines(), (suites, 65, 0, 5))
            self.assertIn(f'{batch}-arcadia-{feature}-clippy.log\nFinished ', block)
            self.assertIn('Tsubasa starts a relay only with a distinct peer in a configured family', block)
            self.assertIn('native validation of SRS and versioned relay profiles', block)
            self.assertEqual(trials(block), [
                {'request': 'ss', 'routes': ['front/ss-local', 'ss-in/DIRECT']},
                {'request': 'snell', 'routes': ['front/snell-local', 'snell-in/DIRECT']},
                {'request': 'local', 'routes': ['front/DIRECT']},
            ])
            self.assertEqual(re.findall(r'\+(\d+): All tests passed!', block), ['57', '1'])
        self.assertEqual(len(libraries), 2)
        app = blocks['application']
        self.assertIn('corduit 0.5.2: ../../Corduit/Cargo.toml', app)
        self.assertIn('courierust 1.1.4: one checksummed crates.io package', app)
        self.assertIn('No issues found!', app)
        self.assertIn('+768 ~14: All tests passed!', app)
        sizes = ['360.0 / 1.5', '412.0 / 1.0', '960.0 / 1.0']
        if batch == 'hot24':
            self.assertRegex(app, r'hot24-layout\.log\n\d+:\d+ \+8: All tests passed!')
            sizes.append('320.0 / 2.0')
        self.assertCountEqual(re.findall(r'complete alphabetical groups for (.+)$', app, re.M), [
            f'{version} at {size}' for version in ['0.5.1', '0.5.2']
            for size in sizes
        ])

    def test_windows_workspace_docs_and_cross_compilation(self):
        record = (RECORDS / 'windows-hot15-workspace.txt').read_text(encoding='ascii')
        self.assertEqual(record.count('\nexit=0\n'), 7)
        blocks = sections(record)
        self.check_workspace(blocks, 'workspace-', [(25, 2451, 0, 171), (25, 2597, 0, 193)])
        self.assertEqual(re.findall(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored;', blocks['docs']),
                         ['1', '5', '5'])
        self.assertEqual(blocks['docs'].count('\ncargo doc '), 4)
        commands = blocks['cross'].strip().splitlines()
        self.assertEqual(len(commands), 13 * 3)
        for command, stamp, finish in zip(commands[::3], commands[1::3], commands[2::3], strict=True):
            self.assertIn('check --locked', command)
            self.assertRegex(stamp, r'^[0-9a-f]{64}  \S+\.log$')
            self.assertTrue(finish.startswith('Finished `dev` profile'))
        self.assertCountEqual(re.findall(r'--target (\S+)', blocks['cross']), [
            'aarch64-apple-darwin', 'x86_64-apple-darwin', 'aarch64-apple-ios', 'aarch64-apple-ios-sim',
            'aarch64-unknown-linux-ohos', 'aarch64-linux-android', 'aarch64-linux-android',
            'armv7-linux-androideabi', 'x86_64-linux-android',
        ])
        self.assertEqual(blocks['cross'].count('cargo +1.95.0 check'), 3)

    def test_windows_failover_timeouts_and_all_repeats_are_recorded(self):
        record = (RECORDS / 'windows-hot18-initial.txt').read_text(encoding='ascii')
        self.assertIn('Winsock error 10060', record)
        blocks = sections(record)
        first = 'exhausted_children_return_the_unread_stream_to_the_parent_once'
        second = 'fallback_to_explicit_direct_preserves_runtime_resolution_and_untracked_accounting'
        for name, failed, active in [
            ('pin-default', [first, second], 2349), ('pin-all', [second], 2495),
            ('lib-repeat-1', [first], 2349), ('lib-repeat-2', [], 2349), ('lib-repeat-3', [], 2349),
        ]:
            block = blocks[name]
            self.assertIn('test_threads=8' if name == 'lib-repeat-3' else 'test_threads=3', block)
            self.assertEqual(re.findall(r'^engine::outbound::group::failover_tests::(\w+)$', block, re.M), failed)
            status = 'FAILED' if failed else 'ok'
            self.assertIn(f'test result: {status}. {active - len(failed)} passed; {len(failed)} failed;', block)
        self.assertIn('pair runs=50 passed_per_run=2 ignored_per_run=0', blocks['pair-focus'])
        self.assertIn('group runs=8 passed_per_run=26 ignored_per_run=0', blocks['pair-focus'])
        self.assertIn('three runs=10 passed_per_run=4 ignored_per_run=0', blocks['focus-three'])
        self.assertIn('group runs=8 passed_per_run=105 ignored_per_run=1', blocks['focus-group'])

    def test_portable_swift_runs_and_rust_compile_matrix(self):
        text = (RECORDS / 'windows-hot21-portable.txt').read_text(encoding='ascii')
        blocks = sections(text)
        self.assertEqual(len(blocks), 36)
        self.assertIn('Target: x86_64-unknown-windows-msvc', blocks['swift'])
        for name, block in blocks.items():
            self.assertRegex(block, rf'(?m)^[a-f0-9]{{64}}  hot21-portable-{re.escape(name)}\.log$')
            self.assertEqual(block.strip().splitlines()[-1], 'exit=0')
        for name in ('packet_input', 'app_scope'):
            executable = f'hot21-{name}.exe'
            self.assertIn(f'tests/apple_{name}.swift -o {executable}\n', blocks[name])
            self.assertEqual(blocks[name + '-run'].splitlines()[0], executable)
        compiled = {k: v.splitlines()[0] for k, v in blocks.items() if v.startswith('cargo check --locked ')}
        self.assertEqual(len(compiled), 30)
        self.assertEqual(text.count('Finished `dev` profile'), len(compiled))
        for target in ('i686-linux-android', 'aarch64-linux-android', 'armv7-linux-androideabi', 'x86_64-linux-android'):
            self.assertIn('--workspace --all-targets --all-features --target ' + target, compiled.pop(target))
        for key in ('soft', 'arm', 'arm-aes', 'x64', 'reality', 'tunnels', 'm0'):
            self.assertIn('--no-default-features', compiled.pop(key))
        self.assertIn('--target thumbv6m-none-eabi', blocks['m0'])
        self.assertIn('aarch64-unknown-none-softfloat', blocks['soft'])
        self.assertEqual(len(compiled), 19)
        for feature, command in compiled.items():
            self.assertTrue(command.endswith(f' --no-default-features --features {feature} --lib'))

    def test_windows_duplicate_requires_a_connected_original_before_half_close(self):
        text = (RECORDS / 'windows-hot22-shutdown.txt').read_text(encoding='ascii')
        self.assertIn('with [113, 117, 101, 114, 121] and (5, 0, 0, 0), os error 10060', text)
        self.assertEqual(text.count('989 passed; 0 failed; 70 ignored;'), 7)
        self.assertEqual(text.count('988 passed; 1 failed; 70 ignored;'), 1)
        blocks = sections(text)
        self.assertEqual(list(blocks), ['old', 'confirmed'])
        for name, attempts, failures in [('old', [12, 14, 5], 4), ('confirmed', [256] * 3, 0)]:
            block = blocks[name]
            self.assertRegex(block, rf'^[a-f0-9]{{64}}  fin-socket2-{name}\.log\n')
            for order, count in zip(['before', 'race', 'drained'], attempts, strict=True):
                self.assertIn(f'{order} cloned=true nonblock=true n={count} failed={failures} ', block)
                details = re.findall(rf'^{order} attempt=(\d+) shutdown=10057 retries=(\d+) '
                                     r'retry_ms=([\d.]+) read=10060$', block, re.M)
                self.assertEqual(len(details), failures)
                self.assertEqual(len({int(i) for i, _, _ in details}), failures)
                for i, retries, ms in details:
                    self.assertTrue(1 <= int(i) <= count and int(retries) > 0 and float(ms) >= 80)
            self.assertEqual(block.count('shutdown='), failures * 3)

    def test_refusal_and_half_close_use_the_same_socket_source_as_the_apple_checks(self):
        apple = (RECORDS / 'windows-hot26-darwin.txt').read_text(encoding='ascii')
        digest, = re.findall(r'^([0-9a-f]{64})  socket\.rs$', apple, re.M)
        self.assertIn('No macOS binaries ran.', apple)
        blocks = sections(apple)
        for arch in ('aarch64', 'x86_64'):
            target = arch + '-apple-darwin'
            self.assertIn('--lib --tests --all-features --target ' + target, blocks[target])
            self.assertIn('Finished `dev` profile', blocks[target])
        self.assertEqual(blocks['docs'].count('\ncargo doc '), 4)
        self.assertEqual(re.findall(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored;', blocks['docs']),
                         ['1', '5', '5'])
        self.assertEqual(blocks['docs'].count('TunPacketProcessor (line 38) ... ok'), 2)
        fin = (RECORDS / 'windows-hot24-fin.txt').read_text(encoding='ascii')
        self.check_fin(fin, 'hot24', ['stable-all'], digest)
        outages = (RECORDS / 'windows-hot24-outages.txt').read_text(encoding='ascii')
        self.assertIn(sections(fin)['stable-all'].splitlines()[0], outages)

    def test_pinned_darwin_checks_cover_both_workspace_feature_sets(self):
        record = (RECORDS / 'windows-hot27-darwin.txt').read_text(encoding='ascii')
        previous = (RECORDS / 'windows-hot26-darwin.txt').read_text(encoding='ascii')
        digest, = re.findall(r'^([0-9a-f]{64})  socket\.rs$', previous, re.M)
        self.assertIn(digest + '  src/common/socket.rs', record)
        self.assertIn('No macOS binaries ran.', record)
        self.assertIn('rustc 1.97.0 ', record)
        self.assertIn('RUSTFLAGS="-D warnings"', record)
        blocks = sections(record)
        for arch in ('aarch64', 'x86_64'):
            target = arch + '-apple-darwin'
            for variant, extra in [('default', ''), ('all', ' --all-features')]:
                name = f'{target}-{variant}'
                cmd, stamp, status, exit_code = blocks.pop(name).strip().splitlines()
                self.assertEqual(cmd, f'cargo check --locked --workspace --all-targets{extra} '
                                      f'--target {target} --message-format short')
                self.assertRegex(stamp, rf'^[0-9a-f]{{64}}  hot27-pin-{name}\.log$')
                self.assertTrue(status.startswith('Finished `dev` profile'))
                self.assertEqual(exit_code, 'exit=0')
        self.assertFalse(blocks)

    def check_fin(self, record, batch, programs, digest):
        self.assertIn(digest + '  src/common/socket.rs', record)
        self.assertIn('32 ordinary and 32 cancellable connections per run', record)
        self.assertEqual(re.findall(r'^\w+::.*::(\w+)$', record, re.M), [
            'freshly_duplicated_dial_delivers_fin_before_accept_and_keeps_the_read_half',
            'racing_refills_after_asynchronous_refusals_and_reports_the_socket_error',
            'exhausted_children_return_the_unread_stream_to_the_parent_once',
            'fallback_to_explicit_direct_preserves_runtime_resolution_and_untracked_accounting',
        ])
        blocks = sections(record)
        self.assertEqual(list(blocks), programs)
        for name, block in blocks.items():
            program, log, elapsed, totals = block.strip().splitlines()
            self.assertRegex(program, r'^[a-f0-9]{64}  \S+\.exe$')
            self.assertRegex(log, rf'^[a-f0-9]{{64}}  {batch}-fin-{name}\.log$')
            times = json.loads(elapsed.removeprefix('elapsed_ms='))
            self.assertEqual(len(times), 8)
            self.assertTrue(all(0 < ms < 55000 for ms in times))
            self.assertEqual(totals, 'runs=8 passed=32 failed=0 ignored=0')

    def test_windows_pinned_and_minimum_toolchains_after_the_half_close_fix(self):
        record = (RECORDS / 'windows-hot23-workspace.txt').read_text(encoding='ascii')
        fin = (RECORDS / 'windows-hot23-fin.txt').read_text(encoding='ascii')
        apple = (RECORDS / 'windows-hot27-darwin.txt').read_text(encoding='ascii')
        digest, = re.findall(r'^([0-9a-f]{64})  src/common/socket\.rs$', apple, re.M)
        self.check_fin(fin, 'hot23', ['pinned-default', 'pinned-all', 'msrv-all'], digest)
        for block in sections(fin).values():
            self.assertIn(block.splitlines()[0], record)
        self.assertEqual(re.findall(r'^[0-9a-f]{64}  src/.+\.rs$', record, re.M),
                         re.findall(r'^[0-9a-f]{64}  src/.+\.rs$', fin, re.M))
        self.assertIn('rustc 1.97.0 ', record)
        self.assertIn('RUST_TEST_THREADS=3', record)
        blocks = sections(record)
        self.check_workspace(blocks, '', [(25, 2452, 0, 171), (25, 2598, 0, 193)])
        for key, counts in [('msrv', (25, 2598, 0, 193)), ('std', (25, 2120, 0, 71)),
                            ('layers', (1, 8, 0, 0)), ('derp-map', (1, 1, 0, 0)), ('reality', (1, 204, 0, 0))]:
            self.check_suites(blocks[key].splitlines(), counts)
        self.assertIn('cargo +1.95.0 test --locked --workspace --all-features', blocks['msrv'])
        self.assertIn('--no-default-features --features tailscale-core --test derp_map', blocks['derp-map'])
        self.assertIn('--no-default-features --features reality-core', blocks['reality'])
        for key in ('std', 'std-check'):
            self.assertIn('--no-default-features --features std', blocks[key])
        for key in ('check', 'std-check', 'clippy', 'profile-policy', 'traffic-panel', 'response-filter'):
            self.assertIn('Finished `dev` profile', blocks[key])
            if key not in ('check', 'std-check'):
                self.assertIn('--all-targets', blocks[key])
                self.assertIn('-- -D warnings', blocks[key])

    def test_windows_full_library_repeats_use_the_same_programs_as_the_fin_tests(self):
        record = (RECORDS / 'windows-hot28-repeat.txt').read_text(encoding='ascii')
        fin = (RECORDS / 'windows-hot23-fin.txt').read_text(encoding='ascii')
        source, = re.findall(r'^[0-9a-f]{64}  src/common/socket\.rs$', fin, re.M)
        self.assertIn(source, record)
        runs = sections(record)
        self.assertEqual(list(runs), ['default', 'all'])
        for build, passed, ignored in [('default', 2350, 130), ('all', 2496, 152)]:
            program, *rows = runs[build].strip().splitlines()
            self.assertEqual(program, sections(fin)['pinned-' + build].splitlines()[0])
            self.assertEqual(len(rows), 6)
            for threads, count, stamp, result in zip((3, 4), rows[::3], rows[1::3], rows[2::3], strict=True):
                self.assertEqual(count, f'test_threads={threads}')
                self.assertRegex(stamp, rf'^[a-f0-9]{{64}}  hot28-pin-{build}-threads-{threads}\.log$')
                self.assertTrue(result.startswith(f'test result: ok. {passed} passed; 0 failed; {ignored} ignored; '
                                                 '0 measured; 0 filtered out; finished in '))

    def test_linux_disk_failure_has_no_test_results(self):
        record = (RECORDS / 'linux-hot17-initial.txt').read_text(encoding='ascii')
        blocks = sections(record)
        self.assertIn('git: command not found', blocks['repo'])
        self.assertIn('Finished `dev` profile', blocks['all-targets'])
        self.assertIn('ld terminated with signal 7', blocks['default'])
        self.assertIn('No space left on device', blocks['all'])
        self.assertNotIn('test result:', record)

    def test_ubuntu_startup_failure_is_separate_from_the_build(self):
        record = (RECORDS / 'linux-hot20-boot.txt').read_text(encoding='ascii')
        self.assertIn(sha256(b'').hexdigest() + '  guest-serial-hot20.log', record)
        self.assertIn('guest stopped, disk timestamp unchanged', record)
        self.assertIn('RuntimeError: Pinned guest SSH not ready', record)
        self.assertNotIn('test result:', record)

    def test_ubuntu_workspace_and_abi_after_moving_target_to_a_separate_disk(self):
        record = (RECORDS / 'linux-hot25-workspace.txt').read_text(encoding='ascii')
        apple = (RECORDS / 'windows-hot26-darwin.txt').read_text(encoding='ascii')
        digest, = re.findall(r'^([a-f0-9]{64})  socket\.rs$', apple, re.M)
        self.assertIn(f'{digest}  socket.rs', record)
        self.assertIn('rustc 1.97.0 ', record)
        self.assertIn('719 source, test and root build files', record)
        self.assertRegex(record, r'(?m)^/dev/vdb +12G .*?/target$')
        self.assertIn('2.5 GiB swap file', record)
        for name in ('bios', 'serial'):
            self.assertRegex(record, rf'(?m)^[a-f0-9]{{64}}  guest-{name}-hot25\.log$')
        blocks = sections(record)
        self.assertEqual(list(blocks), ['repo', 'all-targets', 'default', 'all', 'ffi', 'clippy'])
        self.assertIn('Checked 25 documents and staged 23 wiki pages', blocks['repo'])
        self.assertRegex(blocks['repo'], r'Ran 189 tests in [\d.]+s\nOK\n')
        self.assertIn('5 lockfiles and 304 package entries', blocks['repo'])
        self.check_workspace(blocks, '', [(25, 2422, 0, 177), (25, 2568, 0, 199)])
        for key in ('all-targets', 'clippy'):
            self.assertIn('--locked --workspace --all-targets --all-features', blocks[key])
            self.assertIn('Finished `dev` profile', blocks[key])
        self.assertIn('-- -D warnings', blocks['clippy'])
        self.assertIn('C11 and C++17 ABI contracts passed', blocks['ffi'])
        self.assertRegex(blocks['ffi'], r'(?m)^[0-9a-f]{64}  target/debug/libcorduit\.so$')

    def test_harmonyos_unsigned_package_and_host_tests(self):
        record = (RECORDS / 'ohos-hot15-arm64.txt').read_text(encoding='ascii')
        report, package = record.split('\n\n')
        self.assertIn('No device deployment or VPN session on HarmonyOS.', report)
        self.assertEqual(re.findall(r'^[a-f0-9]{64}  hot15-(.+)\.log$', report, re.M), [
            'ohos-lib', 'hap-prepare', 'hap-pub', 'hap-analyze', 'hap-tests', 'hap-assemble',
            'hap-verify_ohos_hap', 'hap-check_profile_assets',
        ])
        self.assertIn('No issues found!', report)
        self.assertIn('+189 ~1: All tests passed!', report)
        self.assertIn('ARM64, 339 Flutter assets', report)
        self.assertIn('Document channel, speed commands, VPN archive and Rust bridge checks passed.', report)
        self.assertIn('contains the reviewed QuickJS WASM guest and its license', report)
        self.assertEqual(re.findall(r'^[a-f0-9]{64}  (.+)\nbytes=(\d+)$', package, re.M), [
            ('entry-default-unsigned.hap', '160004937'),
            ('libs/arm64-v8a/librust_lib_arcadiaplus.so', '23667136'),
            ('libs/arm64-v8a/libarcadia_core.so', '46204728'),
        ])
        bridge = (RECORDS / 'ohos-hot15-bridge.txt').read_text(encoding='ascii')
        self.assertIn(package.splitlines()[0], bridge)
        self.assertIn('assets=339 staged_bytes=23667376 packaged_bytes=23667136 rodata_bytes=1225084', bridge)
        staged, packed, changed = re.findall(r'^\w+_stripped=([a-f0-9]{64})$', bridge, re.M)
        self.assertEqual(staged, packed)
        self.assertIn(packed + '  libs/arm64-v8a/librust_lib_arcadiaplus.so', package)
        self.assertNotEqual(changed, packed)
        self.assertIn('One-byte change in .rodata at file offset 2580120 rejected.', bridge)

    def check_digest(self, digest, lines, platform):
        # The archive uses LF. Reconstruct the original stdout before hashing.
        newline = '\r\n' if platform == 'windows' else '\n'
        self.assertEqual(sha256((newline.join(lines) + newline).encode('ascii')).hexdigest(), digest)

    def check_cuts(self, text, count):
        rows = trials(text)
        self.assertEqual(len(rows), 5 * count)
        for start in range(0, len(rows), 5):
            path = rows[start:start + 5:2]
            self.assertEqual([r['connected'] for r in path], [{'1': 1, '2': 1}, {'2': 1}, {'1': 2}])
            self.assertEqual([r['selected'] for r in path], [1, 2, 1])
            self.assertTrue(all(r['udp_echoes'] == 2 and r['drops'] >= 0 for r in path))
            cuts = rows[start + 1:start + 4:2]
            self.assertEqual([(r['stopped'], r['host']) for r in cuts], [(1, '100.64.7.2'), (2, 'fd01:7::2')])
            for row in cuts:
                self.assertEqual(row['tcp_bytes_each'], 524319)
                self.assertTrue(0 < row['tcp_finish_ms'] <= 25000)
                for field in ('udp_sent', 'udp_delivered', 'udp_echoed'):
                    self.assertEqual(row[field], [8, 8])

    def test_linux_failures_are_separate_from_the_twelve_complete_trials(self):
        text = (RECORDS / 'linux-derp-history.txt').read_text(encoding='ascii')
        early, partial, complete = re.split(r'  linux-052-hot(?:5|8)-build\.log\n', text)
        self.assertEqual(trials(early)[-1]['udp_echoed'], [8, 7])
        self.assertIn('banner exchange:', early)
        self.assertEqual(partial.count('RuntimeError: lost an in-flight'), 3)
        self.assertEqual(partial.count('RuntimeError: wrong return path'), 1)
        cuts = [r for r in trials(partial) if 'stopped' in r]
        self.assertEqual(len(cuts), 13)
        self.assertEqual([sum(sum(r[key]) for r in cuts) for key in ('udp_sent', 'udp_delivered', 'udp_echoed')],
                         [208, 188, 188])
        self.assertNotIn('RuntimeError:', complete)
        self.check_cuts(complete, 12)
        self.assertEqual([r['drops'] for r in trials(complete) if r.get('connected') == {'1': 2}],
                         [0, 5, 1, 2, 1, 3, 1, 1, 2, 10, 0, 6])

    def test_outages_match_the_network_suite_and_preserve_link_drops(self):
        for platform, count in [('windows', 8), ('linux', 12)]:
            logs = sorted(RECORDS.glob(f'{platform}-*-outages.txt'))
            self.assertIn(RECORDS / f'{platform}-hot11-outages.txt', logs)
            self.assertIn(RECORDS / f'{platform}-hot15-outages.txt', logs)
            if platform == 'windows':
                self.assertIn(RECORDS / 'windows-hot14-outages.txt', logs)
                self.assertIn(RECORDS / 'windows-hot24-outages.txt', logs)
            for log in logs:
                with self.subTest(log=log.name):
                    text = log.read_text(encoding='ascii')
                    self.check_cuts(text, count)
                    header, *runs = text.rstrip().rsplit('\n\n', count)
                    binaries = header.rsplit('\n\n', 1)[-1].splitlines()
                    self.assertEqual(len(binaries), 2)
                    for run in runs:
                        source, *rows = run.splitlines()
                        self.assertEqual(len(rows), 5)
                        self.check_digest(source.split()[0], [*binaries, *rows], platform)
                    self.assertEqual([int(i) for i in re.findall(r'-cut-(\d+)\.log$', text, re.M)],
                                     list(range(1, count + 1)))
                    network = sections(log.with_name(log.name.replace('outages', 'network')).read_text(encoding='utf8'))
                    for binary in ('derper', 'libcorduit.so' if platform == 'linux' else 'corduit-052-'):
                        digest = re.search(rf'^([0-9a-f]{{64}}) +{re.escape(binary)}', text, re.M)[1]
                        self.assertIn(digest, network['relay'])
                    self.assertIn('racing_refills_after_asynchronous_refusals_and_reports_the_socket_error ... ok',
                                  network['focus'])
                    self.assertCountEqual([name.split('::')[-1] for name in checked_tests(network['relay'])],
                                          DERP_TESTS)
                    idle, = trials(network['idle'])
                    self.assertEqual(idle['client_regions'], [[1, 2], [1], [1, 2]])
                    self.assertEqual(idle['udp_echoes'], [2, 2])
                    self.assertGreaterEqual(idle['idle_ms'], 90000)
                    stream, = trials(network['stream'])
                    self.assertTrue(stream['both_fins'])
                    self.assertEqual(stream['selected'], [1, 2, 1])
                    self.assertEqual(stream['families'], [4, 6])
                    self.assertEqual(stream['bytes_each_way_per_cut'], 262175)
                    self.assertEqual(stream['client_tail_bytes'], 97)
                    if platform == 'linux':
                        self.check_linux(network, log.stem)
                    else:
                        passed = 156 if log.stem == 'windows-hot11-outages' else 157
                        if log.stem == 'windows-hot24-outages':
                            self.assertIn('150 passed; 0 failed; 39 ignored;', network['focus'])
                            self.assertIn('c11.exe exit=0', network['abi'])
                            self.assertIn('cpp17.exe exit=0', network['abi'])
                            times = [r['tcp_finish_ms'] for r in trials(text) if 'stopped' in r]
                            self.assertEqual((min(times), median(times), max(times)), (1142, 1164.5, 3134))
                            self.assertEqual([r['drops'] for r in trials(text) if r.get('connected') == {'1': 2}],
                                             [1, 1, 0, 0, 10, 2, 4, 1])
                        self.assertIn(f'test result: ok. {passed} passed; 0 failed; 0 ignored;', network['joint'])
                        self.assertEqual(re.findall(r'test result: ok\. (\d+) passed; 0 failed;', network['sing']),
                                         ['25', '1', '7'])
                        race, = trials(network['tcp-race'])
                        self.assertEqual((race['transfers'], race['control'], race['after']['syn_sent']),
                                         (24, [1, 1], [0, 0]))
                    paths = trials(network['ipv6'])
                    self.assertEqual((len(paths), sum(r['tcp'] for r in paths), sum(r['udp'] for r in paths)),
                                     (18, 36, 24))
                    self.assertTrue(all(not r['dns'] for r in paths if r['pinned']))
                    profile = trials(network['profile'])
                    self.assertEqual(profile[0]['formats'], ['json', 'yaml', 'toml', 'csv', 'ndjson', 'json5', 'hjson'])
                    self.assertEqual(profile[-1]['after_stop'], ['backup', 'middle', 'exit'])
                    self.assertEqual(profile[-1]['checked_hops'], 9)

    def check_linux(self, network, batch):
        self.assertIn('19 passed; 0 failed; 0 ignored;', network['ci-net'])
        self.assertIn('Native Tsubasa v313.05 carried four full-duplex TCP connections', network['tunnel'])
        self.assertIn('Headscale passed with three registrations', network['head'])
        topologies = ['port-preserving', 'remapped', 'lost-first-check', 'ipv6', 'roaming']
        if batch != 'linux-hot11-outages':
            topologies.insert(3, 'endpoint-dependent')
            self.assertIn('STUN mapped port 42000, authenticated peer-reflexive port 42011', network['mesh'])
            elapsed, = re.findall(r'authenticated SNAT port change 42000 -> 42011 in (\d+) ms', network['mesh'])
            self.assertLess(int(elapsed), 10000)
        self.assertEqual(re.findall(r'^([\w-]+) passed, bidirectional ICE, 12 dual-stack UDP exchanges and 6 TCP',
                                    network['mesh'], re.M), topologies)
        transfers = trials(network['lan'])
        self.assertCountEqual([r['direction'] for r in transfers], ['normal-out', 'normal-in', 'strict-out', 'strict-in'])
        for row in transfers:
            self.assertEqual(row['bytes'], 1048579)
            self.assertTrue(row['alias_discovery'] and row['receiver_announcements'] > 0)
            self.assertRegex(row['sha256'], r'^[a-f0-9]{64}$')
        for mode in ['normal', 'strict']:
            self.assertIn(f'{mode} routes_restored=ok', network['lan'])
            self.assertIn(f'{mode} dual_stack_capture=ok ipv6_multicast=ok ula_tcp=ok', network['lan'])

    def test_android_debug_repack_preserves_libraries_and_signer(self):
        text = (RECORDS / 'android-hot19-packaging.txt').read_text(encoding='ascii')
        info, = trials(text)
        self.assertEqual((info['entries'], info['zipalign']), (1302, 16))
        self.assertTrue(info['debug_certificate_matches'])
        self.assertEqual(info['previous_bytes'] - info['apk_bytes'], 97876944)
        self.assertEqual(info['inventory_sha256'], '31c73973658b9f7e8c6a6c21d029e4bda82f479d0dbc8237d2cac8ae9246d50b')
        self.assertNotEqual(info['previous'], info['apk_sha256'])
        self.assertIn('ArcadiaPlus matched_files=316 ', text)
        self.assertIn('Corduit matched_files=641 ', text)
        libraries = re.findall(r'^[0-9a-f]{64}  lib/([^/]+)/librust_lib_arcadiaplus\.so\nbytes=(\d+)$', text, re.M)
        self.assertCountEqual(libraries, [('arm64-v8a', '46575112'), ('x86_64', '56610824'), ('armeabi-v7a', '25897712')])
        runs = sections(text)
        self.assertEqual(list(runs), ['hot15', 'hot19'])
        for tag, run in runs.items():
            self.assertEqual(re.findall(rf'^[0-9a-f]{{64}}  {tag}-(\w+)\.log$', run, re.M), ['apk', 'pages', 'sign'])
            self.assertEqual(run.count('classifier, VPN service JNI, profile and speed test exports verified'), 3)
            self.assertIn('19 native libraries verified', run)
            self.assertIn('Verified using v2 scheme (APK Signature Scheme v2): true', run)
            self.assertIn('Number of signers: 1', run)

    def test_initial_handover_failure_precedes_the_first_multicast_send(self):
        text = (RECORDS / 'android-hot15-initial.txt').read_text(encoding='ascii')
        before, wifi, after, cellular, counts = trials(text)
        package, = trials((RECORDS / 'android-hot19-packaging.txt').read_text(encoding='ascii'))
        for result in (before, wifi, after, cellular):
            self.assertEqual(result['apk_sha256'], package['previous'])
            self.assertTrue(result['vpn_owner_confirmed'])
            self.assertFalse(result['timed_out'])
            self.assertIs(result['passed'], result is not cellular)
        self.assertEqual(before['fake_ip'], after['previous_fake_ip'])
        self.assertEqual(before['fake_ip'], after['fake_ip'])
        self.assertEqual(counts['connect'], counts['echo'])
        self.assertEqual(sum(counts['echo'].values()), 15)
        self.assertEqual(sum(wifi['lan_discovery'].values()), 10)
        self.assertEqual(set(wifi['lan_discovery']), set(cellular['lan_discovery']))
        self.assertFalse(any(cellular['lan_discovery'].values()))
        self.assertIn('224.0.0.167 (port 53317)', cellular['output'])
        self.assertIn('ENETUNREACH', cellular['output'])
        self.assertTrue(cellular['output'].endswith('RESULT failures=1'))
        self.assertEqual(text.count('throw 224.0.0.0/4 table tun0 '), 2)

    def test_missing_underlay_stops_discovery_despite_local_connect_success(self):
        package, = trials((RECORDS / 'android-hot19-packaging.txt').read_text(encoding='ascii'))
        logs = sorted(RECORDS.glob('android-*-no-underlay.txt'))
        self.assertIn(RECORDS / 'android-hot19-no-underlay.txt', logs)
        for log in logs:
            with self.subTest(log=log.name):
                text = log.read_text(encoding='ascii')
                before, wifi, after, counts = trials(text)
                key = {'android-hot15-no-underlay.txt': 'previous',
                       'android-hot19-no-underlay.txt': 'apk_sha256'}[log.name]
                for report in (before, wifi, after):
                    self.assertEqual(report['apk_sha256'], package[key])
                    self.assertTrue(report['passed'] and report['vpn_owner_confirmed'])
                    self.assertFalse(report['timed_out'])
                self.assertEqual(before['fake_ip'], after['previous_fake_ip'])
                self.assertEqual(before['fake_ip'], after['fake_ip'])
                self.assertEqual(counts['connect'], counts['echo'])
                self.assertEqual(sum(counts['echo'].values()), 15)
                self.assertEqual(wifi['output'].count('sent=wlan0 OK'), 10)
                routes = sections(text)
                self.assertIn('default via 10.0.2.2 dev wlan0 table wlan0 ', routes['wlan0'])
                self.assertIn('Active default network: none', routes['eth0'])
                self.assertNotIn('dev eth0', routes['eth0'])
                self.assertIn('throw 224.0.0.0/4 table tun0 ', routes['eth0'])
                self.assertIn('RuntimeError: No default IPv4 route for eth0', text)
                self.assertNotIn('cellular-discovery.json', text)
                self.assertNotIn('released the VPN on stop', text)

    def test_cellular_preflight_failure_is_distinct_from_a_lost_adb_transport(self):
        record = (RECORDS / 'android-radio-initial.txt').read_text(encoding='ascii')
        runs = sections(record)
        early = runs['hot15-cellular-normal']
        self.assertIn('Cellular IPv4 unavailable before installing the APK', early)
        self.assertNotIn('dev eth0', early)
        self.assertEqual(trials(early), [])
        late = runs['hot19-retry-normal']
        before, wifi, after, fixture = trials(late)
        self.assertEqual(before['fake_ip'], after['previous_fake_ip'])
        self.assertEqual(before['fake_ip'], after['fake_ip'])
        self.assertEqual(wifi['output'].count('sent=wlan0 OK'), 10)
        self.assertEqual(fixture['connect'], fixture['echo'])
        self.assertEqual(sum(fixture['echo'].values()), 15)
        self.assertIn('Active default network: 101\nMOBILE[HSPA] CONNECTED', late)
        self.assertIn('default via 10.0.2.2 dev eth0', late)
        self.assertIn('adb.exe: error: device offline', late)
        self.assertNotIn('sent=eth0 OK', record)
        self.assertNotIn('released the VPN on stop', record)

    def test_android_telephony_startup_and_post_vpn_rehearsal(self):
        record = (RECORDS / 'android-radio-retry.txt').read_text(encoding='ascii')
        runs = sections(record)
        early = runs['hot19-radio-normal']
        self.assertIn("Can't find service: phone", early)
        self.assertIn('No VPN APK was installed', early)
        self.assertNotIn('released the VPN', early)
        later = runs['hot15-radio-normal']
        normal = (RECORDS / 'android-hot15-arcadia.txt').read_text(encoding='ascii')
        self.assertIn(later.splitlines()[0], normal)
        self.assertIn('VPN network 103 and released the VPN on stop.', normal)
        self.assertLess(later.index('released the VPN'), later.index('Separate LocalSend UI rehearsal'))
        self.assertIn('AssertionError: (36, 1048579)', later)
        self.assertIn('No file was sent.', record)

    def test_media_readback_after_the_repacked_vpn_session_is_not_a_transfer(self):
        text = (RECORDS / 'android-hot19-rehearsal.txt').read_text(encoding='ascii')
        session = (RECORDS / 'android-hot19-arcadia.txt').read_text(encoding='ascii')
        routes = (RECORDS / 'android-hot19-routes.txt').read_text(encoding='ascii')
        for name, source in [('hot19-ready-normal-vpn.log', session), ('cellular-before-app.txt', routes)]:
            stamp, = re.findall(rf'^[0-9a-f]{{64}}  {re.escape(name)}$', text, re.M)
            self.assertIn(stamp, source)
        self.assertIn('Phone service and SIM ready', text)
        self.assertIn('Verified both physical networks before installing VPN', text)
        self.assertLess(text.index('released the VPN'), text.index('verified MediaStore'))
        boot, alias = trials(text)
        self.assertEqual((boot['api'], boot['abi'], boot['port']), (35, 'x86_64', 5610))
        self.assertIn(boot['localsend'] + '  LocalSend-1.19.1-android-x64.apk', text)
        self.assertEqual(alias['event'], 'local_alias')
        name, digest = re.search(r'5610 verified MediaStore (Corduit[0-9a-f]{24}\.bin) 1048579 ([0-9a-f]{64})',
                                 text).groups()
        self.assertIn(f'{digest}  {name}', text)
        self.assertIn('TimeoutError: Android condition failed', text)
        self.assertIn('No file was sent.', text)

    def test_localsend_alias_timeouts_precede_file_transfer(self):
        package, = trials((RECORDS / 'android-hot19-packaging.txt').read_text(encoding='ascii'))
        for batch, key in [('twin1', 'previous'), ('twin2', 'apk_sha256')]:
            with self.subTest(batch=batch):
                text = (RECORDS / f'android-{batch}-initial.txt').read_text(encoding='ascii')
                left, right, vpn, *events = trials(text)
                self.assertEqual([left['event'], right['event'], vpn['event']], ['boot', 'boot', 'vpn'])
                self.assertNotEqual(left['ip'], right['ip'])
                self.assertEqual(left['localsend'], right['localsend'])
                self.assertEqual(vpn['apk'], package[key])
                self.assertEqual(vpn['flags'], {'allowLan': 'false', 'interceptDns': 'true', 'protectDns': 'false'})
                self.assertIn('TimeoutError: Android condition failed', text)
                if batch == 'twin1':
                    self.assertEqual(events, [])
                    self.assertIn('Failed to allocate ColorBuffer with Vulkan backing.', text)
                else:
                    self.assertEqual(events, [{'event': 'error', 'stage': 'until', 'error': 'TimeoutError'}])
                    for port in (5640, 5642):
                        self.assertIn(f'{port} UI unavailable', text)
                        self.assertRegex(text, rf'(?m)^[a-f0-9]{{64}}  Lan{port}\.png$')

    def test_localsend_discovery_precedes_the_failed_share_intent(self):
        initial = RECORDS / 'android-twin3-initial.txt'
        text = initial.read_text(encoding='ascii')
        discovery = (RECORDS / 'android-twin3-discovery.txt').read_text(encoding='ascii')
        self.assertIn(f'{sha256(initial.read_bytes()).hexdigest()}  {initial.name}', discovery)
        left, right, vpn, devices, aliases, error, *samples = trials(text)
        self.assertEqual(vpn['mode'], 'normal')
        self.assertEqual(devices['items'], [{'api': 35, 'abi': 'x86_64', 'localsend': '1.19.1', 'qemu': True}] * 2)
        self.assertNotEqual(aliases['left'], aliases['right'])
        self.assertTrue(error['stage'].endswith('sendfile.button.until'))
        self.assertEqual(error['error'], 'TimeoutError')
        self.assertIn("self.button('Edit')", discovery)
        self.assertIn('TimeoutError: Android condition failed', discovery)
        for row, sample, own, peer, key in zip(trials(discovery), samples, (left, right), (right, left),
                                               ('right', 'left'), strict=True):
            port = own['port']
            stamp, = re.findall(rf'^[a-f0-9]{{64}}  Lan{port}-flutter\.txt$', text, re.M)
            self.assertIn(stamp, discovery)
            self.assertEqual((row['port'], row['peer'], row['alias']), (port, peer['ip'], aliases[key]))
            self.assertGreater(min(row['ipv4_log_entries'], row['ipv6_log_entries'],
                                   row['ipv4_registration_requests']), 0)
            self.assertEqual(sample['port'], port)
            self.assertGreater(min(sample['counts'].values()), 0)
            self.assertLess(sample['counts']['tcp_input'], 1048579)

    def test_localsend_control_stops_in_the_android_document_picker(self):
        text = (RECORDS / 'android-twin5-initial.txt').read_text(encoding='ascii')
        rows = trials(text)
        self.assertEqual([row['event'] for row in rows], ['boot', 'boot', 'aliases', 'error', 'counters', 'counters'])
        self.assertNotEqual(rows[0]['ip'], rows[1]['ip'])
        self.assertEqual(rows[3]['stage'], 'exercise.sendfile.choose_download.until')
        self.assertEqual(rows[3]['error'], 'TimeoutError')
        for sample in rows[-2:]:
            self.assertEqual(set(sample['counts']), {'tcp_input', 'tcp_output', 'tcp6_input', 'tcp6_output',
                                                     'udp_input', 'udp_output'})
            self.assertLess(max(sample['counts'].values()), 1048579)

    def test_disconnected_receiver_readback_is_separate_from_the_interrupted_run(self):
        initial = RECORDS / 'android-twin6-initial.txt'
        events = trials(initial.read_text(encoding='ascii'))
        self.assertEqual([row['event'] for row in events],
                         ['boot', 'boot', 'aliases', 'selection', 'transfer', 'selection', 'error', 'counters'])
        self.assertEqual(events[4]['direction'], 'out')
        self.assertEqual(events[4]['receiver_sha256'], events[3]['sha256'])
        self.assertEqual(events[6]['stage'], 'exercise.accept')
        text = (RECORDS / 'android-twin6-readback.txt').read_text(encoding='ascii')
        self.assertIn(f'{sha256(initial.read_bytes()).hexdigest()}  {initial.name}', text)
        self.assertIn('Receiver readback differs from the original file', text)
        self.assertIn('device offline', text)
        for check, file, receiver in zip(trials(text), (events[5], events[3]), events[:2], strict=True):
            self.assertEqual(check, dict(sender=file['port'], receiver=receiver['port'], name=file['name'],
                                         sha256=file['sha256'], bytes=1048579, read_block=16384, block_count=65))

    def test_localsend_strict_setup_stopped_before_the_vpn_started(self):
        initial = RECORDS / 'android-twin9-initial.txt'
        text = initial.read_text(encoding='ascii')
        left, right, error = trials(text)
        self.assertEqual([left['event'], right['event']], ['boot', 'boot'])
        self.assertEqual(error, dict(event='error', stage='exercise.enable', error='RuntimeError'))
        setup = (RECORDS / 'android-twin9-settings.txt').read_text(encoding='ascii')
        self.assertIn(f'{sha256(initial.read_bytes()).hexdigest()}  {initial.name}', setup)
        self.assertIn('Strict DNS did not persist', setup)
        window, = trials(setup)
        x, y = window['tap']
        for label in ('Block plaintext DNS (strict)', 'Profiles'):
            x0, y0, x1, y1 = window['bounds'][label]
            self.assertTrue(x0 < x < x1 and y0 < y < y1)

    def test_localsend_by_alias_checks_every_byte_in_both_directions(self):
        package, = trials((RECORDS / 'android-hot19-packaging.txt').read_text(encoding='ascii'))
        cleanup = (RECORDS / 'android-localsend-cleanup.txt').read_text(encoding='ascii')
        self.assertIn('UI saved requireEncryptedDns=true', cleanup)
        files = {}
        for tag, mode in [('twin7', 'control'), ('twin8', 'normal'), ('twin10', 'strict')]:
            with self.subTest(mode=mode):
                report = RECORDS / f'android-{tag}-{mode}.txt'
                self.assertIn(f'{sha256(report.read_bytes()).hexdigest()}  {report.name}', cleanup)
                for file in self.check_localsend_pair(report, mode, package['apk_sha256']):
                    self.assertNotIn(file['name'], files)
                    self.assertNotIn(file['sha256'], files.values())
                    files[file['name']] = file['sha256']
        self.assertEqual(len(files), 6)
        for device, port in zip(trials(cleanup), (5640, 5642), strict=True):
            self.assertEqual(device, dict(port=port, sha256=files, vpn_active=False, reverse=False, test_counters=False))

    def check_localsend_pair(self, path, mode, apk):
        text = path.read_text(encoding='ascii')
        left, right, *events = trials(text)
        self.assertNotEqual(left['ip'], right['ip'])
        self.assertNotEqual(left['port'], right['port'])
        for device in (left, right):
            self.assertEqual((device['event'], device['api'], device['abi']), ('boot', 35, 'x86_64'))
            self.assertIn(device['localsend'] + '  LocalSend-1.19.1-android-x64.apk', text)
            for suffix in ('ui.jsonl', 'picker.xml'):
                self.assertRegex(text, rf"(?m)^[a-f0-9]{{64}}  Lan{device['port']}-{re.escape(suffix)}$")
        network = None
        if mode != 'control':
            vpn = events.pop(0)
            network = vpn['network']
            self.assertRegex(network, r'^[1-9]\d*$')
            self.assertEqual((vpn['event'], vpn['mode'], vpn['apk']), ('vpn', mode, apk))
            self.assertEqual(vpn['flags'], dict(allowLan='false', interceptDns='true',
                                                protectDns='true' if mode == 'strict' else 'false'))
        devices, aliases, first, outbound, second, inbound, done = events
        self.assertEqual(devices['items'], [dict(api=35, abi='x86_64', localsend='1.19.1', qemu=True)] * 2)
        self.assertNotEqual(aliases['left'], aliases['right'])
        self.assertIn(aliases['ui_probe'] + '  probe.apk', text)
        self.assertEqual(done, dict(event='done', mode=mode, vpn_released=True, counters_removed=True, adb_reverse=False))
        for direction, file, row, sender, receiver in [('out', first, outbound, left, right),
                                                       ('in', second, inbound, right, left)]:
            self.assertEqual((file['event'], file['port'], file['bytes']), ('selection', sender['port'], 1048579))
            self.assertRegex(file['name'], r'^Corduit[0-9a-f]{24}\.bin$')
            self.assertRegex(file['sha256'], r'^[0-9a-f]{64}$')
            self.assertEqual((row['event'], row['direction'], row['network']), ('transfer', direction, network))
            self.assertEqual((row['send'], row['receive']), (sender['ip'], receiver['ip']))
            self.assertEqual((row['filename'], row['bytes']), (file['name'], file['bytes']))
            self.assertEqual((row['sha256'], row['receiver_sha256']), (file['sha256'], file['sha256']))
            self.assertTrue(row['by_alias'] and row['filename_checked'])
            self.assertFalse(row['adb_reverse'])
            for before, after, delta in zip(row['wlan0_before'], row['wlan0_after'], row['wlan0_delta'], strict=True):
                self.assertEqual(set(before), set(after))
                self.assertEqual(delta, {key: after[key] - before[key] for key in before})
                self.assertGreaterEqual(min(delta.values()), 0)
            tx, rx = row['wlan0_delta']
            self.assertGreater(min(tx['udp_output'], rx['udp_input']), 0)
            self.assertTrue(any(min(tx[k + '_output'], rx[k + '_input']) >= file['bytes'] for k in ('tcp', 'tcp6')))
        return first, second

    def test_android_cross_region_and_discovery_repetitions(self):
        logs = sections((RECORDS / 'android-runtime.txt').read_text(encoding='utf8'))
        self.assertIn('private_mesh_two_devices_derp_cross_region ... FAILED', logs['hot6'])
        self.assertIn('18 passed; 1 failed;', logs['hot6'])
        self.assertIn('device offline', logs['hot11'])
        self.assertNotIn('running 19 tests', logs['hot11'])
        self.check_mobile(logs['hot12'], 77, [])
        self.assertTrue((RECORDS / 'android-hot15-runtime.txt').is_file())
        for log in RECORDS.glob('android-*-runtime.txt'):
            with self.subTest(log=log.name):
                batch = log.name.removeprefix('android-').removesuffix('-runtime.txt')
                current = sections(log.read_text(encoding='utf8'))
                self.assertEqual(list(current), [batch])
                self.check_mobile(current[batch], 87, android.TUNNEL_TESTS)

    def test_tsubasa_inner_and_outer_address_families(self):
        header, trial = (RECORDS / 'linux-hot16-tunnel.txt').read_text(encoding='ascii').split('\n\n')
        network = sections((RECORDS / 'linux-hot15-network.txt').read_text(encoding='utf8'))
        library, = re.findall(r'^([a-f0-9]{64})  hot16-libcorduit\.so$', header, re.M)
        self.assertIn(library, network['relay'])
        for _, _, archive, _, digest in RELEASES.values():
            self.assertIn(f'{digest}  {archive}', header)
        stamp, *lines = trial.splitlines()
        self.check_digest(stamp.split()[0], lines, 'linux')
        self.assertEqual(lines[:4], [
            f'Native Tsubasa v313.05 outer=IPv{outer} source={src} destination={dst} '
            'tcp_duplex=4 udp=3 largest_udp_payload=1220'
            for outer in (4, 6)
            for src, dst in [('10.9.1.2', '192.0.2.91'), ('fd09:1::2', '2001:db8::91')]
        ])
        self.assertEqual(lines[4:], network['tunnel'].strip().splitlines()[-3:])

    def check_mobile(self, complete, count, extra):
        self.assertTrue(complete.rstrip().endswith('ADB reverse mappings restored'))
        main, rest = complete.split('running 19 tests\n')
        self.assertIn(android.FIRST_HANDOVER + ' ... ok', main)
        names = re.findall(r'^[a-z_]+::\S+$', main, re.M)
        self.assertEqual(len(names), count)
        self.assertEqual(len(set(names)), count)
        self.assertIn(f'ok. {count} passed; 0 failed; 0 ignored;', main)
        for required in android.TESTS + android.MESH_TESTS + android.MESH_RECOVERY_TESTS + extra:
            self.assertTrue(any(required in name for name in names), required)
        repeats = re.findall(r'^repeat (\d+) elapsed_ms ([1-9]\d*) running 1 test$', rest, re.M)
        self.assertEqual([int(number) for number, _ in repeats], list(range(1, 6)))
        relay, *repeats = re.split(r'^repeat \d+ elapsed_ms \d+ running 1 test$', rest, flags=re.M)
        self.assertCountEqual([name.split('::')[-1] for name in checked_tests(relay)], DERP_TESTS)
        self.assertEqual(len(repeats), 5)
        for repeat in repeats:
            name, = android.checked_tests(repeat)
            self.assertTrue(name.endswith('::private_mesh_three_devices_discover_each_other_over_udp'))

    def test_windows_all_pairs_and_slow_samples_are_included(self):
        drivers = {}
        boundaries = {}
        for name, busy in [('aligned', (9, 7)), ('quiet', (1, 1)), ('compact', (0, 0)),
                           ('split', (0, 0)), ('repeat', (0, 0)), ('solo', (0, 0)),
                           ('confirmed', (0, 0)), ('reverse', (0, 0))]:
            text = (RECORDS / f'windows-tcp-{name}.txt').read_text(encoding='utf8')
            digest, = re.findall(r'^driver_sha256=([A-F0-9]{64})$', text, re.M)
            reference, = re.findall(r'^baseline=6a6464f baseline_sha256=([A-F0-9]{64})$', text, re.M)
            self.assertNotEqual(digest, reference)
            drivers[name] = (reference, digest)
            for mode, observed in zip(('reused', 'fresh'), busy, strict=True):
                before, section = text.split(f'  tcp-{mode}.txt\n')
                raw, starts, ends, shutdowns, summary, *_ = section.split('\n\n')
                lines = raw.splitlines()
                self.check_digest(before.splitlines()[-1], lines, 'windows')
                for block, suffix in [(starts, 'starts'), (ends, 'processes'), (shutdowns, 'shutdown')]:
                    source, *observations = block.splitlines()
                    checksum, filename = source.split()
                    self.assertEqual(filename, f'tcp-{mode}-{suffix}.csv')
                    self.check_digest(checksum, observations, 'windows')
                self.assertEqual(lines[:4], [
                    f'mode=proxy-pair proxy_mask=255 driver_mask=65280 reference_mode={mode} candidate_mode={mode}',
                    f'reference SHA-256: {reference}', f'candidate SHA-256: {digest}', f'driver SHA-256: {digest}',
                ])
                rows = parse_tcp_pair(lines, 8)
                samples = check_process_samples(lines, ends.splitlines()[1:], starts.splitlines()[1:])
                self.assertEqual(len(samples), observed)
                boundaries[name, mode] = (datetime.fromisoformat(starts.splitlines()[1].split(',')[0]),
                                          datetime.fromisoformat(ends.splitlines()[-1].split(',')[0]))
                check_shutdown_samples(lines, shutdowns.splitlines()[1:])
                changes = re.findall(r'^\| reference \| (\w+) \| ([+-][\d.]+)% \| ([+-][\d.]+)% \| ([+-][\d.]+)%',
                                     section, re.MULTILINE)[:4]
                self.assertIn('8 clean exits', summary)
                self.assertEqual([c[0] for c in changes], ['upload', 'download', 'duplex', 'parallel'])
                for phase, total, low, high in changes:
                    a, b = ([r[phase + '_ns'] for r in rows[k]] for k in ('candidate', 'reference'))
                    omitted = [100 * ((sum(b) - y) / (sum(a) - x) - 1) for x, y in zip(a, b, strict=True)]
                    self.assertAlmostEqual(100 * (sum(b) / sum(a) - 1), float(total), places=2)
                    self.assertAlmostEqual(min(omitted), float(low), places=2)
                    self.assertAlmostEqual(max(omitted), float(high), places=2)
        self.assertEqual(len({ref for ref, _ in drivers.values()}), 1)
        self.assertEqual(drivers['aligned'], drivers['quiet'])
        self.assertEqual(drivers['split'], drivers['repeat'])
        self.assertNotEqual(drivers['split'], drivers['solo'])
        self.assertEqual(drivers['confirmed'], drivers['reverse'])
        self.assertNotEqual(drivers['confirmed'], drivers['split'])
        build = (RECORDS / 'windows-hot23-benchmark.txt').read_text(encoding='ascii')
        fin = (RECORDS / 'windows-hot23-fin.txt').read_text(encoding='ascii')
        socket, = re.findall(r'^[a-f0-9]{64}  src/common/socket\.rs$', fin, re.M)
        self.assertIn(socket, build)
        self.assertIn('Finished `bench` profile [optimized]', build)
        self.assertNotIn('relay-diagnostics', build)
        for stamp, exe in zip(drivers['confirmed'], ('baseline.exe', 'candidate-052-confirmed.exe'), strict=True):
            self.assertIn(f'{stamp.lower()}  {exe}', build)
        order = [('confirmed', 'fresh'), ('confirmed', 'reused'), ('reverse', 'reused'), ('reverse', 'fresh')]
        finished, = re.findall(r'^finished=(\S+)$', build, re.M)
        self.assertLess(datetime.fromisoformat(finished), boundaries[order[0]][0])
        for first, second in zip(order, order[1:]):
            self.assertLess(boundaries[first][1], boundaries[second][0])

    def test_combined_tcp_rates_use_all_sixteen_pairs(self):
        self.check_combined_tcp(('split', 'repeat'), [
            ('reused', (2.52, 2.55, 10.34, 1.59), (9, 9, 14, 9),
             ((-5.93, 10.38), (-5.43, 11.73), (8.50, 13.27), (-1.29, 3.46)),
             (481.2, 518.8), (98.45, 102.0), (2.689, 2.695), (3.461, 3.445), (2.932, 2.969)),
            ('fresh', (-10.57, -7.70, 8.69, -6.57), (7, 8, 13, 4),
             ((-16.77, -6.07), (-12.19, -2.72), (6.50, 11.84), (-10.28, -4.79)),
             (500.0, 512.4), (70.15, 75.75), (2.688, 2.684), (3.467, 3.445), (2.926, 2.922)),
        ])

    def test_tcp_after_the_half_close_fix_includes_both_launch_orders(self):
        self.check_combined_tcp(('confirmed', 'reverse'), [
            ('reused', (5.03, 1.45, 11.73, 3.11), (9, 8, 11, 11),
             ((0.03, 10.33), (-7.05, 5.49), (9.58, 13.13), (-0.57, 7.74)),
             (512.4, 518.8), (99.70, 89.65), (2.693, 2.688), (3.459, 3.447), (2.928, 2.945)),
            ('fresh', (6.33, -4.36, 14.29, -8.48), (10, 8, 13, 8),
             ((0.82, 15.37), (-8.45, -1.23), (11.52, 18.32), (-10.65, -5.24)),
             (474.8, 524.8), (87.15, 98.25), (2.684, 2.695), (3.465, 3.459), (2.906, 2.955)),
        ])

    def check_combined_tcp(self, labels, expected_modes):
        # Each pair transfers the same byte count. Sum nanoseconds across
        # both runs before dividing, keeping the long stalls at full weight.
        for mode, changes, wins, ranges, cpu, p99, idle, loaded, closed in expected_modes:
            series = {'candidate': [], 'reference': []}
            programs = set()
            for label in labels:
                archive = (RECORDS / f'windows-tcp-{label}.txt').read_text(encoding='utf8')
                block = archive.split(f'  tcp-{mode}.txt\n')[1].split('\n\n')[0]
                lines = block.splitlines()
                programs.add(tuple(lines[:4]))
                batch = parse_tcp_pair(lines, 8)
                for engine, runs in series.items():
                    runs.extend(batch[engine])
            self.assertEqual(len(programs), 1)
            self.assertEqual([len(runs) for runs in series.values()], [16, 16])
            for phase, change, count, bounds in zip(TCP_MIB, changes, wins, ranges, strict=True):
                a, b = ([r[phase + '_ns'] for r in runs] for runs in series.values())
                self.assertEqual(sum(x < y for x, y in zip(a, b, strict=True)), count)
                candidate, reference = sum(a), sum(b)
                self.assertAlmostEqual(100 * (reference / candidate - 1), change, places=2)
                omitted = [100 * ((reference - y) / (candidate - x) - 1) for x, y in zip(a, b, strict=True)]
                self.assertAlmostEqual(min(omitted), bounds[0], places=2)
                self.assertAlmostEqual(max(omitted), bounds[1], places=2)
            for metric, pair, unit in [('cpu_ms_per_GiB', cpu, 1), ('rtt_p99_us', p99, 1),
                                       ('idle_private', idle, 2 ** 20), ('loaded_private', loaded, 2 ** 20),
                                       ('closed_private', closed, 2 ** 20)]:
                for runs, expected in zip(series.values(), pair, strict=True):
                    self.assertEqual(round(median(r[metric] for r in runs) / unit, 3), expected)
