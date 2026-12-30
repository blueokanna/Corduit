"""Android runner tests that require neither an Android SDK nor a connected device."""
from contextlib import redirect_stdout
from io import StringIO
from ipaddress import IPv4Address
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import check_android_runtime as android
import check_derper


class RuntimeChecks(unittest.TestCase):
    def test_tracing_does_not_hide_missing_duplicate_or_skipped_results(self):
        first = 'test runtime::handover ... native log\nok\n'
        second = 'test runtime::mobile ... ok\n'
        summary = 'test result: ok. 2 passed; 0 failed; 0 ignored; 2 filtered out\n'
        self.assertEqual(android.checked_tests(first + second + summary), ['runtime::handover', 'runtime::mobile'])
        for output in (first + summary, first * 2 + summary, first + second, first + second + summary * 2,
                       first + second + summary + 'test result: FAILED. 1 failed\n',
                       first + second + summary.replace('0 ignored', '1 ignored')):
            with self.assertRaisesRegex(RuntimeError, 'Incomplete'):
                android.checked_tests(output)

    def setUp(self):
        self.adb = ['adb', '-s', 'emulator-5554']
        self.tmp = '/data/local/tmp/corduit.a3gS4675'
        self.runner = [*self.adb, 'shell', 'TMPDIR=/tmp', '/tmp/tests']
        self.regions = [SimpleNamespace(port=9001, pin='1' * 64), SimpleNamespace(port=9002, pin='2' * 64)]
        self.listing = 'UsbFfs tcp:9001 tcp:9001\nUsbFfs tcp:9002 tcp:9002\nUsbFfs tcp:4000 tcp:5000\n'

    def run_fixture(self, ip='192.0.2.7'):
        with redirect_stdout(StringIO()), patch('check_derper.Region', side_effect=self.regions):
            android.run_derp(self.adb, self.runner, Path(__file__), IPv4Address(ip))

    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_snapshot_staging_requires_a_private_directory_and_unprivileged_emulator_shell(self, prop, run):
        for target, tmp, values in [
            ('phone', self.tmp, []), ('emulator-5554', self.tmp + '/..', []),
            ('emulator-5554', self.tmp, [b'0']), ('emulator-5554', self.tmp, [b'1', b'user']),
            ('emulator-5554', self.tmp, [b'1', b'userdebug', b'0']),
        ]:
            prop.side_effect = values
            with self.assertRaisesRegex(RuntimeError, 'isolated userdebug'):
                android.stage_snapshot_link(['adb', '-s', target], tmp)
        run.assert_not_called()

    @patch('subprocess.run')
    @patch('subprocess.check_output', side_effect=[b'1\n', b'userdebug\n', b'2000\n'])
    def test_only_link_creation_is_privileged(self, prop, run):
        with redirect_stdout(StringIO()):
            android.stage_snapshot_link(self.adb, self.tmp)
        first = self.tmp + '/snapshot-links/first'
        second = self.tmp + '/snapshot-links/second'
        calls = [c.args[0] for c in run.call_args_list]
        self.assertEqual(calls[-2], [*self.adb, 'shell', 'chmod', '600', first])
        self.assertEqual([c for c in calls if 'su' in c], [[*self.adb, 'shell', 'su', '0', 'ln', first, second]])

    @patch('check_android_runtime.device_directory')
    def test_rejects_staging_for_a_phone_before_pushing_code(self, directory):
        with self.assertRaisesRegex(ValueError, 'emulator serial'):
            android.run(Path(__file__), 'phone', emulator_snapshot_link=True)
        with self.assertRaisesRegex(ValueError, 'unicast'):
            android.run(Path(__file__), 'emulator-5554', derper=Path(__file__), ipv4='invalid')
        directory.assert_not_called()

    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_second_reverse_port_failure_removes_only_the_first_binding(self, reverse, run):
        reverse.side_effect = [b'9001\n', subprocess.CalledProcessError(1, 'adb reverse')]
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_fixture()
        self.assertEqual([call.args[0] for call in reverse.call_args_list], [
            [*self.adb, 'reverse', '--no-rebind', address, address] for address in ('tcp:9001', 'tcp:9002')])
        run.assert_called_once_with([*self.adb, 'reverse', '--remove', 'tcp:9001'], check=True, timeout=15)

    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_misdirected_reverse_mapping_stops_before_running_derp(self, reverse, run):
        reverse.side_effect = [b'', b'', self.listing.replace('9002 tcp:9002', '9002 tcp:9001')]
        with self.assertRaisesRegex(RuntimeError, 'distinct ADB reverse mappings'):
            self.run_fixture()
        self.assertEqual([c.args[0] for c in run.call_args_list], [
            [*self.adb, 'reverse', '--remove', port] for port in ('tcp:9002', 'tcp:9001')])

    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_matching_totals_cannot_replace_required_region_scenarios(self, reverse, run):
        from benchmark_records import historical_relay

        fixture = (historical_relay() / '2026-12-29-direct/windows-052-derper-native.txt').read_bytes()
        self.assertEqual({name.rsplit('::', 1)[-1] for name in android.checked_tests(fixture.decode())},
                          check_derper.DERP_TESTS)
        missing = fixture.replace(b'private_mesh_two_devices_derp_cross_region', b'other_case')
        check_derper.check_derp_suite(fixture.decode())
        with self.assertRaisesRegex(RuntimeError, 'Incomplete host DERP'):
            check_derper.check_derp_suite(missing.decode())
        reverse.side_effect = [b'', b'', self.listing] * 2
        for sample in (fixture, missing):
            result = subprocess.CompletedProcess('adb', 0, stdout=sample)
            run.side_effect = [result, None, None]
            if sample is fixture:
                self.run_fixture()
            else:
                with self.assertRaisesRegex(RuntimeError, 'Incomplete Android DERP'):
                    self.run_fixture()

    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_derp_timeout_removes_both_mappings(self, reverse, run):
        reverse.side_effect = [b'', b'', self.listing]
        run.side_effect = [subprocess.TimeoutExpired('adb', 300), None, None]
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_fixture()
        command, rm2, rm1 = [call.args[0] for call in run.call_args_list]
        self.assertIn('CORDUIT_DERP_ENDPOINT=127.0.0.1:9001', command)
        self.assertIn('CORDUIT_DERP_SECOND=127.0.0.1:9002', command)
        self.assertIn('CORDUIT_DERP_PIN=' + self.regions[0].pin, command)
        self.assertIn('CORDUIT_DERP_SECOND_PIN=' + self.regions[1].pin, command)
        self.assertEqual(rm2, [*self.adb, 'reverse', '--remove', 'tcp:9002'])
        self.assertEqual(rm1, [*self.adb, 'reverse', '--remove', 'tcp:9001'])

    @patch('subprocess.check_output')
    def test_reject_invalid_direct_endpoint_before_reverse(self, reverse):
        for ip in ('127.0.0.1', '0.0.0.0', '169.254.1.2', '224.0.0.1', '255.255.255.255'):
            with self.assertRaises(ValueError):
                self.run_fixture(ip)
        reverse.assert_not_called()

    @patch('pathlib.Path.is_file', return_value=True)
    def test_armv7_uses_rust_target_for_cargo_and_ndk_target_for_clang(self, _):
        env = android.android_env(Path('ndk'), 'armeabi-v7a')
        self.assertEqual(env['CFLAGS_armv7_linux_androideabi'], '--target=armv7a-linux-androideabi24')
        flags = env['CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS']
        self.assertIn('-Clink-arg=--target=armv7a-linux-androideabi24', flags)
        self.assertIn('max-page-size=16384', flags)


if __name__ == '__main__':
    unittest.main()
