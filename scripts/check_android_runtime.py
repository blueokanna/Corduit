"""Build and run Corduit's loopback-only mobile regressions with the Android NDK."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
TARGET = 'aarch64-linux-android'
FIRST_HANDOVER = 'network_change_before_first_persistent_profile_retires_unknown_files'
TESTS = [
    'failed_sniffed_fake_ip_dials_release_slots_without_client_fin',
    'fake_ip_udp_lease_is_pinned_only_while_the_original_flow_is_live',
    'late_tun_drop_discards_only_the_matching_connection_and_its_retransmissions',
    'failed_socks_handshake_resets_an_ordinary_ip_flow',
    'download_survives_packet_loss_zero_window_and_client_half_close',
    'network_change_rebuilds_volatile_dns_and_cancels_bootstrap_backoff',
    'network_change_rebuilds_listener_and_snapshots_and_rejects_late_answers',
    'network_change_keeps_udp_and_established_tcp_on_the_same_listener',
    'network_change_retires_idle_snapshot_roles_and_separates_overlapping_writers',
    'network_change_refreshes_physical_dns_without_default_leaks',
    'physical_dns_accepts_only_bounded_snapshots_and_explicit_groups',
    'snapshot_store_rejects_shared_files_and_aliases',
    'snapshots_survive_restart_but_never_cross_roles_or_policies',
    'live_listener_checks_client_quota_before_dynamic_selection',
    'imported_dns_qx_alias_',
    'observed_names_expire_and_shared_addresses_are_not_guessed',
    'no_ipv6_keeps_ipv6_transport_but_sends_only_a_queries',
    'no_ipv6_hosts_only_uses_only_a_on_the_physical_network',
    'no_ipv6_platform_lookup_constrains_the_address_family',
    'late_real_dns_answers_fail_without_invalidating_fake_ip_leases',
    'json_ffi_settings_use_the_engine_vocabulary',
    'active_tun_reload_preserves_the_processor_settings',
    'age_key_generation_is_local_and_checked_on_both_transports',
    'json_rpc_rejects_process_local_descriptor_methods',
    'platform::protection::tests::', 'sniffer_', 'quic_initial_', 'crypto::age::tests::',
]


def android_env(ndk: Path) -> dict:
    host = {'Windows': 'windows', 'Linux': 'linux', 'Darwin': 'darwin'}[platform.system()]
    tools = ndk.resolve() / 'toolchains' / 'llvm' / 'prebuilt' / (host + '-x86_64') / 'bin'
    suffix = '.exe' if host == 'windows' else ''
    clang = str(tools / ('clang' + suffix))
    if not Path(clang).is_file():
        raise SystemExit('No NDK clang in ' + str(tools))
    return dict(os.environ, CC_aarch64_linux_android=clang,
                AR_aarch64_linux_android=str(tools / ('llvm-ar' + suffix)),
                CFLAGS_aarch64_linux_android='--target=aarch64-linux-android24',
                CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=clang,
                CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS=(
                    '-Clink-arg=--target=aarch64-linux-android24 -Clink-arg=-Wl,-z,max-page-size=16384'),
                CARGO_PROFILE_TEST_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='1')


def build(ndk: Path, *, features='std', release=False) -> Path:
    env = android_env(ndk)
    flags = ['--all-features'] if features == 'all' else ['--no-default-features', '--features', features]
    if release:
        flags.append('--release')
    result = subprocess.run(['cargo', 'test', '--locked', '--target', TARGET, '--lib',
                             *flags, '--no-run',
                             '--message-format=json-render-diagnostics'],
                            cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE)
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message.get('executable') and message['target']['name'] == 'corduit':
            return Path(message['executable'])
    raise SystemExit('Missing Android test executable')


@contextmanager
def device_directory(serial: str):
    adb = ['adb', '-s', serial]
    shell = [*adb, 'shell']
    if subprocess.check_output([*shell, 'getprop', 'ro.product.cpu.abi'], timeout=30).strip() != b'arm64-v8a':
        raise SystemExit('Expected an arm64-v8a Android device')
    tmp = subprocess.check_output([*shell, 'mktemp', '-d', '/data/local/tmp/corduit.XXXXXXXX'],
                                  text=True, timeout=30).strip()
    if not re.fullmatch(r'/data/local/tmp/corduit\.[a-zA-Z0-9]{8}', tmp):
        raise SystemExit('Unexpected device temporary directory')
    try:
        yield adb, tmp
    finally:
        # Only the private directory returned by mktemp is eligible for cleanup.
        subprocess.run([*shell, 'rm', '-rf', tmp], check=True, timeout=30)
        subprocess.run([*shell, 'test', '!', '-e', tmp], check=True, timeout=30)


def run(binary: Path, serial: str) -> None:
    with device_directory(serial) as (adb, tmp):
        shell = [*adb, 'shell']
        remote = tmp + '/tests'
        subprocess.run([*adb, 'push', str(binary), remote], check=True)
        subprocess.run([*shell, 'chmod', '700', remote], check=True)
        runner = [*shell, 'TMPDIR=' + tmp, 'RUST_MIN_STACK=8388608', remote]
        # No earlier socket or resolver may initialize the process-wide registry.
        first = subprocess.run([*runner, '--ignored', FIRST_HANDOVER, '--test-threads=1'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        initial = first.stdout.decode('utf8', errors='replace').replace('\r', '')
        print(initial)
        if first.returncode or FIRST_HANDOVER not in initial or 'test result: ok. 1 passed;' not in initial:
            raise SystemExit('First handover regression did not pass in a fresh process')
        result = subprocess.run([*runner,
                                 '--test-threads=1', '--include-ignored', '--skip', 'age_keys_with_go_peer', *TESTS],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
        text = result.stdout.decode('utf8', errors='replace').replace('\r', '')
        # Native tracing writes directly between libtest's test name and status.
        # Check the aggregate first, then match every selected test by name.
        tests = re.findall(r'^test (\S+) \.\.\. ', text, re.M)
        summary = re.search(r'^test result: ok\. (\d+) passed; 0 failed; 0 ignored;.*', text, re.M)
        if result.returncode or not summary or int(summary[1]) != len(tests):
            print(text[-8000:])
            result.check_returncode()
            raise SystemExit('Incomplete Android test output')
        print(*tests, summary[0], sep='\n')
        for name in TESTS:
            if not any(name in test for test in tests):
                raise SystemExit('Missing Android coverage for ' + name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ndk', required=True, type=Path)
    parser.add_argument('--serial', required=True, help='Android device from adb devices')
    args = parser.parse_args()
    run(build(args.ndk), args.serial)
