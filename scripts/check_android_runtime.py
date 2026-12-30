"""Run mobile regressions on Android, optionally with two host-side DERP servers."""
import argparse
from contextlib import contextmanager, ExitStack
from hashlib import file_digest
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import platform
import re
import subprocess

from check_derper import check_derp_suite, checked_tests


ROOT = Path(__file__).resolve().parents[1]
TARGETS = {'arm64-v8a': 'aarch64-linux-android', 'armeabi-v7a': 'armv7-linux-androideabi',
           'x86_64': 'x86_64-linux-android'}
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
    'installed_mobile_root_store_has_parsed_anchors',
    'mobile_roots_load_hashed_pem_files_without_merging_stores',
    'speed_path_direct_and_connect_use_one_verified_tls_session_each',
    'speed_path_cancellation_during_direct_dns_discards_the_late_answer',
    'speed_path_cancellation_follows_the_proxy_dial_but_not_the_next_request',
    'speed_path_never_uses_a_nested_direct_selection',
    'speed_path_rejects_redirects_short_bodies_and_ambiguous_framing',
    'cancelled_speed_test_never_opens_a_connection',
    'platform::protection::tests::', 'sniffer_', 'quic_initial_', 'crypto::age::tests::',
]
MESH_TESTS = [
    'private_mesh_three_devices_discover_each_other_over_udp',
    'private_mesh_upgrade_limits_candidates_to_the_sender_and_one_per_family',
    'private_mesh_ice_rechecks_a_changed_port_before_switching',
    'private_mesh_direct_data_needs_a_transport_reply_even_with_fresh_ice',
    'private_mesh_ice_cannot_renew_an_unanswered_relay_session',
    'private_mesh_simultaneous_handshakes_confirm_the_same_session',
    'private_mesh_two_devices_direct_dual_stack', 'mesh_tcp_ipv4_recovers_when_both_acknowledgements_are_lost',
    'mesh_tcp_ipv6_recovers_when_both_acknowledgements_are_lost', 'derp_stalled_ipv4_tls_leaves_time_to_authenticate_over_ipv6',
    'derp_stalled_tls_keeps_udp_responsive_and_shutdown_interrupts_the_worker',
]
MESH_RECOVERY_TESTS = [
    'private_mesh_learned_candidate_survives_a_lost_first_check',
    'private_mesh_verified_contact_advances_gossip_once',
    'mesh_udp_drains_a_relay_burst_without_growing_each_association',
    'mesh_udp_service_accepts_bursts_and_defers_replies_when_the_byte_budget_is_full',
    'mesh_udp_oversized_replies_never_truncate_or_consume_the_next_datagram',
    'mesh_udp_full_queue_defers_only_unaccepted_datagrams',
    'mesh_udp_blocked_submission_rechecks_expiry_and_disconnect',
    'derp_redundant_departures_preserve_only_a_live_alternate',
    'derp_redundant_copies_are_bounded_and_revoked_together',
    'derp_redundancy_only_covers_unfragmented_private_udp',
    'derp_peer_only_destination_survives_deltas_but_not_revocation',
]
TUNNEL_TESTS = [
    'cancellable_connect_checks_socket_errors_and_returns_a_blocking_stream',
    'racing_refills_after_asynchronous_refusals_and_reports_the_socket_error',
    'tsubasa_validates_host_addresses_mtu_and_mode_before_dialing',
    'tsubasa_handshake_binds_version_time_session_and_both_ephemeral_keys',
    'tsubasa_silent_endpoint_releases_setup_on_timeout_cancel_and_disconnect',
    'tsubasa_declarations_reports_and_size_limits_follow_the_authenticated_session',
    'tsubasa_full_ack_and_report_share_the_peer_limit_with_pending_declarations',
    'tsubasa_probes_obey_wire_sizes_and_session_budget',
    'tsubasa_closes_only_on_the_current_network_and_expires_silent_peers',
    'tsubasa::packets::tests::fragments_require_complete_disjoint_ranges_with_matching_identity',
]


def android_env(ndk: Path, abi='arm64-v8a') -> dict:
    host = {'Windows': 'windows', 'Linux': 'linux', 'Darwin': 'darwin'}[platform.system()]
    tools = ndk.resolve() / 'toolchains' / 'llvm' / 'prebuilt' / (host + '-x86_64') / 'bin'
    suffix = '.exe' if host == 'windows' else ''
    clang = str(tools / ('clang' + suffix))
    if not Path(clang).is_file():
        raise SystemExit('No NDK clang in ' + str(tools))
    target = TARGETS[abi]
    ndk_target = 'armv7a-linux-androideabi' if abi == 'armeabi-v7a' else target
    cc = target.replace('-', '_')
    cargo = 'CARGO_TARGET_' + cc.upper()
    return {**os.environ, 'CC_' + cc: clang, 'AR_' + cc: str(tools / ('llvm-ar' + suffix)),
            'CFLAGS_' + cc: f'--target={ndk_target}24', cargo + '_LINKER': clang,
            cargo + '_RUSTFLAGS': f'-Clink-arg=--target={ndk_target}24 -Clink-arg=-Wl,-z,max-page-size=16384',
            'CARGO_PROFILE_TEST_DEBUG': '0', 'CARGO_INCREMENTAL': '0', 'CARGO_BUILD_JOBS': '1'}


def build(ndk: Path, *, features='std', release=False, abi='arm64-v8a') -> Path:
    env = android_env(ndk, abi)
    flags = ['--all-features'] if features == 'all' else ['--no-default-features', '--features', features]
    if release:
        flags.append('--release')
    result = subprocess.run(['cargo', 'test', '--locked', '--target', TARGETS[abi], '--lib',
                             *flags, '--no-run',
                             '--message-format=json-render-diagnostics'],
                            cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE)
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message.get('executable') and message['target']['name'] == 'corduit':
            return Path(message['executable'])
    raise SystemExit('Missing Android test executable')


@contextmanager
def device_directory(serial: str, abi='arm64-v8a'):
    adb = ['adb', '-s', serial]
    shell = [*adb, 'shell']
    if subprocess.check_output([*shell, 'getprop', 'ro.product.cpu.abi'], timeout=30).strip() != abi.encode():
        raise SystemExit(f'Expected an {abi} Android device')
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


def mesh_interface(ipv4):
    if (not isinstance(ipv4, IPv4Address) or ipv4.is_loopback or ipv4.is_link_local or ipv4.is_unspecified
            or ipv4.is_multicast or ipv4.is_reserved):
        raise ValueError('Choose a unicast IPv4 address outside loopback and link-local ranges on the device')
    return f'CORDUIT_LOCAL_MESH_IP={ipv4}'


def run_derp(adb, runner, derper, ipv4):
    from check_derper import Region
    settings = ['RUST_LOG=warn', mesh_interface(ipv4)]
    with derper.open('rb') as f:
        print(file_digest(f, 'sha256').hexdigest(), derper.name, flush=True)
    with ExitStack() as stack:
        regions = [Region(stack, derper.resolve(strict=True), i) for i in (1, 2)]
        if regions[0].pin == regions[1].pin or regions[0].port == regions[1].port:
            raise RuntimeError('Expected two independent DERP servers')
        reverse = [*adb, 'reverse']
        for region, endpoint, pin in zip(regions, ['ENDPOINT', 'SECOND'], ['PIN', 'SECOND_PIN'], strict=True):
            # Give each registration a distinct device-side name from the start.
            # With two tcp:0 registrations ADB 37.0.3 aborted on a region switch.
            address = f'tcp:{region.port}'
            subprocess.check_output([*reverse, '--no-rebind', address, address], timeout=15)
            stack.callback(subprocess.run, [*reverse, '--remove', address], check=True, timeout=15)
            settings.extend([f'CORDUIT_DERP_{endpoint}=127.0.0.1:{region.port}', f'CORDUIT_DERP_{pin}={region.pin}'])
        listing = subprocess.check_output([*reverse, '--list'], text=True, timeout=15)
        bindings = [row.split()[-2:] for row in listing.splitlines()]
        if any(bindings.count([f'tcp:{r.port}'] * 2) != 1 for r in regions):
            raise RuntimeError('Expected two distinct ADB reverse mappings to the test relays')
        result = subprocess.run([*runner[:-1], *settings, runner[-1], '--ignored', '--test-threads=1',
                                 '--color=never', 'derp_', '--skip', 'headscale'],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        text = result.stdout.decode('utf8', errors='replace').replace('\r', '')
        print(text, flush=True)
        result.check_returncode()
        check_derp_suite(text, 'Android')


def stage_snapshot_link(adb, tmp):
    """Create only the hard link as root on an explicitly selected userdebug emulator."""
    shell = [*adb, 'shell']
    if (not re.fullmatch(r'emulator-\d+', adb[-1]) or not re.fullmatch(r'/data/local/tmp/corduit\.[a-zA-Z0-9]{8}', tmp)
            or subprocess.check_output([*shell, 'getprop', 'ro.kernel.qemu'], timeout=15).strip() != b'1'
            or subprocess.check_output([*shell, 'getprop', 'ro.build.type'], timeout=15).strip() != b'userdebug'
            or subprocess.check_output([*shell, 'id', '-u'], timeout=15).strip() != b'2000'):
        raise RuntimeError('Snapshot staging requires an isolated userdebug emulator with an unprivileged ADB shell')
    staging = tmp + '/snapshot-links'
    first = staging + '/first'
    for args in (['mkdir', '-m', '700', staging], ['touch', first], ['chmod', '600', first],
                 ['su', '0', 'ln', first, staging + '/second']):
        subprocess.run([*shell, *args], check=True, timeout=15)
    print('Snapshot fixture: shell UID 2000, only ln used su on the userdebug emulator', flush=True)


def run(binary: Path, serial: str, *, abi='arm64-v8a', derper=None, ipv4=None, emulator_snapshot_link=False) -> None:
    if emulator_snapshot_link and not re.fullmatch(r'emulator-\d+', serial):
        raise ValueError('Snapshot staging requires an explicit emulator serial')
    test_env = [mesh_interface(ipv4)] if derper else []
    with device_directory(serial, abi) as (adb, tmp):
        if emulator_snapshot_link:
            stage_snapshot_link(adb, tmp)
            test_env.append('CORDUIT_TEST_SNAPSHOT_LINK=1')
        shell = [*adb, 'shell']
        remote = tmp + '/tests'
        with binary.open('rb') as f:
            digest = file_digest(f, 'sha256').hexdigest()
        subprocess.run([*adb, 'push', str(binary), remote], check=True, timeout=120, stdout=subprocess.DEVNULL)
        if subprocess.check_output([*shell, 'sha256sum', remote], text=True, timeout=30).split() != [digest, remote]:
            raise RuntimeError('Uploaded Android test executable differs from the build')
        print(digest, binary.name, flush=True)
        subprocess.run([*shell, 'chmod', '700', remote], check=True, timeout=30)
        runner = [*shell, 'TMPDIR=' + tmp, 'RUST_MIN_STACK=8388608', remote]
        # No earlier socket or resolver may initialize the process-wide registry.
        first = subprocess.run([*runner, '--ignored', FIRST_HANDOVER, '--test-threads=1'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        initial = first.stdout.decode('utf8', errors='replace').replace('\r', '')
        print(initial)
        if first.returncode or [name.rsplit('::', 1)[-1] for name in checked_tests(initial)] != [FIRST_HANDOVER]:
            raise SystemExit('First handover regression did not pass in a fresh process')
        selected = TESTS + (MESH_TESTS + MESH_RECOVERY_TESTS + TUNNEL_TESTS if derper else [])
        result = subprocess.run([*runner[:-1], *test_env, remote,
                                 '--test-threads=1', '--include-ignored', '--skip', 'age_keys_with_go_peer', *selected],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
        text = result.stdout.decode('utf8', errors='replace').replace('\r', '')
        try:
            result.check_returncode()
            tests = checked_tests(text)
        except (subprocess.CalledProcessError, RuntimeError):
            print(text[-8000:])
            raise
        print(*tests, next(line for line in text.splitlines() if line.startswith('test result:')), sep='\n', flush=True)
        for name in selected:
            if not any(name in test for test in tests):
                raise SystemExit('Missing Android coverage for ' + name)
        if derper:
            run_derp(adb, runner, derper, ipv4)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ndk', required=True, type=Path)
    parser.add_argument('--serial', required=True, help='Android device from adb devices')
    parser.add_argument('--abi', choices=TARGETS, default='arm64-v8a')
    parser.add_argument('--derper', type=Path, help='Run two independent host-side Tailscale derper processes')
    parser.add_argument('--ipv4', type=IPv4Address, help='Device IPv4 address for direct upgrade tests')
    parser.add_argument('--emulator-snapshot-link', action='store_true',
                        help='On an isolated userdebug emulator, use su only to create a hard-link test fixture')
    args = parser.parse_args()
    if bool(args.derper) != bool(args.ipv4):
        parser.error('Use --derper and --ipv4 together')
    binary = build(args.ndk, features='tailscale' if args.derper else 'std', abi=args.abi)
    run(binary, args.serial, abi=args.abi, derper=args.derper, ipv4=args.ipv4,
        emulator_snapshot_link=args.emulator_snapshot_link)
