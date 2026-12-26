"""Run the metered HTTP WASM guest and optional offline replays on an ARM64 Android device."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from check_android_runtime import ROOT, build, device_directory
from check_response_replays import GUEST, REPLAY_TESTS, action_evidence, build_guest, check_inputs
from prepare_loon_corpus import PLUGINS


NAMESPACE = 'engine::inbound::mitm::policy::response_tests::'
BUDGET = [
    'compiled_response_guest_runs_in_the_metered_engine',
    'compiled_response_guest_qx_applet_scans_large_strings_within_budget',
    'compiled_response_guest_ad_codes_fit_the_body_budget_and_preserve_wire_numbers',
    'compiled_response_guest_nested_feeds_preserve_source_bytes_at_the_body_cap',
    'compiled_response_guest_skips_unrelated_dense_rpc_payloads_before_decoding',
    'compiled_response_guest_payload_limits_and_recovery',
    'compiled_response_guest_binary_preserves_opaque_bytes_and_recovers_at_the_limit',
    'host_supplied_clash_qx_catalog::compiled_response_guest_rail_analyzes_only_the_reviewed_post',
    'host_supplied_clash_qx_catalog::compiled_response_guest_subtitle_timing_and_recovery',
    'host_supplied_clash_qx_catalog::compiled_response_guest_wechat_confirmation_limits',
    'host_supplied_clash_qx_catalog::compiled_response_guest_zhihu_large_article_and_recovery',
    'response_filter_without_html_preserves_html_pages',
]
SURGE = {
    '/m/xiaocanpure.sgmodule': '8cada81dd2992d578ee063d99d12f61ab17790eb6b54b2db25aa83b16f74102d',
    '/m/amappure.sgmodule': '72c3edf951abb4dabd3f70766bbdfc784d479e6dda2f2cf9ca3e4c05bb863eb3',
    '/m/xianyupure.sgmodule': 'b5ad74a08fdf0ac44983e4cd8040b547daf381e0bec2d05a7e77298806028672',
    '/m/xiaohongshu-adblock.sgmodule': '614b95ec34ef795ad18526dff0ccf1d4d020e60e3ef14352b4803ffe692dde26',
}


def surge_subset(snapshot):
    # Send only the four pinned public declarations used by the Rust tests.
    selected = {}
    for path, status, text in json.loads(snapshot.read_bytes()):
        if path in SURGE:
            if path in selected or status != 200 or hashlib.sha256(text.encode()).hexdigest() != SURGE[path]:
                raise ValueError(f'Invalid Surge declaration for {path}')
            selected[path] = text
    if selected.keys() != SURGE.keys():
        raise ValueError('Incomplete Surge snapshot')
    return json.dumps([[path, 200, selected[path]] for path in SURGE], ensure_ascii=False).encode()


def checked_run(command, tests):
    result = subprocess.run([*command, '--ignored', '--exact', '--test-threads=1', '--show-output',
                             '--color=never', *tests], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=300)
    text = result.stdout.decode('utf8').replace('\r', '')
    print(text, end='')
    result.check_returncode()
    executed = re.findall(r'^test ([\w:]+) \.\.\. ok$', text, re.M)
    summaries = re.findall(r'^test result: (.*)$', text, re.M)
    if (not tests or sorted(executed) != sorted(tests) or len(summaries) != 1 or
            not summaries[0].startswith(f'ok. {len(tests)} passed; 0 failed; 0 ignored;')):
        raise ValueError('Unexpected Android test selection or incomplete output')
    return text


def run(serial, binary, guest, no_html, *, clash=None, loon=None, surge=None):
    with TemporaryDirectory() as staging:
        files = {'tests': binary, 'filter.wasm': guest, 'no-html.wasm': no_html}
        tests = BUDGET.copy()
        if clash:
            files['catalog.json'] = Path(staging) / 'catalog.json'
            pairs = check_inputs(clash / 'clash-module-index.html', clash / 'catalog-corpus.json',
                                 subset=files['catalog.json'])
        if loon:
            files.update({name: loon / name for name in PLUGINS})
            tests.append('archived_loon_plugins_dispatch_static_actions_and_compiled_guests')
        if surge:
            files['surge.json'] = Path(staging) / 'surge.json'
            files['surge.json'].write_bytes(surge_subset(surge))
            tests += ['archived_surge_modules_run_compiled_http_guests_in_scoped_exchanges',
                      'archived_xianyu_dispatches_both_phases_with_binding_local_preferences',
                      'archived_xiaocan_requires_reviewed_method_and_answers_only_matching_gate_requests']
        digests = {}
        for name, path in files.items():
            with path.open('rb') as stream:
                digests[name] = hashlib.file_digest(stream, 'sha256').hexdigest()
            if name in PLUGINS and digests[name] != PLUGINS[name][2]:
                raise ValueError(f'Unverified replay data for {name}')
        if digests['filter.wasm'] == digests['no-html.wasm']:
            raise ValueError('Expected separate WASM builds with and without HTML')
        with device_directory(serial) as (adb, tmp):
            shell = [*adb, 'shell']
            for name, path in files.items():
                subprocess.run([*adb, 'push', str(path), f'{tmp}/{name}'], check=True, timeout=120,
                               stdout=subprocess.DEVNULL)
            lines = subprocess.check_output([*shell, 'sha256sum', *(f'{tmp}/{n}' for n in files)],
                                            text=True, timeout=60).splitlines()
            if [line.split() for line in lines] != [[digests[n], f'{tmp}/{n}'] for n in files]:
                raise ValueError('Android file digests differ from the host')
            print('Verified Android files', json.dumps(digests, sort_keys=True))
            subprocess.run([*shell, 'chmod', '700', f'{tmp}/tests'], check=True, timeout=30)
            env = [*shell, f'TMPDIR={tmp}', 'RUST_MIN_STACK=8388608', f'CORDUIT_RESPONSE_WASM={tmp}/filter.wasm',
                   f'CORDUIT_RESPONSE_NO_HTML={tmp}/no-html.wasm', f'CORDUIT_LOON_DIR={tmp}',
                   f'CORDUIT_SURGE_SNAPSHOT={tmp}/surge.json']
            checked_run([*env, f'{tmp}/tests'], [NAMESPACE + name for name in tests])
            if clash:
                output = checked_run([*env, f'CORDUIT_CLASH_CORPUS={tmp}/catalog.json',
                                      'CORDUIT_REPORT_HTTP_SCRIPTS=1', f'{tmp}/tests'], REPLAY_TESTS)
                changes, redirects = action_evidence(output, pairs, REPLAY_TESTS)
                print(json.dumps({'body_pairs': len(changes - redirects), 'redirect_pairs': len(redirects),
                                  'identifiers': len({url for _, url in changes}),
                                  'documents': len({key for key, _ in changes})}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ndk', required=True, type=Path)
    parser.add_argument('--serial', required=True, help='ARM64 device from adb devices')
    parser.add_argument('--clash', type=Path, help='Directory from prepare_clash_corpus.py')
    parser.add_argument('--loon', type=Path, help='Directory from prepare_loon_corpus.py')
    parser.add_argument('--surge', type=Path, help='Public module snapshot in CORDUIT_SURGE_SNAPSHOT format')
    args = parser.parse_args()
    wasm = build_guest(GUEST / 'target')
    minimal = build_guest(ROOT / 'target/no-html', html=False)
    runner = build(args.ndk, features='tls-mitm', release=True)
    run(args.serial, runner, wasm, minimal, clash=args.clash, loon=args.loon, surge=args.surge)
