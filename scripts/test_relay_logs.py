"""Check published relay measurements and the rejection of incomplete trials."""

from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import unittest
from unittest.mock import patch

import compare_quic_datagrams
import compare_quic_receive
import compare_solidtcp
from summarize_relay import (RECOVERY_TIMES, check_process_samples, check_samples, check_shutdown_samples, parse, parse_five_tcp,
                             parse_four_tcp, parse_parallel_trace, parse_shadowsocks_idle, parse_tcp_pair,
                             report_launch_order, report_process_sensitivity, report_round_sensitivity, winning_rounds)


def log_path(name, extension='txt', date='2026-12-25'):
    return Path(__file__).resolve().parents[1] / 'benches' / 'relay' / f'windows-x64-{date}-{name}.{extension}'


def log(name, extension='txt'):
    return log_path(name, extension).read_text(encoding='utf-8-sig').splitlines()


def driver(name):
    return next(line.split()[-1] for line in log(name) if line.startswith('Corduit server and'))


class RelayLogs(unittest.TestCase):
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
