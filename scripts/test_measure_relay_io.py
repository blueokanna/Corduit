"""Verify paired CPU and latency samples without requiring a Windows host."""

import json
import errno
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import socket
from statistics import median
import unittest
from unittest.mock import Mock, patch

import compare_relay_reads as reads
import measure_relay_io as relay
import measure_relay_openings as openings
from benchmark_records import historical_relay


ARCHIVE = historical_relay()


class RelayIo(unittest.TestCase):
    @staticmethod
    def example():
        header = dict(reference='a' * 64, candidate='b' * 64, server=relay.SERVER_HASH,
                      proxy_mask=255, driver_mask=65280, connections=relay.CONNECTIONS,
                      echoes=relay.ECHOES, bulk_bytes=relay.BLOCK * relay.BLOCKS)
        rows = [json.dumps(header)]
        for n, method, engine in relay.order(2):
            stages = {}
            for key in relay.STAGES:
                count = {'connect': relay.CONNECTIONS, 'resume': relay.CONNECTIONS, 'echo': relay.ECHOES}.get(key, 0)
                stages[key] = dict(cycles=1000 if engine == 'reference' else 900, cpu_ns=0, elapsed_ns=2_000_000,
                                   samples_ns=list(range(1, count + 1)))
            boundary = dict(stamp=f'2026-12-28T00:0{n}:00+08:00', tools=['cargo', 'rustc'])
            rows.append(json.dumps(dict(round=n, method=method, engine=engine, start=boundary, end=boundary,
                                        stages=stages, exit=0)))
        return rows

    def test_workload_has_paired_launch_orders_and_separate_latency_distributions(self):
        lines = self.example()
        _, rows = relay.parse(lines, 2)
        self.assertEqual([r['engine'] for r in rows[::2]], ['reference'] * 3 + ['candidate'] * 3)
        self.assertEqual(relay.percentile(rows[0]['stages']['resume'], 99), 127)
        self.assertEqual(relay.percentile(rows[0]['stages']['echo'], 99), 1014)
        new_header = dict(json.loads(lines[0]), client_connect=relay.CLIENT_CONNECT)
        self.assertEqual(relay.parse([json.dumps(new_header), *lines[1:]], 2)[0], new_header)
        new_header['client_connect'] = 'unknown'
        with self.assertRaises(ValueError):
            relay.parse([json.dumps(new_header), *lines[1:]], 2)
        with patch('builtins.print') as output:
            relay.report(rows)
        output.assert_any_call('direct with compiler or VM observations in 4/4 trials')
        output.assert_any_call('  connect cycles candidate wins 2/2 first 1/1 second 1/1')
        output.assert_any_call('  resume p99 candidate wins 0/2 first 0/1 second 0/1')

    def test_incomplete_corrupt_or_reordered_trials_are_rejected(self):
        lines = self.example()
        invalid = [lines[:-1], [lines[0], lines[2], lines[1], *lines[3:]]]
        for index, old, replacement in [
            (0, '"proxy_mask": 255', '"proxy_mask": 65535'), (0, '"a' + 'a' * 63, '"b' + 'b' * 63),
            (1, '"round": 1', '"round": true'), (1, '"exit": 0', '"exit": 1'),
            (1, '"cycles": 1000', '"cycles": 1000, "cycles": 1000'),
            (2, '"cycles": 900', '"cycles": -1'), (2, '"elapsed_ns": 2000000', '"elapsed_ns": 1'),
            (1, '"samples_ns": [1, 2,', '"samples_ns": [2,'), (1, '"rustc"', '"unknown"'),
            (3, 'T00:01:00', 'T00:00:00'), (1, '+08:00', ''), (1, '"echo":', '"unknown":')]:
            changed = lines.copy()
            changed[index] = lines[index].replace(old, replacement, 1)
            self.assertNotEqual(lines[index], changed[index])
            invalid.append(changed)
        for i, changed in enumerate(invalid):
            with self.subTest(index=i), self.assertRaises(ValueError):
                relay.parse(changed, 2)

    def test_payload_check_detects_truncation_and_preserves_the_next_byte(self):
        left, right = socket.socketpair()
        with left, right:
            left.settimeout(2)
            right.settimeout(2)
            left.sendall(b'abc')
            left.shutdown(socket.SHUT_WR)
            self.assertEqual(relay.receive(right, 2), b'ab')
            self.assertEqual(relay.receive(right, 1), b'c')
            with self.assertRaises(EOFError):
                relay.receive(right, 1)

    def test_process_io_calibration_is_not_a_winsock_read_count(self):
        path = ARCHIVE / 'windows-x64-2026-12-28-flow-io-calibration.jsonl'
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         '15b6db1748b734aaf4773ad844c262789cfa67f3d83a46ae48d1b3429e81b543')
        lines = path.read_text(encoding='utf-8').splitlines()
        header, *rows = map(json.loads, lines)
        self.assertEqual([header[k] for k in ('connections', 'echoes', 'bulk_bytes')], [4, 32, 131072])
        self.assertEqual([(r['round'], r['method'], r['engine']) for r in rows], list(relay.order(1)))
        for row in rows:
            self.assertEqual(row['exit'], 0)
            self.assertEqual(set(row['stages']), set(relay.STAGES))
            for data in row['stages'].values():
                self.assertGreater(data['elapsed_ns'], 0)
                self.assertEqual((data['reads'], data['writes']), (0, 0))
        with self.assertRaises(ValueError):
            relay.parse(lines, 1)

    def test_framing_stages_include_slow_connections_and_both_launch_orders(self):
        path = ARCHIVE / 'windows-x64-2026-12-28-flow-framing-io.jsonl'
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'ecfaf27eb704905462cfc34f68dc48a4d6f7ccff82fab1d0a3bfd4195ca8590d')
        header, rows = relay.parse(path.read_text(encoding='utf-8').splitlines(), 6)
        self.assertEqual((header['proxy_mask'], header['driver_mask']), (255, 65280))
        self.assertEqual(header['reference'], 'a693dae28465115b804e9c2986604d6a243e836ae4d54cc458d3306112cc5c9b')
        self.assertEqual(header['candidate'], '2208a8eba65a659524d1345ed60d7dc912dcf1b9467fad16d12adc6f6814093a')
        for row in rows:
            for boundary in ('start', 'end'):
                self.assertEqual(set(row[boundary]['tools']), {'cargo', 'rustc'})
            for stage in row['stages'].values():
                self.assertGreater(stage['cycles'], 0)
        self.assertEqual(sum(len(s['samples_ns']) for row in rows for s in row['stages'].values()), 46080)
        for method, p99, rates in [
            ('direct', [(16794.8, 16727.7), (348.5, 328.75), (164.8, 146.7)],
             [(241.52, 337.98), (269.72, 371.22)]),
            ('aes-128-gcm', [(17257.5, 24409), (544.2, 534), (224.8, 206.85)],
             [(272.15, 276.08), (291.2, 283.86)]),
            ('2022-blake3-aes-128-gcm', [(23403.35, 17197.3), (523.15, 461.75), (261.8, 216.45)],
             [(356.9, 443.17), (267.43, 230.16)]),
        ]:
            for pos, engine in enumerate(relay.ENGINES):
                stages = [r['stages'] for r in rows if r['engine'] == engine and r['method'] == method]
                for key, expected in zip(('connect', 'resume', 'echo'), p99, strict=True):
                    self.assertEqual(median(relay.percentile(r[key], 99) for r in stages) / 1000, expected[pos])
                for key, expected in zip(('upload', 'download'), rates, strict=True):
                    self.assertAlmostEqual(192e9 / sum(r[key]['elapsed_ns'] for r in stages), expected[pos], places=2)
        with patch('builtins.print') as output:
            relay.report(rows)
        output.assert_any_call('  echo cycles candidate wins 5/6 first 2/3 second 3/3')
        output.assert_any_call('  download elapsed_ns candidate wins 2/6 first 0/3 second 2/3')

    def test_opening_diagnostics_include_the_plain_loopback_control(self):
        path = ARCHIVE / 'windows-x64-2026-12-28-flow-openings.jsonl'
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'b91359b083543cc3d487041d17883cf0d932a1c4e7979fa0c1753c5bb4efca80')
        lines = path.read_text(encoding='utf-8').splitlines()
        header, rows = openings.parse(lines)
        self.assertEqual(header['columns'], openings.STAGES)
        self.assertEqual([r['name'] for r in rows], ['tcp', 'guarded', 'framing', 'framing', 'guarded', 'tcp'])
        for row, count in zip(rows, [111, 123, 113, 123, 101, 85], strict=True):
            for stage in ('start', 'end'):
                self.assertEqual(set(row[stage]['tools']), {'cargo', 'qemu-system-x86_64', 'rustc'})
            slow = [sum(s) > 10_000_000 for s in row['samples_ns']]
            self.assertEqual(sum(slow), count)
            self.assertEqual(slow, [s[0] > 10_000_000 for s in row['samples_ns']])
        for bad in (lines[:-1], [lines[0], lines[2], lines[1], *lines[3:]],
                    [json.dumps(dict(header, columns=openings.SPLIT)), *lines[1:]]):
            with self.assertRaises(ValueError):
                openings.parse(bad)
        rows[0]['samples_ns'][0][0] = -1
        with self.assertRaises(ValueError):
            openings.parse([lines[0], json.dumps(rows[0]), *lines[2:]])

    def test_timed_client_connect_includes_slow_samples_below_the_stage_threshold(self):
        path = ARCHIVE / 'windows-x64-2026-12-28-flow-openings-split.jsonl'
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'c6c7961f1dcb1b6f9976992d3926d4a6cd032129252f78cbb622cd5f1984e085')
        header, rows = openings.parse(path.read_text(encoding='utf-8').splitlines())
        self.assertEqual(header['columns'], openings.SPLIT)
        for row, total, connect in zip(rows, (52, 88, 118, 107, 94, 87), (51, 88, 118, 107, 93, 87), strict=True):
            samples = row['samples_ns']
            self.assertEqual(sum(sum(s) > 10_000_000 for s in samples), total)
            self.assertEqual(sum(s[2] > 10_000_000 for s in samples), connect)
            self.assertLess(max(max(s[:2]) for s in samples), 10_000_000)
            self.assertLess(max(sum(s[3:]) for s in samples), 10_000_000)
            for stage in ('start', 'end'):
                self.assertEqual(set(row[stage]['tools']), {'cargo', 'qemu-system-x86_64', 'rustc'})

    def test_nonblocking_connection_tails_include_work_after_the_writable_event(self):
        path = ARCHIVE / 'windows-x64-2026-12-28-flow-openings-nonblocking.jsonl'
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         'dfa7168d084169503f74be1f6abd01242c9f8d71d2eb8f9467cae2bc112dc1e6')
        header, rows = openings.parse(path.read_text(encoding='utf-8').splitlines())
        self.assertEqual(header['columns'], openings.NONBLOCKING)
        expected = ((43, 43, 0), (11, 3, 8), (1, 0, 0), (0, 0, 0), (0, 0, 0), (2, 2, 0))
        for row, counts in zip(rows, expected, strict=True):
            samples = row['samples_ns']
            self.assertEqual((sum(sum(s) > 10_000_000 for s in samples),
                              sum(s[4] > 10_000_000 for s in samples),
                              sum(s[9] > 10_000_000 for s in samples)), counts)
            for stage in ('start', 'end'):
                self.assertEqual(set(row[stage]['tools']), {'cargo', 'qemu-system-x86_64', 'rustc'})
        self.assertEqual(max(s[3] for row in rows for s in row['samples_ns']), 233_000)
        self.assertEqual(max(sum(s) for s in rows[1]['samples_ns']), 204_362_900)

    def test_socket_setup_breakdown_still_verifies_both_bytes(self):
        for columns, count in ((openings.STAGES, 7), (openings.SPLIT, 9), (openings.NONBLOCKING, 11),
                               (openings.COMPLETION_SPLIT, 13), (openings.WINSOCK_SELECT, 7)):
            with ExitStack() as stack:
                target = stack.enter_context(relay.listener())
                times = openings.opening(stack, None, target, 31, columns)
                self.assertEqual(len(times), count)
                self.assertTrue(all(t >= 0 for t in times))
                self.assertGreater(sum(times), 0)

    def test_writable_socket_requires_successful_connect_and_the_expected_peer(self):
        address = ('127.0.0.1', 1)
        sock = Mock()
        sock.getpeername.return_value = address
        sock.connect_ex.return_value = errno.EINPROGRESS
        with patch.object(openings.select, 'select', return_value=([], [], [])) as wait:
            with self.assertRaises(TimeoutError):
                openings.finish_connect(sock, address, [])
            wait.return_value = ([], [sock], [sock])
            sock.getsockopt.return_value = errno.ECONNREFUSED
            with self.assertRaises(ConnectionRefusedError):
                openings.finish_connect(sock, address, [])
            sock.getsockopt.return_value = 0
            with self.assertRaises(ValueError):
                openings.finish_connect(sock, ('127.0.0.1', 2), [])
            sock.connect_ex.return_value = 0
            wait.reset_mock()
            with patch.object(openings, 'perf_counter_ns', side_effect=[1, 2, 3, 4]):
                times = []
                openings.finish_connect(sock, address, times, split_status=True)
            self.assertEqual(times, [1, 2, 3, 4])
            wait.assert_not_called()
            sock.settimeout.assert_called_once_with(10)

    def test_windows_driver_opens_writable_socket_without_reading_socket_error(self):
        client = Mock()
        client.connect_ex.return_value = 10035  # WSAEWOULDBLOCK
        with (
            patch.object(relay.socket, 'socket', return_value=client),
            patch.object(relay.os, 'name', 'nt'),
            patch.object(relay.select, 'select', return_value=([], [client], [])),
        ):
            self.assertIs(relay.connect_loopback(12345), client)
        client.connect_ex.assert_called_once_with((relay.HOST, 12345))
        client.settimeout.assert_called_once_with(10)
        client.getsockopt.assert_not_called()
        client.close.assert_not_called()

    def test_windows_driver_closes_socket_after_failed_or_timed_out_connect(self):
        client = Mock()
        client.connect_ex.return_value = 10035
        client.getsockopt.return_value = errno.ECONNREFUSED
        with (
            patch.object(relay.socket, 'socket', return_value=client),
            patch.object(relay.os, 'name', 'nt'),
            patch.object(relay.select, 'select', return_value=([], [], [client])) as readiness,
        ):
            with self.assertRaises(ConnectionRefusedError):
                relay.connect_loopback(12345)
            client.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_ERROR)
            client.close.assert_called_once()
            readiness.return_value = ([], [], [])
            with self.assertRaises(TimeoutError):
                relay.connect_loopback(12345)
        self.assertEqual(client.close.call_count, 2)
        client.settimeout.assert_not_called()

    def test_read_counter_rejects_mixed_or_incomplete_sources_and_paths(self):
        lines = [f'module_sha256={sha256(reads.module()).hexdigest()}']
        for i, name in enumerate(reads.BUILDS):
            lines.append(f'program={name} original_sha256={2*i:064x} instrumented_sha256={2*i+1:064x}')
            lines.extend(f'path={key} samples=128 reads={256 // (1 + i)}' for key in reads.CASES)
        self.assertEqual(reads.parse(lines), {key: [256, 128] for key in reads.CASES})
        for index, replacement in [(0, 'module_sha256=' + 'a' * 64), (1, lines[7]), (2, lines[3]),
                                   (7, lines[7].replace(f'{2:064x}', f'{1:064x}')),
                                   (8, lines[8].replace('samples=128', 'samples=64')),
                                   (9, lines[9].replace('reads=128', 'reads=127'))]:
            changed = lines.copy()
            changed[index] = replacement
            with self.subTest(index=index), self.assertRaises(ValueError):
                reads.parse(changed)
        with self.assertRaises(ValueError):
            reads.parse(lines[:-1])

    def test_fully_queued_tcp_reads_cover_both_address_families_and_codecs(self):
        path = ARCHIVE / 'windows-x64-2026-12-28-flow-framing-reads.txt'
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         '3591508dc3ebbae5f8c8cd7e7584fb822d5172215201bf313dc7a3d34c97630f')
        counts = reads.parse(path.read_text(encoding='utf-8').splitlines())
        self.assertEqual(counts, {'ipv4': [512, 384], 'ipv6': [512, 384], 'domain': [768, 384],
                                  'aead2017': [256, 128], 'sip022': [256, 128]})
