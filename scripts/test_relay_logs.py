"""Check published relay measurements and the rejection of incomplete trials."""

from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import compare_quic_datagrams
import compare_quic_receive
import compare_solidtcp
from summarize_relay import check_samples, parse, parse_four_tcp


def log_path(name, extension='txt'):
    return Path(__file__).resolve().parents[1] / 'benches' / 'relay' / f'windows-x64-2026-12-25-{name}.{extension}'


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
