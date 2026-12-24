"""Check published relay measurements and the rejection of incomplete trials."""

from pathlib import Path
import unittest

from summarize_relay import parse


def log(name):
    path = Path(__file__).resolve().parents[1] / 'benches' / 'relay' / f'windows-x64-2026-12-25-{name}.txt'
    return path.read_text(encoding='utf-8-sig').splitlines()


class RelayLogs(unittest.TestCase):
    def test_published_workloads(self):
        for name, routes in [('concord-paired', False), ('policies', True), ('network', True)]:
            lines = log(name)
            rows = parse(lines, 8, require_routes=routes)
            releases = {'v0.1.1+3'} if name == 'network' else {'v0.1.0+3', 'v0.1.1+3'}
            self.assertEqual(set(rows), releases)
            for version in releases:
                header = next(line for line in log('policies') if line.startswith(f'Concord {version} SHA-256:'))
                self.assertIn(header, lines)
            for group in rows.values():
                self.assertEqual(len(group['udp']), 16)
                self.assertEqual(len(group['tcp']), 16)
                self.assertEqual(len(group.get('route', [])), 32 if routes else 0)

    def test_excludes_diagnostic_timing_from_formal_trials(self):
        for protocol, field in [('tcp', 'stream_0_ns'), ('route', 'p99_total_ns')]:
            lines = log('network')
            index = next(i for i, line in enumerate(lines) if line.startswith(f'protocol={protocol} '))
            lines[index] += f' {field}=1000'
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, 'diagnostic'):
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
