#!/usr/bin/env python3
"""Replay the published benchmark checks against the original records."""

import atexit
from functools import cache
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory, TemporaryFile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
HISTORY = "f08fd6d11a11d13a25adf496866370d4129021fa"
RECOVERY_REVISION = "1e7c77293d3871b64456f69530b8998734c4b67c"
RECOVERY_PATH = "benches/records/2026-12-30-recovery"
RECENT_RECORDS = ROOT / "benches" / "records" / "2026-12-30.zip"
PLATFORM_RECORDS = ROOT / "benches" / "records" / "windows-platform-access.zip"
RELAY_RECORDS = ROOT / "benches" / "records" / "windows-relay-tuning.zip"
PID_RECORDS = ROOT / "benches" / "records" / "windows-pid-routing.zip"
HISTORY_DIRECTORY = "CORDUIT_BENCHMARK_HISTORY"
SPEED_SCRIPT = "scripts/check_speed.py"
MESH_GUIDE_SCRIPT = "scripts/check_mesh_guide.py"
MESH_GUIDES = ("wiki/Paths-and-Mesh.md", "wiki/Paths-and-Mesh.zh-CN.md")
ARCHIVES = {
    HISTORY: ("benches/relay", SPEED_SCRIPT, MESH_GUIDE_SCRIPT, *MESH_GUIDES),
    RECOVERY_REVISION: (RECOVERY_PATH,),
}


@cache
def historical_root():
    if directory := os.environ.get(HISTORY_DIRECTORY):
        return Path(directory).resolve(strict=True)

    directory = TemporaryDirectory(prefix="corduit-benchmark-history-")
    atexit.register(directory.cleanup)
    for revision, paths in ARCHIVES.items():
        with TemporaryFile() as stream:
            subprocess.run(
                [
                    "git",
                    "-c",
                    "core.autocrlf=false",
                    "-c",
                    "core.eol=lf",
                    "archive",
                    "--format=tar",
                    revision,
                    *paths,
                ],
                cwd=ROOT,
                stdout=stream,
                check=True,
            )
            stream.seek(0)
            with tarfile.open(fileobj=stream) as archive:
                archive.extractall(directory.name, filter="data")
    return Path(directory.name)


def historical_relay():
    return historical_root() / "benches" / "relay"


def windows_samples(logs, rounds):
    import summarize_relay as relay

    if logs['fresh'][0] != 'tcp_mode=fresh' or any(line.startswith('tcp_mode=') for line in logs['tcp']):
        raise ValueError('wrong TCP connection mode')
    samples = {
        'tcp': relay.parse_four_tcp(logs['tcp'], rounds),
        'fresh': relay.parse_four_tcp(logs['fresh'], rounds),
        'recovery': relay.parse_four_tcp(logs['recovery'], rounds, recovery=True),
        'udp': relay.parse_four_peers(logs['udp'], rounds, 'udp'),
        'idle': relay.parse_shadowsocks_idle(logs['idle'], rounds),
        'ss2022': relay.parse_shadowsocks_idle(logs['ss2022'], rounds),
    }
    if any('failure' in row for rows in samples['recovery'].values() for row in rows):
        raise ValueError('failed recovery trial')
    groups = relay.parse(logs['route'], rounds, route_only=True)
    if len(groups) != 1:
        raise ValueError('expected one Concord version in rule comparison')
    samples['route'] = {}
    for engine, policy, row in next(iter(groups.values()))['route']:
        samples['route'].setdefault(f'{engine}-{policy}', []).append(row)
    return samples


def check_platform_trials():
    import summarize_relay as relay

    with ZipFile(PLATFORM_RECORDS) as archive:
        def lines(name):
            return archive.read(name).decode('utf-8-sig').splitlines()

        manifest = json.loads(archive.read('manifest.json'))
        digests = manifest['sha256']
        for file in archive.namelist():
            if file != 'manifest.json' and sha256(archive.read(file)).hexdigest() != digests.get(file):
                raise ValueError(f'platform record digest mismatch for {file}')
        for file in digests:
            if file.startswith(('current/', 'previous/', 'diagnostics/', 'checks/', 'workloads/')) and file not in archive.namelist():
                raise ValueError(f'missing platform record {file}')
        rounds = manifest['rounds']
        if rounds != 4:
            raise ValueError('expected four platform rounds')
        logs = {name: lines(f'current/{name}.txt') for name in manifest['modes']}
        samples = sum(line.startswith(('round=', 'protocol=route round='))
                      for group in logs.values() for line in group)
        if samples != manifest['samples']['current_trials']:
            raise ValueError('unexpected number of rotated trials')
        for name, records in logs.items():
            for line in records:
                if ' SHA-256: ' in line:
                    executable, digest = line.split(' SHA-256: ')
                    key = 'driver' if executable.startswith('Corduit ') else executable
                    if digest.lower() != digests.get(key):
                        raise ValueError(f'unexpected {executable} in {name}')
        for name in ('idle', 'ss2022'):
            if logs[name][0].split()[1] != manifest['modes'][name].split()[-1]:
                raise ValueError(f'unexpected Shadowsocks method in {name}')
        trials = windows_samples(logs, rounds)
        relay.check_process_samples(logs['tcp'], lines('current/tcp-end.csv'), lines('current/tcp-start.csv'))
        relay.check_shutdown_samples(logs['tcp'], lines('current/tcp-shutdown.csv'))
        results = json.loads(archive.read('current/medians.json'))
        for group, engines in trials.items():
            for engine, rows in engines.items():
                expected = {key: median(row[key] for row in rows) for key in rows[0]}
                if expected != results[group][engine]:
                    raise ValueError(f'median mismatch for {group}/{engine}')
        print(f'Verified {len(trials)} workloads, {samples} samples and all current medians.')


def check_relay_trials(record=RELAY_RECORDS, *, exploratory_runs=5):
    import summarize_relay as relay

    with ZipFile(record) as archive:
        def lines(name):
            return archive.read(name).decode('utf-8-sig').splitlines()

        manifest = json.loads(archive.read('manifest.json'))
        expected = manifest['sha256']
        if sorted(archive.namelist()) != sorted([*expected, 'manifest.json']):
            raise ValueError('unexpected Windows relay files')
        for name, digest in expected.items():
            if sha256(archive.read(name)).hexdigest() != digest:
                raise ValueError(f'Windows relay digest mismatch for {name}')
        results = json.loads(archive.read('medians.json'))

        def verify(group, name, samples):
            if samples.keys() != results[group][name].keys():
                raise ValueError(f'unexpected engines in {group}/{name}')
            for engine, rows in samples.items():
                actual = {key: median(row[key] for row in rows) for key in rows[0]}
                if actual != results[group][name][engine]:
                    raise ValueError(f'relay median mismatch for {name}/{engine}')
            if name in ('route', 'udp'):
                return
            key = f'{group}/{name}'
            log = lines(key + '.txt')
            conflicts = relay.check_process_samples(log, lines(key + '-end.csv'), lines(key + '-start.csv'))
            if conflicts:
                raise ValueError(f'unexpected background activity for {key}: {conflicts}')
            relay.check_shutdown_samples(log, lines(key + '-shutdown.csv'))

        final = manifest['accepted']
        if not {final, final + '-fresh'} <= results['pairs'].keys():
            raise ValueError('missing paired TCP connection mode')
        if results['pairs'].keys() != manifest['pair_rounds'].keys():
            raise ValueError('incomplete paired trial record')
        if len(results['pairs']) != exploratory_runs + 2:
            raise ValueError(f'expected {exploratory_runs} tuning runs and two confirmation runs')
        for label, rounds in manifest['pair_rounds'].items():
            log = lines(f'pairs/{label}.txt')
            if log[1].split()[-1].lower() != manifest['reference']:
                raise ValueError(f'wrong baseline in {label}')
            accepted = label in (final, final + '-fresh')
            if accepted and log[2].split()[-1].lower() != manifest['driver']:
                raise ValueError(f'wrong candidate in {label}')
            if rounds != (8 if accepted else 6):
                raise ValueError(f'wrong pair count for {label}')
            if label.endswith('-fresh') != ('reference_mode=fresh' in log[0]):
                raise ValueError(f'wrong pair connection mode in {label}')
            pair = relay.parse_tcp_pair(log, rounds)
            verify('pairs', label, pair)
            if accepted:
                rates = {}
                # parse_tcp_pair checks exactly eight 32 MiB payloads per trial.
                transferred_mib = rounds * 8 * 32
                for engine, rows in pair.items():
                    elapsed = sum(row['parallel_ns'] for row in rows)
                    rates[engine] = round(transferred_mib * 1e9 / elapsed, 2)
                print(f'{label} aggregate eight-stream MiB/s {rates}')

        logs = {name: lines(f'current/{name}.txt') for name in results['current']}
        for name, log in logs.items():
            executables = set()
            for row in log:
                if ' SHA-256: ' in row:
                    executable, digest = row.split(' SHA-256: ')
                    key = 'driver' if executable.startswith('Corduit ') else executable
                    expected = manifest['driver'] if key == 'driver' else manifest['peers'].get(key)
                    if digest.lower() != expected or key in executables:
                        raise ValueError(f'unexpected executable in {name}')
                    executables.add(key)
            required = {'tcp': 0, 'fresh': 0, 'route': 2}.get(name, 4)
            if len(executables) != required:
                raise ValueError(f'wrong executable count in {name}')
        if set(logs) != {'tcp', 'fresh', 'udp', 'recovery', 'idle', 'ss2022', 'route'}:
            raise ValueError('unexpected workload set for Windows relay')
        for name, samples in windows_samples(logs, 4).items():
            verify('current', name, samples)
        if record == PID_RECORDS:
            check_pid_acceptance(lines)
        print('Verified Windows relay pairs, four-round comparisons and medians.')


def check_pid_acceptance(lines):
    for mode in ('raw', 'socks', 'tun'):
        log = lines(f'workloads/mixed-direct-{mode}-15.txt')
        summary, = (row for row in log if row.startswith(f'mode={mode} lanes='))
        fields = dict(field.split('=', 1) for field in summary.split())
        if fields['lanes'] != '4' or fields['workload_ms'] != '15000' or int(fields['bytes']) <= 0:
            raise ValueError(f'incomplete mixed workload for {mode}')
        for request in ('short_tcp', 'dns'):
            if int(fields[request + '_ok']) <= 0 or int(fields[request + '_failed']):
                raise ValueError(f'failed {mode} {request} workload')
        rate = int(fields['bytes']) * 1000 / int(fields['elapsed_ms']) / 2**20
        print(f'{mode} four-stream mixed transfer {rate:,.2f} MiB/s')
    windows = [json.loads(row.split('=', 1)[1]) for row in log if row.startswith('wintun_io=')]
    if len(windows) != 15 or any(window['interval'][key] for window in windows for key in (
            'ingress_queue_full', 'egress_queue_full', 'driver_send_ring_full', 'driver_send_errors')):
        raise ValueError('missing samples or saturated Windows adapter')
    standard = lines('checks/live-standard.txt')
    transcript = lines('checks/live-pid4.txt')
    cases = [row for row in transcript if row.startswith('Running ')]
    if len(set(cases)) != 4 or cases != [row for row in standard if row.startswith('Running ')]:
        raise ValueError('different standard and elevated Windows case selectors')
    if sum(row.startswith('test result: FAILED.') for row in standard) != 4:
        raise ValueError('unexpected standard-token result count')
    if not any(row.startswith('Elevated=True BFE=Running') for row in transcript):
        raise ValueError('missing elevated token and BFE state')
    if sum(row.startswith('test result: ok. 1 passed;') for row in transcript) != 3:
        raise ValueError('unexpected privileged Windows result count')
    if not any('PID callout driver is not registered' in row for row in transcript):
        raise ValueError('missing Windows PID registration failure')


def main():
    check_platform_trials()
    check_relay_trials()
    check_relay_trials(PID_RECORDS, exploratory_runs=1)
    env = dict(os.environ, **{HISTORY_DIRECTORY: str(historical_root())})
    subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            "scripts",
            "-p",
            "test_*.py",
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )

    def summarize(
        path, mode, rounds, *, processes=False, shutdown=False, samples="txt"
    ):
        args = [str(path.with_suffix(".txt")), mode, "--rounds", str(rounds)]
        if processes:
            args += [
                "--start-process-log",
                str(path.with_name(f"{path.name}-starts.{samples}")),
                "--process-log",
                str(path.with_name(f"{path.name}-processes.{samples}")),
            ]
        if shutdown:
            args += [
                "--shutdown-log",
                str(path.with_name(f"{path.name}-shutdown.{samples}")),
            ]
        subprocess.run(
            [sys.executable, "-B", "scripts/summarize_relay.py", *args],
            cwd=ROOT,
            check=True,
        )

    history = historical_relay()
    prefix = "windows-x64-2026-12-"
    summarize(history / (prefix + "27-relay-followup-tcp"), "--tcp-baseline", 5)
    summarize(
        history / (prefix + "27-relay-followup-shadowsocks"), "--shadowsocks-idle", 5
    )
    summarize(
        history / (prefix + "28-prefix-index-tcp"),
        "--tcp-baseline",
        5,
        processes=True,
        shutdown=True,
    )
    summarize(history / (prefix + "28-prefix-index-udp"), "--udp-baseline", 6)
    for name in ("tcp", "tcp-repeat"):
        summarize(
            history / (prefix + f"28-tun-dns-{name}"),
            "--tcp-baseline",
            5,
            processes=True,
            shutdown=True,
        )
    summarize(
        history / (prefix + "28-tun-dns-udp"), "--udp-baseline", 6, processes=True
    )
    with TemporaryDirectory(prefix="corduit-benchmark-records-") as directory:
        with ZipFile(RECENT_RECORDS) as archive:
            archive.extractall(directory)
        for run, rounds in [
            ("run-1", 8),
            ("run-2", 8),
            ("run-3", 8),
            ("byte-budget", 6),
        ]:
            for mode in ("fresh", "reused"):
                summarize(
                    Path(directory) / "windows-tcp" / run / f"tcp-{mode}",
                    "--tcp-pair",
                    rounds,
                    processes=True,
                    shutdown=True,
                    samples="csv",
                )


if __name__ == "__main__":
    main()
