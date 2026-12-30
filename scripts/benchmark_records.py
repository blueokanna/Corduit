#!/usr/bin/env python3
"""Replay the published benchmark checks against the original records."""

import atexit
from functools import cache
import os
from pathlib import Path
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


def main():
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
