#!/usr/bin/env python3
"""Run the profile, WebAssembly or packet target with LLVM edge coverage."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "profile_roundtrip": "profile-fuzz",
    "wasm_transform": "wasm-fuzz",
    "wire_packets": "wire-fuzz",
}
FLAGS = (
    "-Cpasses=sancov-module",
    "-Cllvm-args=-sanitizer-coverage-level=3",
    "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
    "-Cllvm-args=-sanitizer-coverage-pc-table",
    "-Cllvm-args=-sanitizer-coverage-trace-compares",
)


def build(host, runtime, target):
    # --target keeps the coverage passes off build scripts and proc macros.
    env = os.environ.copy()
    encoded = env.get("CARGO_ENCODED_RUSTFLAGS")
    if encoded is None:
        encoded = "\x1f".join(env.get("RUSTFLAGS", "").split())
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(filter(None, (encoded, *FLAGS)))
    env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    env.setdefault("CARGO_INCREMENTAL", "0")
    command = [
        "cargo",
        "rustc",
        "--locked",
        "--manifest-path",
        "fuzz/Cargo.toml",
        "--target",
        host,
        "--bin",
        target,
        "--message-format=json-render-diagnostics",
    ]
    if host.endswith("-msvc"):
        # LLVM's COFF coverage counters need the section boundaries from the
        # compiler-rt archive. Link only the final executable against it.
        if runtime is None:
            arch = host.split("-")[0]
            name = f"clang_rt.asan_dynamic_runtime_thunk-{arch}.lib"
            runtime = Path(
                subprocess.check_output(
                    [env.get("CLANG", "clang"), f"--print-file-name={name}"], text=True
                ).strip()
            )
        if not runtime.is_file():
            raise ValueError(
                "Pass --runtime with the LLVM compiler-rt archive providing COFF coverage boundaries"
            )
        # COFF linkers can discard PC records separately from counters when
        # selecting among duplicate COMDATs in these large dependencies.
        for package in ("corduit", "courierust", "recurse-x"):
            command.extend(
                ["--config", f"profile.dev.package.{package}.codegen-units=1"]
            )
        command.extend(["--", f"-Clink-arg={runtime.resolve()}"])
    result = subprocess.run(
        command, cwd=ROOT, env=env, stdout=subprocess.PIPE, check=True
    )
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if (
            artifact.get("reason") == "compiler-artifact"
            and artifact["target"]["name"] == target
            and artifact.get("executable")
        ):
            return Path(artifact["executable"])
    raise ValueError(f"Cargo did not report a {target} executable")


def exercise(binary, work, runs, target, seed):
    corpus = work / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    if target == "wasm_transform":
        limit = 4096
        (corpus / "http-json").write_bytes(b'Demo/1.0 "test"\n\x00@edge')
        (corpus / "http-url").write_bytes(b"https://[::1]/path?query=\xff")
        (corpus / "module").write_bytes(
            bytes.fromhex(
                "0061736d01000000010c0260017f017f60027f7f017e03030200010503010001"
                "071e03066d656d6f7279020005616c6c6f630000097472616e73666f726d0001"
                "0a0c02040041000b05002001ad0b"
            )
        )
        for name, body in [
            ("loop", "03400c000b4200"),
            ("echo", "2001ad"),
            ("copy", "410141004101fc0a00002001ad"),
            ("trap", "00"),
        ]:
            (corpus / name).write_bytes(bytes.fromhex(body))
        (corpus / "overlap").write_bytes(
            bytes([0, 255, 7, 65, 3, 7, 128, 37, 5, 193, 42, 63])
        )
        (corpus / "table").write_bytes(
            bytes(
                [
                    0,
                    0,
                    1,
                    12,
                    2,
                    0,
                    0,
                    3,
                    3,
                    1,
                    0,
                    3,
                    1,
                    13,
                    2,
                    0,
                    4,
                    4,
                    2,
                    9,
                    0,
                    0,
                    0,
                    1,
                ]
            )
        )
    elif target == "wire_packets":
        limit = 4096
        for name, body in [
            ("ipv4", "017f0000010035"),
            ("ipv6", "04" + "00" * 15 + "0101bb"),
            ("domain", "03076578616d706c6501bb"),
            ("uot-ipv4", "007f00000100350000"),
            ("uot-ipv6", "01" + "00" * 15 + "0101bb00012a"),
            ("uot-domain", "02076578616d706c6501bb0000"),
            ("sip022-variable", "03076578616d706c6501bb00010102"),
            ("sip022-client", "00" + "00" * 7 + "640001ff017f0000010035"),
            (
                "sip022-reply",
                "01" + "00" * 7 + "82" + "07" * 8 + "000004" + "00" * 15 + "0101bb",
            ),
            ("packet-numbers", "000000018040a0005fff60000000c000ffff"),
            ("ack-gaps", "090201000101"),
            ("ack-underflow", "080201000101"),
            ("ack-contiguous", "ff" * 16),
            ("ack-sparse", "55" * 16),
            ("stream-reverse", "0f03000a0500060400000603"),
            ("stream-overlap", "0004020803000d0600030d060211ff"),
            ("udp-gap", "000203040000030200010303"),
            ("udp-sources", "05010203050102000900020401000202"),
            ("udp-retire", "0000020401000204800000000001020101010202"),
            ("tcp-wrap", "0701000702070405000402040307040807000200"),
            ("tcp-reopen", "080105000007020103010508020704080700020003000401"),
            ("tcp-dup-ack", "1000000f020f040004000400020306000601"),
            ("binding", "000100002112a442" + "00" * 12),
            ("xor", "0101000c2112a442" + "01" * 12 + "0020000800011234c0000201"),
            (
                "udp6",
                "6000000000081140"
                + "00" * 15
                + "01"
                + "00" * 15
                + "01"
                + "123400350008ed73",
            ),
            ("atomic", "11010203040506070809"),
            ("syn", "0701020304"),
            ("sstp-request", "1001000e00010001000100060001"),
            ("sstp-ack", "10010030000200010004002800000003" + "01" * 32),
            ("sstp-count", "100100080002ffff"),
            ("sstp-stream", "1000000cff03c02101010004100100080008000010000009"),
        ]:
            (corpus / name).write_bytes(bytes.fromhex(body))
    else:
        limit = 96
        (corpus / "http").write_bytes(
            bytes([48, 1, 187, 32, 0, 80, 36, 0, 42, 40, 0, 9, 44, 0, 1])
        )
        (corpus / "routes").write_bytes(
            bytes(
                [
                    0,
                    0,
                    53,
                    5,
                    1,
                    187,
                    10,
                    0,
                    1,
                    79,
                    255,
                    255,
                    81,
                    0,
                    128,
                    22,
                    0,
                    63,
                    27,
                    0,
                    0,
                    28,
                    1,
                    0,
                ]
            )
        )
        for strategy in range(8):
            (corpus / f"group-{strategy}").write_bytes(
                bytes(
                    [
                        strategy | (128 if strategy % 2 else 0),
                        1,
                        187,
                        141,
                        0,
                        53,
                        209,
                        0,
                        strategy,
                    ]
                )
            )
    command = [
        binary,
        corpus,
        f"-runs={runs}",
        f"-seed={seed}",
        f"-max_len={limit}",
        "-rss_limit_mb=2048",
        "-timeout=30",
    ]
    with subprocess.Popen(
        command, cwd=work, stderr=subprocess.PIPE, text=True, errors="replace"
    ) as process:
        check_run(process, runs)


def check_run(process, runs):
    """Stream diagnostics and verify both instrumentation and completion."""
    counters = pcs = coverage = completed = 0
    for line in process.stderr:
        sys.stderr.write(line)
        if match := re.search(r"\((\d+) inline 8-bit counters\)", line):
            counters = int(match[1])
        if match := re.search(r"\((\d+) PCs\)", line):
            pcs = int(match[1])
        if match := re.match(r"^#(\d+)\s+DONE\b.*?\bcov:\s*(\d+)\b", line):
            completed, coverage = map(int, match.groups())
    if status := process.wait():
        raise subprocess.CalledProcessError(status, process.args)
    if not counters or pcs != counters or not coverage or completed < runs:
        raise ValueError(
            f"Expected matching coverage tables and at least {runs} runs, "
            f"got counters={counters}, PCs={pcs}, coverage={coverage}, runs={completed}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=512)
    parser.add_argument("--seed", type=int, default=20261224)
    parser.add_argument("--target", choices=TARGETS, default="profile_roundtrip")
    parser.add_argument("--work", type=Path)
    parser.add_argument(
        "--runtime", type=Path, help="MSVC compiler-rt coverage thunk archive"
    )
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    if not 1 <= args.seed <= 4294967295:
        parser.error("--seed must be a nonzero 32-bit unsigned integer")
    try:
        version = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
        host = next(
            line[6:] for line in version.splitlines() if line.startswith("host: ")
        )
        work = args.work or ROOT / "target" / TARGETS[args.target]
        exercise(
            build(host, args.runtime, args.target),
            work.resolve(),
            args.runs,
            args.target,
            args.seed,
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{args.target} check failed. {error}\n")


if __name__ == "__main__":
    main()
