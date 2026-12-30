"""Run the local Corduit CI checks. Use --list or --filter to select checks."""

import argparse
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
MSRV = '1.95.0'
FEATURES = ('sstp-core', 'ip-tunnel', 'sstp', 'quic', 'tuic', 'hysteria', 'hysteria2')


def commands(windows):
    yield 'stable', 'tree --locked --manifest-path fuzz/Cargo.toml --depth 1'
    yield 'stable', 'clippy --locked --workspace --all-targets --all-features -- -D warnings'
    yield 'stable', 'fmt --all -- --check'
    yield 'stable', 'test --locked --no-default-features --test module_layers'
    yield 'stable', 'test --locked --workspace --all-features'
    yield 'stable', 'test --locked --workspace'
    yield 'stable', 'doc --locked --workspace --no-deps --all-features'
    for feature in FEATURES:
        yield 'stable', f'check --locked --no-default-features --features {feature} --lib'

    if not windows:
        yield 'stable', 'check --locked --no-default-features --features std'
        yield 'stable', 'check --locked --no-default-features'
        return

    yield 'stable', 'check --locked --workspace --all-targets'
    for target in ('x86_64-unknown-linux-gnu', 'x86_64-apple-darwin'):
        yield 'stable', f'check --locked --workspace --all-targets --target {target}'
    for example in ('minimal', 'typed_config', 'routing_modes', 'json_api', 'rpc_server', 'providers'):
        yield 'stable', f'run --locked --example {example}'
    check_all = 'check --locked --workspace --all-targets --all-features'
    linux = '--target x86_64-unknown-linux-gnu'
    yield MSRV, check_all
    yield MSRV, f'{check_all} {linux}'
    yield MSRV, 'test --locked --workspace --all-features'
    yield 'stable', f'{check_all} {linux}'
    yield 'stable', f'check --locked --no-default-features --features std {linux}'
    yield 'stable', 'test --locked --workspace --no-default-features --features std'
    yield 'stable', f'check --locked --no-default-features {linux}'
    for target in ('aarch64-linux-android', 'x86_64-linux-android', 'aarch64-apple-ios'):
        yield 'stable', f'check --locked --workspace --target {target}'


def cargo_environment(windows, toolchain):
    env = dict(os.environ, RUSTFLAGS='-D warnings', RUSTDOCFLAGS='-D warnings')
    if not windows:
        env.setdefault('CARGO_TARGET_DIR', str(Path.home() / 'corduit-target'))
        return ['cargo'], env
    # Use binaries from the selected rustup installation even when PATH also
    # contains a separate Rust installation.
    bin_dir = Path(subprocess.check_output(
        ['rustup', 'which', '--toolchain', toolchain, 'cargo'], cwd=ROOT, text=True,
    ).strip()).parent
    for tool in ('rustc', 'rustdoc', 'rustfmt'):
        path = bin_dir / f'{tool}.exe'
        if path.is_file():
            env[tool.upper()] = str(path)
    env['PATH'] = str(bin_dir) + os.pathsep + env['PATH']
    return [str(bin_dir / 'cargo.exe')], env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--filter', default='', help='case-insensitive substring of the check name')
    parser.add_argument('--log', type=Path, default=os.environ.get('CI_LOCAL_LOG'))
    parser.add_argument('--list', action='store_true', help='list the selected checks without running them')
    args = parser.parse_args()
    windows = sys.platform == 'win32'
    if not windows and sys.platform != 'linux':
        parser.error('Run the local CI checks on Windows or Linux')
    selected = [(toolchain, command) for toolchain, command in commands(windows)
                if args.filter.casefold() in f'{toolchain} {command}'.casefold()]
    if not selected:
        parser.error(f'No CI checks match {args.filter!r}')
    if args.list:
        for toolchain, command in selected:
            print(f'[{toolchain}] cargo {command}')
        return 0

    log_path = args.log or Path('target') / f'ci-local-{os.getpid()}.log'
    log_path = ROOT / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    environments = {}
    failed = False
    with log_path.open('w', encoding='utf-8') as log:
        for toolchain, command in selected:
            heading = f'[{toolchain}] cargo {command}'
            print(heading, flush=True)
            print(f'=== {heading} ===', file=log, flush=True)
            try:
                if toolchain not in environments:
                    environments[toolchain] = cargo_environment(windows, toolchain)
                cargo, env = environments[toolchain]
                result = subprocess.run([*cargo, *command.split()], cwd=ROOT, env=env,
                                        stdout=log, stderr=subprocess.STDOUT)
                success = result.returncode == 0
            except (OSError, subprocess.SubprocessError) as error:
                print(error, file=log)
                success = False
            print('OK' if success else 'FAILED', file=log, flush=True)
            failed |= not success
    print(f'Log written to {log_path}')
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
