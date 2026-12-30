#!/usr/bin/env python3
"""Validate the committed dependency policy using Python 3.11 or newer."""

import re
import sys
import tomllib
from pathlib import Path
from subprocess import check_output

# Keep the reviewed names independent of the manifests and lockfiles under
# review. Each guest and the fuzz harness have separate direct dependencies.
DIRECT = frozenset('''
    brotli-decompressor bytes courierust curve25519-dalek dashmap fastun flate2
    getrandom ipnet jni libc mach2 ml-kem nextjson parking_lot proptest recurse-x regex
    regex-automata regex-syntax ring roxmltree rustbinary smoltcp socket2 sysinfo
    tempfile thiserror tracing tracing-android tracing-subscriber windows
    wintun-bindings xxhash-rust zeroize
'''.split())
PACKAGES = DIRECT.union('''
    aho-corasick alloc-no-stdlib alloc-stdlib android_log-sys android_system_properties
    autocfg bitflags byteorder cc cfg-if chacha20 cmov core_detect cpufeatures
    crossbeam-utils crypto-common ctutils curve25519-dalek-derive defmt defmt-macros
    defmt-parser digest errno fastrand fiat-crypto find-msvc-tools fnv hash32 hashbrown
    heapless html5gum hybrid-array jni-macros jni-sys jni-sys-macros keccak kem
    lazy_static libloading linux-raw-sys lock_api log managed matchers memchr
    module-lattice nextjson-derive ntapi nu-ansi-term num-traits
    objc2-core-foundation objc2-io-kit once_cell parking_lot_core pin-project-lite
    proc-macro2 quick-error quote r-efi rand rand_core rand_xorshift redox_syscall
    rustc_version rustix rusty-fork scopeguard semver sha3 shake sharded-slab shlex
    simd_cesu8 simdutf8 smallvec sponge-cursor stable_deref_trait subtle syn thiserror-impl
    thread_local tracing-attributes tracing-core tracing-log typenum tzcraft unarray
    unicode-ident untrusted valuable wait-timeout wasi winapi winapi-i686-pc-windows-gnu
    winapi-x86_64-pc-windows-gnu windows-collections windows-core windows-future
    windows-implement windows-interface windows-link windows-numerics windows-reference
    windows-result windows-strings windows-sys windows-targets windows-threading windows-time
    windows_aarch64_gnullvm windows_aarch64_msvc windows_i686_gnu windows_i686_gnullvm
    windows_i686_msvc windows_x86_64_gnu windows_x86_64_gnullvm windows_x86_64_msvc zlib-rs
'''.split())
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
ALLOWED = {
    Path('Cargo.toml'): DIRECT,
    Path('scripts/profile-policy/Cargo.toml'): {'nextjson'},
    Path('scripts/response-filter/Cargo.toml'): {'html5gum', 'nextjson'},
    Path('scripts/traffic-panel/Cargo.toml'): {'nextjson'},
    Path('fuzz/Cargo.toml'): {'bytes', 'corduit'},
}


def forbidden(part: str) -> bool:
    return part.casefold().replace('-', '').replace('_', '') in {'vendor', 'vendored', 'thirdparty'}


def dependency_errors(root: Path, paths: list[Path]) -> tuple[list[str], int, int]:
    errors = []
    packages = 0
    manifests = {path for path in paths if path.name == 'Cargo.toml'}
    locks = {path for path in paths if path.name == 'Cargo.lock'}
    local = set()
    for path in manifests:
        manifest = tomllib.loads((root / path).read_text(encoding='utf-8'))
        if path not in ALLOWED:
            errors.append(f'{path} has no reviewed dependency list')
        if 'patch' in manifest or 'replace' in manifest:
            errors.append(f'{path} overrides package sources')
        if 'package' in manifest:
            package = manifest['package']
            local.add((package['name'], package['version']))
        if path.with_name('Cargo.lock') not in locks:
            errors.append(f'{path} has no adjacent lockfile')
        tables = [manifest, manifest.get('workspace', {}), *manifest.get('target', {}).values()]
        for table in tables:
            for section in ('dependencies', 'dev-dependencies', 'build-dependencies'):
                for alias, spec in table.get(section, {}).items():
                    name = spec.get('package', alias) if isinstance(spec, dict) else alias
                    if name.startswith('serde'):
                        errors.append(f'{path} declares {name}')
                    if name not in ALLOWED.get(path, ()):
                        errors.append(f'{path} adds direct dependency {name} in {section}')
                    if isinstance(spec, dict) and {'git', 'registry', 'registry-index'} & spec.keys():
                        errors.append(f'{path} changes the source of {name}')
                    if isinstance(spec, dict) and 'path' in spec:
                        target = (root / path.parent / spec['path']).resolve()
                        if target != root or name != 'corduit' or path != Path('fuzz/Cargo.toml'):
                            errors.append(f'{path} has unexpected path dependency {name}')

    for path in sorted(locks):
        entries = tomllib.loads((root / path).read_text(encoding='utf-8'))['package']
        packages += len(entries)
        for package in entries:
            name, version = package['name'], package['version']
            if name.startswith('serde'):
                errors.append(f'{path} contains {name} {version}')
            if 'source' in package and (name not in PACKAGES or package['source'] != REGISTRY):
                errors.append(f'{path} contains unreviewed package or source for {name} {version}')
            if 'source' not in package and (name, version) not in local:
                errors.append(f'{path} contains an unexpected local dependency {name}')

    for path in paths:
        if any(forbidden(part) for part in path.parts):
            errors.append(f'Vendored content in {path}')
        if path.parent.name == '.cargo' and path.name in {'config', 'config.toml'}:
            sources = tomllib.loads((root / path).read_text(encoding='utf-8')).get('source', {})
            for name, source in sources.items():
                if {'directory', 'local-registry', 'replace-with'} & source.keys():
                    errors.append(f'{path} overrides Cargo source {name}')
        if path.suffix == '.rs':
            text = (root / path).read_text(encoding='utf-8')
            if re.search(r'#\s*\[\s*serde\b|\bserde(?:_json)?\s*::|\bextern\s+crate\s+serde\b', text):
                errors.append(f'{path} uses Serde')
    return errors, len(locks), packages


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    paths = check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root
    ).split(b"\0")
    files = [Path(raw.decode('utf-8', errors='surrogateescape')) for raw in paths if raw]
    errors, locks, packages = dependency_errors(root, [p for p in files if (root / p).is_file()])

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Dependency policy passed for {locks} lockfiles and {packages} package entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
