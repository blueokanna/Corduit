#!/usr/bin/env python3
"""Validate the committed dependency policy using Python 3.11 or newer."""

import re
import sys
import tomllib
from pathlib import Path
from subprocess import check_output


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    with (root / "Cargo.lock").open("rb") as lockfile:
        packages = tomllib.load(lockfile)["package"]

    errors = []
    for package in packages:
        name = package["name"]
        source = package.get("source")
        if name.startswith("serde"):
            errors.append(f"Cargo.lock contains {name} {package['version']}")
        if source is None and name != "corduit":
            errors.append(f"Cargo.lock contains a local dependency: {name}")

    for path in (root / ".cargo").glob("config*"):
        if path.name not in {"config", "config.toml"}:
            continue
        with path.open("rb") as config_file:
            sources = tomllib.load(config_file).get("source", {})
        for name, source in sources.items():
            if "directory" in source or "local-registry" in source:
                errors.append(f"{path.relative_to(root)} defines local Cargo source {name}")

    paths = check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root
    ).split(b"\0")
    for raw_path in filter(None, paths):
        path = Path(raw_path.decode("utf-8", errors="surrogateescape"))
        if any(part.casefold() in {"vendor", "vendored"} for part in path.parts):
            errors.append(f"Vendored content: {path}")
        if path.suffix == ".rs" and (root / path).is_file():
            if re.search(r"#\s*\[\s*serde\b", (root / path).read_text(encoding="utf-8")):
                errors.append(f"{path} uses a Serde compatibility attribute")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Dependency policy passed for {len(packages)} locked packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
