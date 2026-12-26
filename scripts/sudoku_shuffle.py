"""Regenerate Go's fixed math/rand v1 seed vector used by the Sudoku wire format."""

import pathlib
import re
import subprocess

root = pathlib.Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
source = (root / "src/math/rand/rng.go").read_text(encoding="utf-8")
vector = source.split("rngCooked [rngLen]int64 = [...]int64{", 1)[1].split("}", 1)[0]
words = re.findall(r"-?\d+", vector)
if len(words) != 607:
    raise ValueError("unexpected math/rand seed vector")
notice = (root / "LICENSE").read_text(encoding="utf-8")
destination = pathlib.Path(__file__).resolve().parents[1] / "src/protocol/sudoku/seed.rs"
destination.parent.mkdir(exist_ok=True)
with destination.open("w", encoding="utf-8", newline="\n") as out:
    out.write("// Generated from Go src/math/rand/rng.go by scripts/sudoku_shuffle.py.\n")
    for line in notice.splitlines():
        out.write(("// " + line).rstrip() + "\n")
    out.write("#[rustfmt::skip]\npub(super) const SEED: [i64; 607] = [\n")
    for i in range(0, len(words), 4):
        out.write("    " + ", ".join(words[i:i + 4]) + ",\n")
    out.write("];\n")
