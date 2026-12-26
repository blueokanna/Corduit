"""Build offline module test inputs from a saved ClashModule page and five GitHub ZIPs."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile


# Each archive is named <repository>.zip. Check the revision recorded in the
# GitHub ZIP, then check the complete set of URL/body pairs before writing it.
REVISIONS = {
    "QingRex/LoonKissSurge": "913ec005f544221e6c56a7d0ecec81c4b3b914bb",
    "deezertidal/QuantumultX-Rewrite": "d55574104a16be0e7c03958703a3989ced8fb9f1",
    "ddgksf2013/Rewrite": "dc3ea2c1fb2db870676b26da24006083eb1d44d3",
    "ddgksf2013/Filter": "83b20e043cf662be744b8d9e1d6fc288a3801e4f",
    "limbopro/Adblock4limbo": "b19a10d3d39fd6ac936761ee32acedfb2fae4301",
}
PAGE_SHA256 = "9ece23ba007d6bb6eddcddc8b4774c9cae750b8a4ca212b6f08aa38ae5da4890"
CORPUS_SHA256 = "ab6d93ca956019de26847be0d9616ba880e00bcb6fa8b6a8999a8e0fc6cc824d"
SAMPLES = {
    "sg": {
        2, 3, 5, 7, 9, 11, 13, 16, 46, 49, 51, 57, 58, 89, 100, 110, 112, 118, 131, 133, 137, 138, 141, 143, 149, 153,
        159, 160, 166, 167, 172, 177, 179, 186, 195, 205, 219, 223, 233, 235, 241, 243, 257, 258, 272, 275,
        279, 280, 283, 303, 309, 310, 312, 325, 344, 349, 353, 355, 361, 367, 372, 383, 391, 409, 411, 425, 437,
        441, 443, 447, 448, 449, 459, 481, 482, 490, 492, 502, 505,
    },
    "qx": {0, 14, 16, 97, 151, 236, 257, 266, 268, 271, 273, 274, 275, 279, 289, 304, 307, 310, 311, 312, 313, 314},
}


def collect(page, directory):
    snapshot, _ = json.JSONDecoder().raw_decode(page.split("const SNAPSHOT = ", 1)[1])
    rows = []
    files = {}
    remaining = 16 << 20
    for prefix, entries in [("sg", snapshot["lists"]), ("qx", snapshot["qx"]["modules"])]:
        for number, item in enumerate(entries):
            url = urlsplit(item["url"])
            if (url.scheme, url.netloc) != ("https", "raw.githubusercontent.com"):
                raise ValueError("unexpected resource origin")
            owner, repo, branch, path = unquote(url.path[1:]).split("/", 3)
            project = f"{owner}/{repo}"
            if project not in REVISIONS:
                raise ValueError("unexpected source repository")
            index = len(rows)
            rows.append([item["url"], f"{prefix}-{number}", None])
            files.setdefault(project, []).append((index, branch, path))

    # Read only named members in memory. No archive member becomes a local path.
    for project, entries in files.items():
        repo = project.split("/")[1]
        revision = REVISIONS[project]
        with ZipFile(directory / f"{repo}.zip") as archive:
            if archive.comment != revision.encode():
                raise ValueError(f"{project} requires revision {revision}")
            names = set(archive.namelist())
            for index, branch, path in entries:
                name = f"{repo}-{revision}/{path}"
                if name not in names:
                    name = f"{repo}-{branch}/{path}"
                with archive.open(name) as member:
                    body = member.read(remaining + 1)
                remaining -= len(body)
                if remaining < 0:
                    raise ValueError("snapshot exceeds the test budget")
                rows[index][2] = body.decode("utf-8")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=Path("target"))
    directory = parser.parse_args().directory
    with (directory / "clash-module-index.html").open("rb") as source:
        page = source.read(2 << 20)
    if hashlib.sha256(page).hexdigest() != PAGE_SHA256:
        raise ValueError("expected the original ClashModule snapshot, SHA-256 " + PAGE_SHA256)
    rows = collect(page.decode("utf-8"), directory)
    data = json.dumps(rows, ensure_ascii=False).encode("utf-8")
    if hashlib.sha256(data).hexdigest() != CORPUS_SHA256:
        raise ValueError("the page and archives do not match the reference snapshot")
    (directory / "catalog-corpus.json").write_bytes(data)
    samples = 0
    for _, name, text in rows:
        prefix, number = name.split("-")
        if int(number) in SAMPLES[prefix]:
            (directory / f"clash-source-{name}.txt").write_bytes(text.encode("utf-8"))
            samples += 1
    print(f"Prepared {len(rows)} resources and {samples} focused samples in {directory}")


if __name__ == "__main__":
    main()
