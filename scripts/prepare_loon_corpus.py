"""Verify pinned Loon plugins and matching Surge module revisions for replay."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen


REPOSITORY = "Hey-sayiwanna/Surge-Modules"
# The Amap plugin describes v6 but references AmapPure.v7.js.
PLUGINS = {
    "loon-amap-v7.plugin": (
        "Amap/AmapPure.plugin",
        "0e239c566077ca5ed0c01b73c5ea02cd52f0c242",
        "0b39da81b9e9ced1982b2805c8ed0cdce542296a4cb720e5fbdcd87f3158d589",
    ),
    "loon-xianyu-v8.plugin": (
        "Xianyu/XianyuPure.plugin",
        "a1d40e5c1b1246af2010e8473af657026cee91a2",
        "3634cb6a70c886033bcad0ec579e53db2909dc8190b5d4c589445fcefa8c4421",
    ),
    "loon-xiaocan-v13.plugin": (
        "Xiaocan/XiaocanPure.plugin",
        "99b4d13520825950123813799329daf3bcc70af0",
        "a91fdbb35f64e5a7e595bd0624474a1ebd274e43b7dce1ca5124f1fc70d985f9",
    ),
    "loon-xianyu-v9.plugin": (
        "Xianyu/XianyuPure.plugin",
        "dbf82cc5b39cf30209567037848068497d882ea4",
        "772397b25ae646af9dcbc2a7aeece07bd61b5fa883a99f082221ba9a06776202",
    ),
    "surge-xianyu-v9.sgmodule": (
        "Xianyu/XianyuPure.sgmodule",
        "dbf82cc5b39cf30209567037848068497d882ea4",
        "467657d0c579a9bd6c89e042b2758122df4987604d9755ef5a7c279ba6b72241",
    ),
    "loon-xiaocan-v14.plugin": (
        "Xiaocan/XiaocanPure.plugin",
        "0e239c566077ca5ed0c01b73c5ea02cd52f0c242",
        "4fdbe78ae76996700b37c3c9eeac4da9f91d5787d4baf6f2172a2b0ad516187d",
    ),
    "surge-xiaocan-v14.sgmodule": (
        "Xiaocan/XiaocanPure.sgmodule",
        "0e239c566077ca5ed0c01b73c5ea02cd52f0c242",
        "4ce12a82e74129bc7da7c16274b750394634a6091b4b85a02ebdc095a41ebd40",
    ),
}


def download(path, revision):
    url = f"https://api.github.com/repos/{REPOSITORY}/contents/{path}?ref={revision}"
    request = Request(url, headers={"Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=30) as response:
        entry = json.loads(response.read(128 * 1024))
    if entry["encoding"] != "base64" or entry["path"] != path:
        raise ValueError(f"Unexpected GitHub response for {path}")
    return base64.b64decode(entry["content"].replace("\n", ""), validate=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=Path("target"))
    parser.add_argument("--fetch", action="store_true", help="download missing declarations from GitHub")
    args = parser.parse_args()
    pending = {}
    for name, (path, revision, digest) in PLUGINS.items():
        local = args.directory / name
        if local.exists():
            data = local.read_bytes()
        elif args.fetch:
            data = pending[local] = download(path, revision)
        else:
            parser.error(f"Missing {local}. Use --fetch or supply the pinned file.")
        if hashlib.sha256(data).hexdigest() != digest:
            parser.error(f"SHA-256 mismatch for {local}")
        print(name, len(data), digest)
    if pending:
        args.directory.mkdir(exist_ok=True, parents=True)
        for local, data in pending.items():
            with local.open("xb") as output:
                output.write(data)


if __name__ == "__main__":
    main()
