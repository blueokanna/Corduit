"""Measure archived HTTP script coverage using real guest replays and strict imports."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from prepare_clash_corpus import CORPUS_SHA256, PAGE_SHA256
from verify_response_sources import SOURCES


ROOT = Path(__file__).resolve().parents[1]
GUEST = ROOT / "scripts/response-filter"
PREFIX = "engine::inbound::mitm::policy::response_tests::host_supplied_clash_"
# Count a module/identifier pair only for a test that exercises the archived
# declaration with the compiled guest and asserts a body edit or an authorized 302.
# Fixed-output fixtures and successful imports alone do not qualify.
REPLAYS = {
    "reader_news_and_ad_modules_run_compiled_responses": {
        "sg-212": ["adsense-rules"], "sg-230": ["weread"],
        "sg-400": ["qq-news-rules"], "sg-438": ["qidian-rules"],
    },
    "tieba_runs_scoped_json_and_binary_scripts": {
        "sg-437": ["tieba-json-rules", "tieba-proto-rules"],
    },
    "qx_tieba_runs_binary_and_adjacent_json_rules": {"qx-284": ["tieba-proto-rules"]},
    "qx_catalog::amap": {"qx-236": ["qx-amap"], "qx-266": ["qx-amap"]},
    "qx_catalog::weibo": {"qx-286": ["qx-weibo_json"]},
    "qx_catalog::cherish": {"qx-98": ["qx-weibo-main", "qx-weibo-launch"]},
    "qx_catalog::articles": {"qx-97": ["qx-wechat-nobyda"], "qx-151": ["qx-people-news"]},
    "qx_catalog::zhihu": {"qx-313": ["qx-zhihu"]},
    "qx_catalog::subtitles": {"qx-290": ["qx-bilibili_cc"]},
    "qx_catalog::feeds": {"qx-0": ["qx-coolapk", "qx-xiaohongshu"]},
    "qx_catalog::wechat": {"qx-0": ["qx-wechat-redirect"]},
    "qx_catalog::weixin110": {"qx-294": ["qx-weixin110"]},
    "qx_catalog::bundle": {
        "qx-0": ["qx-caixinads", "qx-fly", "qx-startup", "qx-jd_json", "qx-shunfeng_json", "qx-stay"],
    },
    "qx_applet_runs_both_guests_and_adjacent_actions": {
        "qx-267": ["qx-zhangshanggongjiao", "qx-applet"],
    },
    "qx_bing_and_cainiao_execute_the_archived_https_declarations": {
        "qx-269": ["qx-bing"], "qx-271": ["qx-cainiao_json"],
    },
    "qx_caiyun_scopes_activity_types_and_validates_large_feeds": {"qx-270": ["qx-caiyun_json"]},
    "qx_chelaile_and_reddit_filter_archived_responses": {
        "qx-272": ["qx-chelaile"], "qx-281": ["qx-reddit"],
    },
    "qx_douban_filters_html_and_scopes_the_search_link": {"qx-296": ["qx-douban"]},
    "qx_keep_smzdm_and_ximalaya_execute_on_selected_origins": {
        "qx-276": ["qx-keepStyle"], "qx-282": ["qx-smzdm_json"], "qx-288": ["qx-ximalaya_json"],
    },
    "amdc_scopes_qx_to_one_http_origin_and_matching_agent": {
        key: ["amdc"] for key in ("qx-266", "qx-271", "qx-275", "qx-283")
    },
}
REPLAY_TESTS = [PREFIX + name for name in REPLAYS]
TESTS = [*REPLAY_TESTS, "strict_clash_catalog_imports"]
REDIRECTS = {"qx-wechat-redirect", "qx-weixin110"}
SOURCE_PATHS = {
    "qx-wechat-redirect": "master/asset/UnblockURLinWeChat.js",
    "qx-wechat-nobyda": "master/QuantumultX/File/Wechat.js",
    "qx-people-news": "master/Quantumult/X/js/people-news.js",
    "qx-weibo-main": "main/weibo_main.js",
    "qx-weibo-launch": "main/weibo_launch.js",
    "qx-zhihu": "master/Script/zhihu.js",
    "weread": "master/Script/WeRead/weread.js",
}


def script_url(key, name):
    repo = SOURCES[name][0]
    if name in SOURCE_PATHS:
        path = SOURCE_PATHS[name]
    elif key in ("qx-0", "qx-236"):
        return f"https://github.com/{repo}/raw/master/{name.removeprefix('qx-')}.js"
    elif name.endswith("-rules"):
        path = f"master/js/{name.removesuffix('-rules')}.js"
    else:
        path = f"refs/heads/master/{name.removeprefix('qx-')}.js"
    return f"https://raw.githubusercontent.com/{repo}/{path}"


def check_inputs(page, corpus, *, subset=None):
    if hashlib.sha256(page.read_bytes()).hexdigest() != PAGE_SHA256:
        raise ValueError(f"Unexpected archive digest for {page}")
    data = corpus.read_bytes()
    if hashlib.sha256(data).hexdigest() != CORPUS_SHA256:
        raise ValueError(f"Unexpected archive digest for {corpus}")
    rows = json.loads(data)
    documents = {key: text for _, key, text in rows}
    pairs = set()
    for cases in REPLAYS.values():
        for key, names in cases.items():
            for name in names:
                url = script_url(key, name)
                if url not in documents[key]:
                    raise ValueError(f"Missing {url} in {key}")
                pairs.add((key, url))
    if subset is not None:
        # Devices run individual replays only. Keep the original triples so
        # they exercise the same declarations without parsing all 827 rows.
        wanted = {key for key, _ in pairs}
        selected = [row for row in rows if row[1] in wanted]
        if len(selected) != len(wanted):
            raise ValueError("Ambiguous archive identifiers")
        subset.write_bytes(json.dumps(selected, ensure_ascii=False).encode())
    return pairs


def action_evidence(output, pairs, tests):
    """Check the actual edits and redirects independently of the import census."""
    executed = re.findall(r"^test ([\w:]+) \.\.\. ok\s*$", output, re.MULTILINE)
    if sorted(executed) != sorted(tests):
        raise ValueError(f"Unexpected replay tests: {executed}")
    # Body edits and host-approved redirects have distinct markers. AMDC is
    # shared by four documents in one test, so check each separately.
    changes = set()
    redirected = set()
    cases = {}
    current = None
    test = None
    amdc = set()
    sections = set()
    for line in output.splitlines():
        if line.startswith("---- ") and line.endswith(" stdout ----"):
            test = line[5:-len(" stdout ----")]
            if test not in tests or test in sections:
                raise ValueError(f"Unexpected or duplicate replay output: {test}")
            sections.add(test)
            cases = REPLAYS.get(test.removeprefix(PREFIX), {})
            current = None
        elif line.startswith("AMDC declaration: "):
            current = line.removeprefix("AMDC declaration: ")
            if cases.get(current) != ["amdc"] or current in amdc:
                raise ValueError(f"Unexpected AMDC declaration: {current}")
            amdc.add(current)
        elif line.startswith(("HTTP manifest ", "HTTP scripts: ", "Accepted [")) or re.match(r"^(?:sg|qx)-\d+ failed strict import:", line):
            if test != "strict_clash_catalog_imports":
                raise ValueError("Strict import evidence outside the catalog test")
        elif line.startswith(("Changed HTTP response: ", "Redirected HTTP response: ")):
            redirect = line.startswith("Redirected ")
            url = line.split(": ", 1)[1]
            matching = [key for key, names in cases.items()
                        if current in (None, key) and any((name in REDIRECTS) == redirect
                                                        and script_url(key, name) == url for name in names)]
            if len(matching) != 1:
                raise ValueError(f"Cannot assign a changed response to one declaration: {url}")
            changes.add((matching[0], url))
            if redirect:
                redirected.add((matching[0], url))
    if sections != set(tests):
        raise ValueError("Missing replay output")
    if changes != pairs:
        raise ValueError(f"Missing changed responses: {sorted(pairs - changes)}")
    return changes, redirected


def report(output, pairs, wasm):
    changes, redirected = action_evidence(output, pairs, TESTS)
    counts = re.findall(r"^HTTP scripts: (\d+) distinct identifiers, (\d+) module/identifier pairs across (\d+) documents$", output, re.MULTILINE)
    if len(counts) != 1:
        raise ValueError("Missing or ambiguous strict import counters")
    identifiers, declarations, documents = map(int, counts[0])
    manifests = {}
    for key, encoded in re.findall(r"^HTTP manifest (\S+) (.+)$", output, re.MULTILINE):
        urls = json.loads(encoded)
        if (key in manifests or not isinstance(urls, list) or not urls
                or not all(isinstance(url, str) and url for url in urls) or len(set(urls)) != len(urls)):
            raise ValueError(f"Invalid or duplicate strict HTTP manifest for {key}")
        manifests[key] = urls
    declared = {(key, url) for key, urls in manifests.items() for url in urls}
    if (len(declared) != declarations or len({url for _, url in declared}) != identifiers
            or len({key for key, _ in declared}) != documents or not pairs <= declared):
        raise ValueError("Strict HTTP manifests disagree with import counts or replay identifiers")
    modules = {key for key, _ in pairs}
    failures = re.findall(r"^((?:sg|qx)-\d+) failed strict import:", output, re.MULTILINE)
    rejected = set(failures)
    if len(rejected) != len(failures) or rejected.intersection(manifests):
        raise ValueError("Duplicate or conflicting strict import results")
    accepted = re.findall(r"^Accepted \[(\d+), (\d+), (\d+)\].* Rejected (\d+)$", output, re.MULTILINE)
    if len(accepted) != 1 or int(accepted[0][3]) != len(rejected) or sum(map(int, accepted[0])) != 827:
        raise ValueError("Missing or inconsistent import totals")
    # A script may be exercised in one document and still have untested
    # declarations in others. Group outstanding pairs by the exact URL, and
    # count never-replayed identifiers separately from that grouping.
    missing = declared - changes
    gaps = {}
    for key, url in sorted(missing):
        gaps.setdefault(url, []).append(key)
    tested_urls = {url for _, url in changes}
    return {
        "guest_bytes": len(wasm), "guest_sha256": hashlib.sha256(wasm).hexdigest(),
        "corpus_sha256": CORPUS_SHA256,
        "strict_imports": {"accepted": 827 - len(rejected), "rejected": sorted(rejected)},
        "strict_http": {"identifiers": identifiers, "pairs": declarations, "documents": documents},
        "replayed_http": {"identifiers": len(tested_urls), "pairs": len(changes),
                          "documents": len(modules)},
        "replayed_actions": {"body_pairs": len(changes - redirected), "redirect_pairs": len(redirected)},
        "unreplayed_http": {"identifiers": len(gaps.keys() - tested_urls), "pairs": len(missing),
                            "documents": len(manifests.keys() - modules)},
        "unreplayed_identifiers_in_partial_documents": {
            key: sorted(url for url in manifests[key] if (key, url) not in pairs)
            for key in sorted(modules) if any((key, url) not in pairs for url in manifests[key])
        },
        "replayed_identifiers_by_document": {
            key: sorted(url for doc, url in pairs if doc == key) for key in sorted(modules)
        },
        "unreplayed_documents_by_identifier": dict(sorted(gaps.items(), key=lambda item: (-len(item[1]), item[0]))),
    }


def build_guest(target, *, html=True):
    options = [] if html else ["--no-default-features"]
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", str(GUEST / "Cargo.toml"),
                    "--target-dir", str(target), "--target", "wasm32-unknown-unknown", "--release", *options],
                   cwd=ROOT, check=True)
    return target / "wasm32-unknown-unknown/release/corduit_response_filter.wasm"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=ROOT / "target",
                        help="directory prepared by prepare_clash_corpus.py")
    args = parser.parse_args()
    page = args.directory.resolve() / "clash-module-index.html"
    corpus = args.directory.resolve() / "catalog-corpus.json"
    pairs = check_inputs(page, corpus)
    binary = build_guest(GUEST / "target")
    wasm = binary.read_bytes()
    env = dict(os.environ, CORDUIT_RESPONSE_WASM=str(binary),
               CORDUIT_CLASH_PAGE=str(page), CORDUIT_CLASH_CORPUS=str(corpus),
               CORDUIT_REPORT_HTTP_SCRIPTS="1")
    command = ["cargo", "test", "--locked", "--all-features", "--lib", "--test", "profile_edits",
               "--", "--ignored", "--exact", "--test-threads=1", "--color=never", "--show-output", *TESTS]
    run = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE)
    if run.returncode:
        sys.stderr.buffer.write(run.stdout)
    run.check_returncode()
    if binary.read_bytes() != wasm:
        raise ValueError("Guest changed during the replay")
    print(json.dumps(report(run.stdout.decode("utf-8").replace("\r\n", "\n"), pairs, wasm), indent=2))


if __name__ == "__main__":
    main()
