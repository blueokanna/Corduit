"""Offline regression checks for the HTTP replay report parser."""
import json
import unittest

import check_response_replays as replays


class ReplayReport(unittest.TestCase):
    def setUp(self):
        lines = [f"test {test} ... ok" for test in replays.TESTS]
        manifests = {}
        self.pairs = set()
        for test, cases in replays.REPLAYS.items():
            lines.append(f"---- {replays.PREFIX}{test} stdout ----")
            for key, names in cases.items():
                if names == ["amdc"]:
                    lines.append(f"AMDC declaration: {key}")
                for name in names:
                    url = replays.script_url(key, name)
                    self.pairs.add((key, url))
                    manifests.setdefault(key, []).append(url)
                    action = "Redirected" if name in replays.REDIRECTS else "Changed"
                    lines.append(f"{action} HTTP response: {url}")
        manifests["qx-0"].append("https://example.org/unreplayed.js")
        lines.append("---- strict_clash_catalog_imports stdout ----")
        for key, urls in manifests.items():
            lines.append(f"HTTP manifest {key} {json.dumps(urls)}")
        distinct = len({url for urls in manifests.values() for url in urls})
        lines += ["sg-18 failed strict import: empty module",
                  f"HTTP scripts: {distinct} distinct identifiers, {len(self.pairs) + 1} module/identifier pairs across {len(manifests)} documents",
                  "Accepted [507, 304, 15] (modules, rewrites, rules). Rejected 1"]
        self.lines = lines

    def parse(self, lines):
        return replays.report("\n".join(lines), self.pairs, b"fixture")

    def test_partial_documents_and_aliases(self):
        report = self.parse(self.lines)
        self.assertEqual(report["unreplayed_identifiers_in_partial_documents"],
                         {"qx-0": ["https://example.org/unreplayed.js"]})
        urls = report["replayed_identifiers_by_document"]
        self.assertNotIn(urls["qx-236"][0], urls["qx-266"])
        self.assertEqual(len(urls["qx-266"]), 2)
        self.assertEqual(report["replayed_actions"], {"body_pairs": len(self.pairs) - 2, "redirect_pairs": 2})

    def test_redirects_are_specific_to_the_module_and_script(self):
        lines = self.lines.copy()
        first, second = [i for i, line in enumerate(lines) if line.startswith("Redirected HTTP response: ")]
        lines[first], lines[second] = lines[second], lines[first]
        with self.assertRaises(ValueError):
            self.parse(lines)

    def test_device_replays_verify_actions_without_claiming_strict_imports(self):
        lines = self.lines[:self.lines.index("---- strict_clash_catalog_imports stdout ----")]
        lines.remove("test strict_clash_catalog_imports ... ok")
        changed, redirected = replays.action_evidence("\n".join(lines), self.pairs, replays.REPLAY_TESTS)
        self.assertEqual(changed, self.pairs)
        self.assertEqual({key for key, _ in redirected}, {"qx-0", "qx-294"})
        with self.assertRaises(ValueError):
            self.parse(lines)
        with self.assertRaises(ValueError):
            replays.action_evidence("\n".join(lines[:-1]), self.pairs, replays.REPLAY_TESTS)

    def test_unreplayed_pairs_include_known_urls_in_other_documents(self):
        lines = self.lines.copy()
        unknown = "https://example.org/unreplayed.js"
        known = replays.script_url("qx-294", "qx-weixin110")
        lines.insert(-2, f"HTTP manifest sg-42 {json.dumps([known, unknown])}")
        count = len({url for _, url in self.pairs}) + 1
        docs = len({key for key, _ in self.pairs}) + 1
        lines[-2] = (f"HTTP scripts: {count} distinct identifiers, {len(self.pairs) + 3} "
                     f"module/identifier pairs across {docs} documents")
        report = self.parse(lines)
        self.assertEqual(report["unreplayed_http"], {"identifiers": 1, "pairs": 3, "documents": 1})
        self.assertEqual(report["unreplayed_documents_by_identifier"],
                         {unknown: ["qx-0", "sg-42"], known: ["sg-42"]})
        self.assertEqual(report["unreplayed_identifiers_in_partial_documents"], {"qx-0": [unknown]})

    def test_actions_must_match_the_approved_operation(self):
        for before, after in [("Changed", "Redirected"), ("Redirected", "Changed")]:
            lines = self.lines.copy()
            i = next(i for i, line in enumerate(lines) if line.startswith(before + " HTTP response: "))
            lines[i] = lines[i].replace(before, after, 1)
            with self.assertRaises(ValueError):
                self.parse(lines)

    def test_missing_or_duplicated_evidence(self):
        for i, line in enumerate(self.lines):
            with self.subTest(removed=line), self.assertRaises(ValueError):
                self.parse(self.lines[:i] + self.lines[i + 1:])
            # One script may change several responses in a single test.
            if not line.startswith(("Changed HTTP response: ", "Redirected HTTP response: ")):
                with self.subTest(duplicated=line), self.assertRaises(ValueError):
                    self.parse(self.lines[:i] + [line] + self.lines[i:])

    def test_evidence_must_come_from_the_correct_test(self):
        for prefix in ("HTTP manifest qx-0 ", "HTTP scripts: ", "Accepted [", "sg-18 failed", "Changed HTTP response: "):
            lines = self.lines.copy()
            item = lines.pop(next(i for i, line in enumerate(lines) if line.startswith(prefix)))
            if prefix == "Changed HTTP response: ":
                lines.append(item)
            else:
                lines.insert(len(replays.TESTS) + 1, item)
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                self.parse(lines)

    def test_corrupt_http_counters_are_rejected_individually(self):
        for label in ("distinct identifiers", "module/identifier pairs", "documents"):
            lines = self.lines.copy()
            i = next(i for i, line in enumerate(lines) if line.startswith("HTTP scripts: "))
            before, after = lines[i].split(" " + label)
            lines[i] = before.rsplit(" ", 1)[0] + " 0 " + label + after
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.parse(lines)

    def test_wrong_declaration_and_unrelated_script(self):
        for prefix, replacement in [("AMDC declaration: ", "AMDC declaration: qx-0"),
                                    ("Changed HTTP response: ", "Changed HTTP response: https://example.org/unreplayed.js"),
                                    ("HTTP manifest qx-0 ", 'HTTP manifest qx-0 ["x", "x"]'),
                                    ("sg-18 failed", "qx-0 failed strict import: missing")]:
            lines = self.lines.copy()
            lines[next(i for i, line in enumerate(lines) if line.startswith(prefix))] = replacement
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.parse(lines)


if __name__ == "__main__":
    unittest.main()
