"""Offline checks for Android response replay selection, staging and cleanup."""
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_android_responses as device
import check_response_replays as replays


class AndroidResponses(unittest.TestCase):
    tmp = '/data/local/tmp/corduit.1aB34567'
    shell = ['adb', '-s', 'test-device', 'shell']

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.files = [self.root / name for name in ('tests', 'filter.wasm', 'no-html.wasm')]
        for path in self.files:
            path.write_bytes(path.name.encode())

    @patch('builtins.print')
    @patch('subprocess.run')
    def test_only_accept_complete_successful_runs(self, run, _print):
        name = device.NAMESPACE + device.BUDGET[0]
        ok = f'test {name} ... ok\r\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;\r\n'
        for text, code, error in [
            (ok, 1, subprocess.CalledProcessError), (ok.splitlines()[1], 0, ValueError),
            (ok.splitlines()[0], 0, ValueError), (ok.replace(name, 'other'), 0, ValueError),
            (ok.replace('1 passed', '2 passed'), 0, ValueError),
            (ok + 'test result: FAILED\n', 0, ValueError), (ok + ok, 0, ValueError),
        ]:
            run.return_value = subprocess.CompletedProcess([], code, text.encode())
            with self.subTest(text=text, code=code), self.assertRaises(error):
                device.checked_run(['tests'], [name])
        run.return_value = subprocess.CompletedProcess([], 0, ok.encode())
        self.assertEqual(device.checked_run(['tests'], [name]), ok.replace('\r', ''))
        self.assertIn('--exact', run.call_args.args[0])

    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_reject_unexpected_device_or_directory_before_writing(self, output, run):
        for answers in [[b'x86_64'], [b'arm64-v8a', '/data/local/tmp/'],
                        [b'arm64-v8a', self.tmp + '/../other'], [b'arm64-v8a', self.tmp + ' extra']]:
            output.side_effect = answers
            with self.subTest(answers=answers), self.assertRaises(SystemExit):
                device.run('test-device', *self.files)
        run.assert_not_called()

    @patch('builtins.print')
    @patch('subprocess.run')
    @patch('subprocess.check_output')
    def test_verify_remote_digests_and_cleanup_after_failure(self, output, run, _print):
        lines = ''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {self.tmp}/{p.name}\n'
                        for p in self.files)
        for digest, error in [('', ValueError), (lines.replace('filter', 'other'), ValueError),
                              (lines, subprocess.TimeoutExpired)]:
            run.reset_mock()
            output.side_effect = [b'arm64-v8a', self.tmp, digest]
            with patch.object(device, 'checked_run', side_effect=subprocess.TimeoutExpired('tests', 1)) as check:
                with self.subTest(digest=digest), self.assertRaises(error):
                    device.run('test-device', *self.files)
                self.assertEqual(check.called, digest == lines)
            self.assertEqual([call.args[0] for call in run.call_args_list[-2:]], [
                [*self.shell, 'rm', '-rf', self.tmp], [*self.shell, 'test', '!', '-e', self.tmp]])

    def test_only_pinned_declarations_are_staged(self):
        page, corpus, subset = [self.root / name for name in ('index', 'corpus', 'subset')]
        page.write_bytes(b'index')
        url = replays.script_url('qx-97', 'qx-wechat-nobyda')
        rows = [['rewrite', 'qx-97', '微信 ' + url], ['rewrite', 'other', 'extra']]
        corpus.write_bytes(json.dumps(rows).encode())
        with patch.multiple(replays, PAGE_SHA256=hashlib.sha256(page.read_bytes()).hexdigest(),
                            CORPUS_SHA256=hashlib.sha256(corpus.read_bytes()).hexdigest(),
                            REPLAYS={'example': {'qx-97': ['qx-wechat-nobyda']}}):
            self.assertEqual(replays.check_inputs(page, corpus, subset=subset), {('qx-97', url)})
            self.assertEqual(json.loads(subset.read_bytes()), rows[:1])
            corpus.write_bytes(b'[]')
            with self.assertRaises(ValueError):
                replays.check_inputs(page, corpus, subset=subset)
        with patch.object(device, 'SURGE', {'/a': hashlib.sha256(b'ok').hexdigest()}):
            valid = ['/a', 200, 'ok']
            corpus.write_bytes(json.dumps([valid, ['/extra', 200, 'other']]).encode())
            self.assertEqual(json.loads(device.surge_subset(corpus)), [valid])
            for invalid in [[], [valid, valid], [['/a', 200, 'other']], [['/a', 500, 'ok']]]:
                corpus.write_bytes(json.dumps(invalid).encode())
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    device.surge_subset(corpus)


if __name__ == '__main__':
    unittest.main()
