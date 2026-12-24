"""Regression checks for the LLVM coverage gate, without a compiler dependency."""
from contextlib import redirect_stderr
from io import StringIO
import subprocess
import unittest
from unittest.mock import Mock

from fuzz_profiles import check_run


REPORT = '''INFO: Loaded 1 modules   (42 inline 8-bit counters): 42
INFO: Loaded 1 PC tables (42 PCs): 42
#8 INITED cov: 7 ft: 12
#16 DONE   cov: 9 ft: 15
'''


class CoverageChecks(unittest.TestCase):
    def check(self, report, runs=16, status=0):
        process = Mock(stderr=StringIO(report), args=['fuzzer'])
        process.wait.return_value = status
        with redirect_stderr(StringIO()) as output:
            check_run(process, runs)
        self.assertEqual(output.getvalue(), report)

    def test_completed_seed_replay(self):
        self.check(REPORT)
        self.check(REPORT, runs=2)

    def test_incomplete_or_uninstrumented(self):
        for field, replacement in [('42 PCs', '41 PCs'), ('42 PCs', 'missing'),
                                   ('42 inline', '0 inline'), ('#16', '#15'),
                                   ('DONE', 'pulse'), ('cov: 9', 'cov: 0'), ('cov: 9', '')]:
            with self.subTest(field=field, replacement=replacement), self.assertRaises(ValueError):
                self.check(REPORT.replace(field, replacement))

    def test_process_failure_takes_priority(self):
        for report in ('', REPORT):
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.check(report, status=77)
            self.assertEqual(error.exception.returncode, 77)


if __name__ == '__main__':
    unittest.main()
