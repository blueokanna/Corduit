"""Check manifest boundaries without modifying any working-tree lockfiles."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_dependency_policy import REGISTRY, dependency_errors


class DependencyPolicyTests(unittest.TestCase):
    def check_project(self, project, dependency, *, source=REGISTRY, name='html5gum', version='0.9.2'):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = Path(project) / 'Cargo.toml'
            lock = manifest.with_name('Cargo.lock')
            (root / manifest.parent).mkdir(parents=True, exist_ok=True)
            (root / manifest).write_text(f'[dependencies]\n{dependency}\n', encoding='utf-8')
            (root / lock).write_text(
                f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{source}"\n',
                encoding='utf-8',
            )
            errors, _, _ = dependency_errors(root, [manifest, lock])
            return '\n'.join(errors)

    def test_html_parser_is_scoped_to_the_response_guest(self):
        dependency = 'parser = { package = "html5gum", version = "0.9" }'
        self.assertEqual(self.check_project('scripts/response-filter', dependency), '')
        for project in ('.', 'fuzz', 'scripts/traffic-panel', 'scripts/profile-policy'):
            with self.subTest(project=project):
                self.assertIn('adds direct dependency html5gum', self.check_project(project, dependency))

    def test_known_name_cannot_change_source_or_grant_access_to_another_crate(self):
        project = 'scripts/response-filter'
        dependency = 'html5gum = "0.9"'
        for override, reason in (
            ('git = "https://example.invalid/repo"', 'changes the source of html5gum'),
            ('path = "../other"', 'unexpected path dependency html5gum'),
        ):
            with self.subTest(override=override):
                self.assertIn(reason, self.check_project(project, f'html5gum = {{ {override} }}'))
        for change in ({'source': 'registry+https://example.invalid'}, {'name': 'unreviewed'}):
            with self.subTest(change=change):
                self.assertIn('unreviewed package or source', self.check_project(project, dependency, **change))

    def test_ml_kem_is_direct_only_in_the_engine(self):
        dependency = 'ml-kem = { version = "0.3.4", optional = true }'
        self.assertEqual(self.check_project('.', dependency, name='ml-kem', version='0.3.8'), '')
        self.assertIn('adds direct dependency ml-kem',
                      self.check_project('fuzz', dependency, name='ml-kem', version='0.3.8'))

    def test_ml_kem_lockfile_dependencies_stay_indirect(self):
        sha3 = dict(name='sha3', version='0.12.0')
        self.assertEqual(self.check_project('.', 'ml-kem = "0.3.4"', **sha3), '')
        self.assertIn('adds direct dependency sha3', self.check_project('.', 'sha3 = "0.12"', **sha3))


if __name__ == '__main__':
    unittest.main()
