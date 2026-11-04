"""Read-only version checks, independent of Docker and scientific timing."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from check_final_setup import git_blob_id, inspect_sources, find_frozen_model


class FinalSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_git_blob_id(self):
        self.assertEqual(git_blob_id(b''), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391')

    def test_valid_source_is_unchanged(self):
        p = self.root / 'source.py'; p.write_bytes(b'print(1)\n')
        before = p.read_bytes()
        self.assertEqual(inspect_sources(self.root, {'source.py': git_blob_id(before)}), [])
        self.assertEqual(p.read_bytes(), before)

    def test_modified_source_is_retained(self):
        p = self.root / 'source.py'; p.write_bytes(b'local changes\n')
        self.assertEqual(len(inspect_sources(self.root, {'source.py': git_blob_id(b'old')})), 1)
        self.assertEqual(p.read_bytes(), b'local changes\n')

    def test_missing_source_is_not_created(self):
        self.assertEqual(len(inspect_sources(self.root, {'missing.py': git_blob_id(b'')})), 1)
        self.assertFalse((self.root / 'missing.py').exists())

    def test_source_symlink_is_refused(self):
        p = self.root / 'source.py'; target = self.root / 'other.py'
        target.write_bytes(b'x')
        try:
            p.symlink_to(target)
        except OSError as exc:
            if os.name == 'nt' and getattr(exc, 'winerror', None) == 1314:
                self.skipTest('Windows account lacks the privilege to create symlinks.')
            raise
        self.assertEqual(len(inspect_sources(self.root, {'source.py': git_blob_id(b'x')})), 1)
        self.assertEqual(target.read_bytes(), b'x')

    def test_existing_model_in_results(self):
        p = self.root / 'results' / 'old_run' / 'models.json'
        p.parent.mkdir(parents=True); p.write_bytes(b'{"original":true}\n')
        self.assertEqual(find_frozen_model(self.root, hashlib.sha256(p.read_bytes()).hexdigest()), p)

    def test_frozen_model_at_root(self):
        p = self.root / 'frozen_r05_models.json'; p.write_bytes(b'known model')
        self.assertEqual(find_frozen_model(self.root, hashlib.sha256(p.read_bytes()).hexdigest()), p)

    def test_wrong_model_is_not_replaced(self):
        p = self.root / 'frozen_r05_models.json'; p.write_bytes(b'local model')
        self.assertIsNone(find_frozen_model(self.root, hashlib.sha256(b'different').hexdigest()))
        self.assertEqual(p.read_bytes(), b'local model')


if __name__ == '__main__':
    unittest.main()
