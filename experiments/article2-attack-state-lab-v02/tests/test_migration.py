import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import unittest
from archive_local_duplicate import archive, CANONICAL


@unittest.skipUnless(shutil.which('git'), 'Git required for local checkout migration tests.')
class Migration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / 'repository'
        self.repo.mkdir()
        subprocess.run(['git', 'init', '-q', str(self.repo)], check=True)
        canonical = self.repo / 'experiments' / CANONICAL
        canonical.mkdir(parents=True)
        (canonical / 'lab.json').write_text(json.dumps({
            'canonical_path': 'experiments/' + CANONICAL, 'lab_id': 'lab02'}))
        self.old = self.repo / 'experiments/lab02'

    def fixture(self):
        (self.old / 'results/run1').mkdir(parents=True)
        (self.old / 'results/run1/raw.json').write_bytes(b'{"untouched":true}\n')

    def test_absent_is_noop(self):
        self.assertFalse(archive(self.repo, True)['changed'])

    def test_dry_run_does_not_move(self):
        self.fixture()
        self.assertTrue(archive(self.repo)['dry_run'])
        self.assertTrue((self.old / 'results/run1/raw.json').exists())

    def test_move_preserves_bytes_outside_repository(self):
        self.fixture()
        result = archive(self.repo, True)
        destination = Path(result['backup'])
        self.assertFalse(self.old.exists())
        self.assertFalse(destination.is_relative_to(self.repo))
        self.assertEqual((destination / 'results/run1/raw.json').read_bytes(), b'{"untouched":true}\n')

    def test_tracked_files_block_move(self):
        self.fixture()
        subprocess.run(['git', '-C', str(self.repo), 'add', 'experiments/lab02'], check=True)
        with self.assertRaisesRegex(ValueError, 'tracked'):
            archive(self.repo, True)
        self.assertTrue(self.old.exists())

    def test_symlink_is_rejected(self):
        other = Path(self.tmp.name) / 'other'
        other.mkdir()
        try:
            self.old.symlink_to(other, target_is_directory=True)
        except OSError as exc:
            if os.name == 'nt' and getattr(exc, 'winerror', None) == 1314:
                self.skipTest('Windows account lacks the privilege to create symlinks.')
            raise
        with self.assertRaisesRegex(ValueError, 'symlink'):
            archive(self.repo, True)
        self.assertTrue(self.old.is_symlink())

    def test_missing_canonical_mapping_blocks_move(self):
        self.fixture()
        path = self.repo / 'experiments' / CANONICAL / 'lab.json'
        path.write_text('{"lab_id":"lab02"}')
        with self.assertRaisesRegex(ValueError, 'Update main'):
            archive(self.repo, True)
        self.assertTrue(self.old.exists())


if __name__ == '__main__':
    unittest.main()
