"""Runs common/evidence65 (Codex message 65): the census of stand blocks per policy (blocks65.py) and the census of
the saved policy-comparison series of articles 3-5 (series65.py), each with its own unit tests.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_evidence65 -v

The synthetic tests need nothing.  The recounts on stored data need a checkout of main at 727989b7 (or a later
revision with the same series files) named by CV_MAIN65_ROOT; the branch root is this checkout.  Without it those
recounts are skipped with a message; a skip is not a pass.
"""
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]       # common/
E = HERE / "evidence65"
BRANCH_ROOT = HERE.parents[2]                   # root of this checkout
STAND57 = "analyses/article_chain_20261221/stand57/capture.json.gz"


def run(args, env=None):
    r = subprocess.run([sys.executable, "-X", "utf8", "-B", *map(str, args)], capture_output=True, timeout=3600,
                       cwd=str(E), env=env)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


def main_root():
    root = os.environ.get("CV_MAIN65_ROOT")
    if root and (Path(root) / STAND57).is_file():
        return root
    return None


class Evidence65(unittest.TestCase):
    def test_stand_blocks(self):
        env = dict(os.environ)
        env["BLOCKS65_BRANCH_ROOT"] = str(BRANCH_ROOT)
        root = main_root()
        if root:
            env["BLOCKS65_MAIN_ROOT"] = root
        else:
            env.pop("BLOCKS65_MAIN_ROOT", None)
        rc, out = run(["-m", "unittest", "test_blocks65", "-v"], env)
        self.assertEqual(rc, 0, out[-3000:])
        self.assertIn("Ran 20 tests", out)
        if not root:
            self.assertIn("skipped", out)

    def test_series_unit_tests(self):
        rc, out = run(["-m", "unittest", "test_series65", "-v"])
        self.assertEqual(rc, 0, out[-3000:])
        self.assertIn("Ran 19 tests", out)

    def test_series_recount_on_stored_data(self):
        root = main_root()
        if not root:
            self.skipTest("CV_MAIN65_ROOT (checkout of main at 727989b7) is not set")
        rc, out = run(["-I", "series65.py", "--root", root, "--check", "series65.json"])
        self.assertEqual(rc, 0, out[-3000:])


if __name__ == "__main__":
    unittest.main()
