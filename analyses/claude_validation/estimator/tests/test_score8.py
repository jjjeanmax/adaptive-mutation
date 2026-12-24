"""Runs blind/score8 (section 8 scoring program, Codex message 58) and its strict-report comparison.

Run from analyses/claude_validation/estimator:

    python -X utf8 -B -m unittest tests.test_score8 -v

The 70 own tests of score8 run on the 19 stored examples (standard library only); test_stream63.py (43 tests)
checks the stream reconciliation of message 63 and test_rule65.py (2 tests) the rule of message 65 for a block
without log whose windows have receipts.  The strict report of
Codex (group_check87.py of revision 13dc0c2) is rerun on a copy of the score8 directory in a temporary
directory from a private copy of the 35 files of manifest87.json taken with git; it is skipped with a
message when git cannot read this checkout or the commits 13dc0c2 and 02772090 are absent.  A skip is not a
pass.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
S = HERE / "blind" / "score8"


def repository():
    try:
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "git is not available: %s" % exc
    if top.returncode:
        return None, "git cannot read this checkout: " + top.stderr.strip()[:300]
    root = top.stdout.strip()
    for commit in ("13dc0c2", "02772090"):
        if subprocess.run(["git", "-C", root, "cat-file", "-e", commit + "^{commit}"], capture_output=True).returncode:
            return None, "commit %s is absent" % commit
    return root, None


class Score8(unittest.TestCase):
    def test_own_tests_pass(self):
        r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(S / "test_score8.py")], capture_output=True,
                           timeout=1800, cwd=str(S))
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out[-3000:])
        self.assertIn("Ran 70 tests", out)

    def test_stream_rules_of_message_63(self):
        r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(S / "test_stream63.py")], capture_output=True,
                           timeout=1800, cwd=str(S))
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out[-3000:])
        self.assertIn("Ran 43 tests", out)

    def test_rule_of_message_65(self):
        r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(S / "test_rule65.py")], capture_output=True,
                           timeout=1800, cwd=str(S))
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out[-3000:])
        self.assertIn("Ran 2 tests", out)

    def test_strict_report_is_reproduced(self):
        root, reason = repository()
        if root is None:
            self.skipTest(reason)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "score8"
            shutil.copytree(S, copy)
            r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(copy / "strict" / "run_strict.py"), root],
                               capture_output=True, timeout=3600, cwd=str(copy))
            self.assertEqual(r.returncode, 0, (r.stdout + r.stderr).decode("utf-8", "replace")[-3000:])
            self.assertEqual(json.loads((copy / "strict" / "compare.json").read_bytes()),
                             json.loads((S / "strict" / "compare.json").read_bytes()))
            for stored in sorted((S / "strict").rglob("group_check87.json")):
                rel = stored.relative_to(S)
                self.assertEqual((copy / rel).read_bytes(), stored.read_bytes(), str(rel))


if __name__ == "__main__":
    unittest.main()
