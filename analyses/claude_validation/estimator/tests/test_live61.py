"""Runs blind/live61 (line-stream checks of Codex message 61): unit tests of the harness and the aggregates.

Run from analyses/claude_validation/estimator:

    python -X utf8 -B -m unittest tests.test_live61 -v

The harness tests use a fake block process (no model).  The receipt test needs a private copy of the files of
Codex at commit 1009228; it is built with build_copy.py from git into a temporary directory when git can read
this checkout and the commit is present, otherwise that test is skipped with a message.  AGGREGATES.json must be
reproduced from the stored runs.  The full rerun with the frozen models (run_all.py) is not repeated here.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
L = HERE / "blind" / "live61"


def repository():
    try:
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if top.returncode:
        return None
    root = top.stdout.strip()
    if subprocess.run(["git", "-C", root, "cat-file", "-e", "1009228^{commit}"], capture_output=True).returncode:
        return None
    return root


class Live61(unittest.TestCase):
    def test_harness_unit_tests(self):
        env = dict(os.environ)
        with tempfile.TemporaryDirectory() as tmp:
            root = repository()
            expected = "Ran 30 tests"
            if root:
                src = Path(tmp) / "src"  # build_copy.py creates this directory itself
                r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(L / "build_copy.py"), root, str(src)],
                                   capture_output=True, timeout=1800)
                self.assertEqual(r.returncode, 0, (r.stdout + r.stderr).decode("utf-8", "replace")[-2000:])
                env["LIVE61_SRC"] = str(src)
            r = subprocess.run([sys.executable, "-X", "utf8", "-B", str(L / "test_harness.py"), "-v"],
                               capture_output=True, timeout=1800, cwd=str(L), env=env)
            out = (r.stdout + r.stderr).decode("utf-8", "replace")
            self.assertEqual(r.returncode, 0, out[-3000:])
            self.assertIn(expected, out)
            if not root:
                self.assertIn("skipped", out)

    def test_aggregates_follow_from_the_stored_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "live61"
            shutil.copytree(L, copy)
            r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(copy / "make_aggregates.py")],
                               capture_output=True, timeout=600, cwd=str(copy))
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual(json.loads((copy / "AGGREGATES.json").read_bytes()),
                             json.loads((L / "AGGREGATES.json").read_bytes()))
            text = (L / "AGGREGATES.json").read_text(encoding="utf-8")
            for mark in ("claude" + "-checks", "F:" + "/", "C:" + "/Users"):
                self.assertNotIn(mark, text)


if __name__ == "__main__":
    unittest.main()
