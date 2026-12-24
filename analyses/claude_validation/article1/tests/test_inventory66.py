"""Runs article1/inventory66 (Codex message 66, item 3): the verifiable inventory of the revisions e6990f2 and
f2063b0 for long-term storage.

Run from analyses/claude_validation/article1:

    python -X utf8 -B -m unittest tests.test_inventory66 -v

The unit tests build a small temporary git repository.  The stored-data check recomputes the core of
inventory66.json from this checkout's own repository when git can read it and the two commits are present;
otherwise that check is skipped with a message (a skip is not a pass).
"""
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
D = HERE / "inventory66"


def repository():
    try:
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if top.returncode:
        return None
    root = top.stdout.strip()
    for commit in ("e6990f2", "f2063b0"):
        if subprocess.run(["git", "-C", root, "cat-file", "-e", commit + "^{commit}"], capture_output=True).returncode:
            return None
    return root


class Inventory66(unittest.TestCase):
    def test_inventory_unit_and_stored_data_tests(self):
        env = dict(os.environ)
        root = repository()
        if root:
            env["INVENTORY66_REPO"] = root
        else:
            env.pop("INVENTORY66_REPO", None)
        r = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "unittest", "test_inventory66", "-v"],
                           capture_output=True, timeout=3600, cwd=str(D), env=env)
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out[-3000:])
        self.assertIn("Ran 25 tests", out)
        if not root:
            self.assertIn("skipped", out)


if __name__ == "__main__":
    unittest.main()
