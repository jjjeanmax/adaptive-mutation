"""Rerun of limits55/run_checks.py (checks of limits86.py and lag86.py of Codex, message 55).

Run from analyses/claude_validation/estimator:

    python -X utf8 -B -m unittest tests.test_limits55 -v

The runner takes the files of Codex from commit ca1dcc30 with git show and runs six checks in separate
interpreters; their outputs must equal the stored ones in limits55/out/.  Skipped with a message when
numpy is missing, git cannot read this checkout or the commit is absent.  A skip is not a pass.
"""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
L = HERE / "limits55"


def repository():
    if importlib.util.find_spec("numpy") is None:
        return None, "numpy is not available"
    try:
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "git is not available: %s" % exc
    if top.returncode:
        return None, "git cannot read this checkout: " + top.stderr.strip()[:300]
    root = top.stdout.strip()
    if subprocess.run(["git", "-C", root, "cat-file", "-e", "ca1dcc30^{commit}"], capture_output=True).returncode:
        return None, "commit ca1dcc30 is absent"
    return root, None


class Stored(unittest.TestCase):
    def test_key_numbers_of_the_report(self):
        doc = (L / "LIMITS55.md").read_text(encoding="utf-8")
        for number in ("604", "596", "328", "581", "800 из 800", "936 из 936", "768", "772"):
            self.assertIn(number, doc)
        synth = (L / "out" / "synth_check.out").read_text(encoding="utf-8")
        self.assertIn("{True: 186, False: 614}", synth)
        self.assertIn("disagreements []", synth)
        self.assertIn("total mismatches 0", (L / "out" / "lag_synth.out").read_text(encoding="utf-8"))
        self.assertIn("OK", (L / "out" / "test_limits86.out").read_text(encoding="utf-8"))


class Rerun(unittest.TestCase):
    def test_checks_reproduce(self):
        root, reason = repository()
        if root is None:
            self.skipTest(reason)
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(L / "run_checks.py"), root, tmp],
                               capture_output=True, timeout=7200)
            self.assertEqual(r.returncode, 0, (r.stdout + r.stderr).decode("utf-8", "replace")[-2000:])
            for stored in sorted((L / "out").glob("*.out")):
                self.assertEqual((Path(tmp) / stored.name).read_bytes(), stored.read_bytes(), stored.name)


if __name__ == "__main__":
    unittest.main()
