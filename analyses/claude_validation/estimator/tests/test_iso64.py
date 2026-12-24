"""Runs blind/iso64 (independence of the histories of two tasks of one session, Codex message 64): unit tests of the
generator and the comparison, and the recount of every number from the stored runs.

Run from analyses/claude_validation/estimator:

    python -X utf8 -B -m unittest tests.test_iso64 -v

No estimator is run here.  The 390 runs are stored in blind/iso64/runs; compare64.py --check recomputes RESULT.json
and tables64.md from them and compares both byte for byte, tables_iso.py --check does the same for tables64_iso.md.
The full rerun with the private copies of 1009228 and 91126bb9 (run64.py) is not repeated here.  Synthetic check of
the independence of task histories only, never of phase accuracy.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
D = HERE / "blind" / "iso64"
PLAN_SHA256 = "a3c9049968a0d49b17963cd3f1a080c8f98b7d984de2d5c3a3d16a78cc0f7ad1"
KINDS = ("possible", "single", "full", "content", "missing")


def run(*args):
    r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", *map(str, args)], capture_output=True,
                       timeout=1800, cwd=str(D))
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


class Iso64(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads((D / "RESULT.json").read_bytes())

    def test_unit_tests(self):
        rc, out = run(D / "test_iso64.py", "-v")
        self.assertEqual(rc, 0, out[-3000:])
        self.assertIn("Ran 18 tests", out)

    def test_result_and_tables_follow_from_the_stored_runs(self):
        rc, out = run(D / "compare64.py", D, "--check")
        self.assertEqual(rc, 0, out[-3000:])
        self.assertIn("check: OK", out)
        rc, out = run(D / "tables_iso.py", D, "--check")
        self.assertEqual(rc, 0, out[-3000:])
        self.assertIn("check: OK", out)

    def test_plan_is_reproduced_by_the_generator(self):
        code = ("import json, sys; sys.path.insert(0, sys.argv[1]); import gen64; "
                "sys.stdout.write(json.dumps(gen64.plan(), sort_keys=True, indent=1) + '\\n')")
        r = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(D)], capture_output=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        stored = (D / "plan64.json").read_bytes()
        self.assertEqual(r.stdout.replace(b"\r\n", b"\n"), stored)
        self.assertEqual(hashlib.sha256(stored).hexdigest(), PLAN_SHA256)
        self.assertEqual(json.loads((D / "runs" / "index.json").read_bytes())["plan_sha256"], PLAN_SHA256)
        self.assertEqual(self.result["inputs"]["plan_sha256"], PLAN_SHA256)

    def test_health_of_the_runs(self):
        h = self.result["health"]
        self.assertEqual((h["runs"], h["requests"], h["replies"]), (390, 11234, 11234))
        self.assertEqual((h["rc_nonzero"], h["problems"], h["killed_at_stop"], h["stderr_nonempty"],
                          h["trailing_stdout"]), (0, 0, 0, 0, 0))

    def test_no_mismatch_with_full_denominators(self):
        s = self.result["summary"]
        expected = {("live92", "same_key_V1"): 1476, ("live92", "same_key_V2"): 1476,
                    ("live92", "same_key_V3"): 1512, ("live92", "orig_key"): 1476, ("live92", "pair"): 756,
                    ("live92", "sep_key_invariance"): 164, ("live92", "paced_vs_unpaced"): 28,
                    ("live92", "paced_vs_separate"): 56,
                    ("live96", "same_key_V1"): 2628, ("live96", "same_key_V2"): 2628,
                    ("live96", "same_key_V3"): 2700, ("live96", "orig_key"): 2628, ("live96", "pair"): 1350,
                    ("live96", "sep_key_invariance"): 292, ("live96", "paced_vs_unpaced"): 50,
                    ("live96", "paced_vs_separate"): 100,
                    ("stub", "stub_sep_vs_live92_sep"): 28}
        for (est, comp), n in expected.items():
            t = s[est][comp]
            self.assertEqual(t["denominator"], n, (est, comp))
            self.assertEqual([t[k] for k in KINDS], [0] * len(KINDS), (est, comp))

    def test_the_example_can_show_a_dependence(self):
        """The histories are distinguishable and the merged control stub is caught: the zeros above are not empty."""
        s = self.result["summary"]
        got = {k: tuple(s[k[0]][k[1]][x] for x in ("denominator", "possible", "full", "content"))
               for k in (("live92", "sensitivity_a_vs_b_from_end"), ("live92", "sensitivity_last_window"),
                         ("live92", "control_other_history"), ("live96", "sensitivity_a_vs_b_from_end"),
                         ("live96", "sensitivity_last_window"), ("live96", "control_other_history"),
                         ("stub", "same_key"), ("stub", "pair"))}
        self.assertEqual(got, {("live92", "sensitivity_a_vs_b_from_end"): (66, 40, 66, 66),
                               ("live92", "sensitivity_last_window"): (12, 2, 12, 12),
                               ("live92", "control_other_history"): (1188, 720, 1188, 1188),
                               ("live96", "sensitivity_a_vs_b_from_end"): (114, 23, 104, 99),
                               ("live96", "sensitivity_last_window"): (24, 3, 24, 23),
                               ("live96", "control_other_history"): (2052, 414, 1872, 1782),
                               ("stub", "same_key"): (156, 9, 120, 120),
                               ("stub", "pair"): (36, 2, 34, 34)})

    def test_no_machine_paths(self):
        """The private copies (copy/, copy96/; ignored by .gitignore) are not part of the results and are skipped."""
        self.assertEqual((D / ".gitignore").read_text(encoding="utf-8").split(), ["copy/", "copy96/"])
        for p in D.rglob("*"):
            if p.relative_to(D).parts[0] in ("copy", "copy96"):
                continue
            if p.is_file() and p.suffix in (".py", ".md", ".json"):
                text = p.read_text(encoding="utf-8")
                # the marks are assembled so that this file does not contain them (tests/test_inventory50.py
                # scans the whole estimator tree for the same marks)
                for bad in ("F" + ":/", "F" + ":\\", "claude" + "-checks", "C" + ":\\Users", "C" + ":/Users"):
                    self.assertNotIn(bad, text, p.relative_to(D))


if __name__ == "__main__":
    unittest.main()
