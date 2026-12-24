"""Checks of blind/ (labelling rules and blind-set plan, Codex messages 53-55).

Run from analyses/claude_validation/estimator:

    CV_R04_DATA=<root with ci_42402502702/ and ci_42482307360/> python -X utf8 -B -m unittest tests.test_blind -v

The sample-size program needs scipy; the recount of pairs84 needs the extracted lab03 r04 series
(CV_R04_DATA, see test_transfer51.py).  Missing inputs give a skip with a message; a skip is not a pass.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
B = HERE / "blind"


def run(args):
    return subprocess.run([sys.executable, "-I", "-X", "utf8", "-B"] + [str(a) for a in args], capture_output=True,
                          timeout=3600)


class Stored(unittest.TestCase):
    def test_documents_hold_the_answers(self):
        rules = (B / "LABEL_RULES.md").read_text(encoding="utf-8")
        plan = (B / "BLIND_SET_PLAN.md").read_text(encoding="utf-8")
        for text in ("7eb58d93", "0c493f77", "bc7c054a", "02c0d010"):
            self.assertIn(text, plan)
        for text in ("319", "1290", "HTTP-вариант", "Время фактического изменения и первое наблюдение",
                     "t_prev_end_ns", "t_new_start_ns", "13dc0c2"):
            self.assertIn(text, rules)
        for text in ("13dc0c2", "166e1946", "К1", "К2", "К3", "К4"):
            self.assertIn(text, plan)
        self.assertNotIn("вариантом background на проекции", rules)
        for doc in (rules, plan):
            self.assertIsNone(re.search(r"(\bE2/|\bE3/|\bP2/|\bCR/|m53/|\bV/run)", doc))

    def test_recount_of_pairs84_matches_codex(self):
        ours = json.loads((B / "verify53" / "out" / "recount84.json").read_text(encoding="utf-8"))
        text = json.dumps(ours)
        for number in ("1305", "1290", "319", "327"):
            self.assertIn(number, text)


class Examples(unittest.TestCase):
    def test_worked_examples_are_recomputed(self):
        r = run([B / "verify56" / "example137_check.py"])
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        self.assertEqual(json.loads(r.stdout), json.loads((B / "verify56" / "example137_check.json").read_text(encoding="utf-8")))
        r = run([B / "verify53" / "scripts" / "example66_check.py"])
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        out = r.stdout.decode("utf-8")
        self.assertIn("boundaries 7 known changes 5", out)


class Rerun(unittest.TestCase):
    def test_sample_size(self):
        if importlib.util.find_spec("scipy") is None:
            self.skipTest("scipy is not available")
        with tempfile.TemporaryDirectory() as tmp:
            r = run([B / "power" / "power_p2.py", Path(tmp) / "power.json"])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual(json.loads((Path(tmp) / "power.json").read_text(encoding="utf-8")),
                             json.loads((B / "power" / "power_p2.json").read_text(encoding="utf-8")))

    def test_pairs84_recount(self):
        root = os.environ.get("CV_R04_DATA")
        if not root or not (Path(root) / "ci_42402502702" / "attempt_1" / "main_eps0" / "runs").is_dir():
            self.skipTest("CV_R04_DATA with the extracted lab03 r04 series not set")
        with tempfile.TemporaryDirectory() as tmp:
            r = run([B / "verify53" / "scripts" / "recount84.py", root, Path(tmp) / "recount84.json"])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual(json.loads((Path(tmp) / "recount84.json").read_text(encoding="utf-8")),
                             json.loads((B / "verify53" / "out" / "recount84.json").read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
