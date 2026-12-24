"""Reruns of the inventory programs behind DATA_SUFFICIENCY.md (Codex message 50).

Run from analyses/claude_validation/estimator:

    CV_MAIN_ROOT=<checkout of main at 335bb4a or later> CV_R04_DATA=<root with ci_42402502702/ and ci_42482307360/> \
        python -X utf8 -B -m unittest tests.test_inventory50 -v

CV_MAIN_ROOT must hold experiments/article2-attack-state-lab-v02/phase_replay/result.json and
analyses/article_chain_20261221/phase_size81.json.  CV_R04_DATA is a directory where the five lab03 r04
evidence zips of main (experiments/article3-mutation-selection-lab-v03/results/r04/) were extracted as
data: <root>/ci_42402502702/attempt_1/main_eps0/runs/*.json and
<root>/ci_42482307360/attempt_1_<series>/main_<series>/runs/*.json.  Without them the reruns are skipped
with a message; a skip is not a pass.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
INV = HERE / "inventory50"
SERIES = {
    "r04_main_scan.json": "ci_42402502702/attempt_1/main_eps0",
    "scan_x_arm_eps0.10.json": "ci_42482307360/attempt_1_eps0.10/main_eps0.10",
    "scan_x_arm_eps0.25.json": "ci_42482307360/attempt_1_eps0.25/main_eps0.25",
    "scan_x_arm_q0doubt0.50.json": "ci_42482307360/attempt_1_q0doubt0.50/main_q0doubt0.50",
    "scan_x_arm_rho0.50.json": "ci_42482307360/attempt_1_rho0.50/main_rho0.50",
}


def run(args):
    return subprocess.run([sys.executable, "-I", "-X", "utf8", "-B"] + args, capture_output=True, timeout=1800)


class Stored(unittest.TestCase):
    def test_table_and_checks_are_consistent(self):
        data = json.loads((HERE / "data_sufficiency.json").read_text(encoding="utf-8"))
        s = data["checks_summary"]
        self.assertEqual(s["total"], len(data["checks"]))
        self.assertEqual(s["confirmed"] + s["refuted"] + s["unverified"], s["total"])
        self.assertEqual((s["total"], s["confirmed"], s["refuted"], s["unverified"]), (59, 51, 3, 5))
        self.assertEqual(len(data["combined_table"]), 21)
        doc = (HERE / "DATA_SUFFICIENCY.md").read_text(encoding="utf-8")
        for row in data["combined_table"]:
            self.assertIn(row["archive"].replace("|", "/"), doc)
        agree = [c["agree"] for c in data["estimator_contract"]["report81_checks"]]
        self.assertEqual((len(agree), sum(agree)), (31, 30))

    def test_no_machine_paths(self):
        marks = ("claude" + "-checks", "C:" + "/Users", "F:" + "/claude")
        for p in HERE.rglob("*"):
            if p.is_file() and p.suffix in (".md", ".json", ".py"):
                text = p.read_text(encoding="utf-8")
                for mark in marks:
                    self.assertNotIn(mark, text, p.name)


class Rerun(unittest.TestCase):
    def test_report81_numbers(self):
        root = os.environ.get("CV_MAIN_ROOT")
        need = ("experiments/article2-attack-state-lab-v02/phase_replay/result.json",
                "analyses/article_chain_20261221/phase_size81.json")
        if not root or not all((Path(root) / n).is_file() for n in need):
            self.skipTest("CV_MAIN_ROOT with result.json and phase_size81.json (main 335bb4a or later) not set")
        r = run([str(INV / "report81" / "recompute81.py"), root])
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        self.assertEqual(json.loads(r.stdout), json.loads((INV / "report81" / "recompute81.json").read_bytes()))

    def test_lab03_r04_scans(self):
        root = os.environ.get("CV_R04_DATA")
        if not root or not (Path(root) / SERIES["r04_main_scan.json"] / "runs").is_dir():
            self.skipTest("CV_R04_DATA with the extracted lab03 r04 series not set")
        for name, rel in SERIES.items():
            r = run([str(INV / "scans" / "r04scan.py"), str(Path(root) / rel)])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual(json.loads(r.stdout), json.loads((INV / "out" / name).read_bytes()), name)


if __name__ == "__main__":
    unittest.main()
