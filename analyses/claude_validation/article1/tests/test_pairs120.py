"""The 120 pairs of the main series of article 1 (Codex message 42): recount of the stored archive.

The test extracts evidence/main_51331828409/evidence.zip into a temporary directory, runs
analysis/pairs120.py and checks that the result equals the stored
evidence/main_51331828409/pairs120.json and its summary table PAIRS120.md, that every served count, status, T_b, T_f and censored
bound equals the frozen analysis of the run (main/metrics.json), and the denominators sent to
Codex in message 11. Nothing here is a new measurement.
"""
from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import support  # noqa: F401  (puts executor/ and analysis/ on sys.path)
import pairs120

ARTICLE = Path(__file__).resolve().parents[1]
EVID = ARTICLE / "evidence" / "main_51331828409"
ZIP = EVID / "evidence.zip"
TOL_MS = 1e-6


class Pairs120(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not ZIP.is_file():
            raise unittest.SkipTest("evidence/main_51331828409/evidence.zip is not present")
        cls.tmp = tempfile.TemporaryDirectory()
        with zipfile.ZipFile(ZIP) as archive:
            names = archive.namelist()
            unsafe = [n for n in names if n.startswith("/") or ".." in n.split("/")]
            if unsafe:
                raise AssertionError("unsafe names in the archive: %r" % unsafe[:5])
            archive.extractall(cls.tmp.name)
        cls.main = Path(cls.tmp.name) / "main"
        cls.result = pairs120.analyse(cls.main)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_reproduces_the_stored_file(self):
        text = json.dumps(self.result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
        self.assertEqual(text, (EVID / "pairs120.json").read_text(encoding="utf-8"))

    def test_agrees_with_the_frozen_analysis(self):
        runs = json.loads((self.main / "metrics.json").read_text(encoding="utf-8"))["runs"]
        self.assertEqual(len(self.result["rows"]), 2 * len(runs))
        for row in self.result["rows"]:
            ref = runs[row["run_id"]][row["client"]]
            rec = ref["recovery"]
            key = (row["run_id"], row["client"])
            self.assertEqual((row["served"], row["status"], row["first_fail_slot"]),
                             (ref["n_ok"], rec["status"], rec["first_not_ok_slot"]), key)
            for mine, theirs in (("T_b_ns", "T_recovery_ms"), ("T_f_ns", "T_after_failure_ms"),
                                 ("lower_b_ns", "censored_T_recovery_lower_bound_ms"),
                                 ("lower_f_ns", "censored_T_after_failure_lower_bound_ms")):
                if rec[theirs] is None:
                    self.assertIsNone(row[mine], key)
                else:
                    self.assertLess(abs(row[mine] / 1e6 - rec[theirs]), TOL_MS, key)

    def test_denominators_of_the_switch_runs(self):
        got = {k: (g["status"]["no_disruption"], g["status"]["recovered"], g["status"]["censored"],
                   g["first_fail_kind"]["admitted"], g["first_fail_kind"]["skipped_busy"],
                   g["T_b"]["n"], g["T_f"]["n"], g["T_e"]["n"], g["censored_lower_b"]["n"])
               for k, g in self.result["groups"].items() if "/switch/" in k}
        self.assertEqual(got, {
            "cached_ip/switch/probe": (0, 0, 30, 30, 0, 0, 0, 0, 30),
            "refresh_after_failure/switch/probe": (0, 30, 0, 30, 0, 30, 30, 30, 0),
            "resolve_each_request/switch/probe": (22, 8, 0, 8, 0, 8, 8, 8, 0),
            "gateway/switch/probe": (21, 9, 0, 8, 1, 9, 9, 8, 0),
            "cached_ip/switch/legit": (24, 6, 0, 6, 0, 6, 6, 6, 0),
            "refresh_after_failure/switch/legit": (26, 4, 0, 4, 0, 4, 4, 4, 0),
            "resolve_each_request/switch/legit": (22, 8, 0, 8, 0, 8, 8, 8, 0),
            "gateway/switch/legit": (21, 9, 0, 9, 0, 9, 9, 9, 0)})
        static = [g for k, g in self.result["groups"].items() if "/static/" in k]
        self.assertEqual(len(static), 8)
        self.assertTrue(all(g["status"]["no_disruption"] == g["runs"] == 30 and g["lost"] == 0 for g in static))

    def test_sums_and_rule_checks(self):
        r = self.result
        self.assertEqual(r["pairs_count"], 120)
        self.assertEqual(r["C_numerator_of_1200"], 1139)
        self.assertEqual(r["D_numerator_sums_of_1200"], {
            "cached_ip/probe": 1199, "refresh_after_failure/probe": 60, "resolve_each_request/probe": 16,
            "gateway/probe": 38, "cached_ip/legit": 23, "refresh_after_failure/legit": 14,
            "resolve_each_request/legit": 34, "gateway/legit": 37})
        self.assertEqual(sorted(set(r["rule_checks"].values())), [0])
        self.assertEqual(sum(1 for d in r["C_by_block_of_40"] if d == 38), 29)

    def test_summary_table_reproduces_the_stored_file(self):
        self.assertEqual(pairs120.to_markdown(self.result), (EVID / "PAIRS120.md").read_text(encoding="utf-8"))

    def test_three_durations_of_refresh_after_failure(self):
        g = self.result["groups"]["refresh_after_failure/switch/probe"]
        self.assertEqual((g["T_b"]["median_ms"], g["T_f"]["median_ms"], g["T_e"]["median_ms"]),
                         (1125.06259, 1001.414481, 200.33656))


if __name__ == "__main__":
    unittest.main()
