"""Tests of the recomputation: scoring logic, data integrity and the stated numbers."""
import hashlib
import json
import math
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import bounds as B
import pilot3
import reliability as R


def window(x, b, action="aE", disturbed=False):
    return dict(X=list(x), b=list(b), action=action, disturbed=disturbed)


class Scoring(unittest.TestCase):
    limits = [20, 100, 100, .75]

    def test_violation_uses_residual_budget(self):
        self.assertFalse(R.violated(window([2, 5, 50, .1], [2, 25, 80, .1])))
        self.assertTrue(R.violated(window([3, 5, 50, .1], [2, 25, 80, .1])))
        self.assertTrue(R.violated(window([0, 26, 50, .1], [2, 25, 80, .1])))

    def test_exhausted_budget_counts_only_new_errors(self):
        self.assertFalse(R.violated(window([0, 5, 50, 0], [-1, 25, 80, .1], "a0")))
        self.assertTrue(R.violated(window([1, 5, 50, 0], [-1, 25, 80, .1], "a0")))

    def test_infinite_bound_never_admits(self):
        w = window([0, 5, 50, .1], self.limits)
        self.assertFalse(R.admitted([1, 10, math.inf, .2], w))
        self.assertTrue(R.admitted([1, 10, 100, .2], w))
        self.assertFalse(R.admitted([1, 101, 100, .2], w))

    def test_score_keeps_every_window_in_the_denominator(self):
        pairs = [
            (window([0, 5, 50, .1], self.limits), [1, 10, 100, .2]),                 # covered, admitted, harmless
            (window([2, 12, 50, .5], self.limits), [1, 10, 100, .2]),                # three components exceeded
            (window([25, 5, 50, .1], self.limits), [30, 200, 100, .2]),              # violated and forbidden
            (window([25, 5, 50, .1], self.limits), [20, 10, 100, .2]),               # violated and admitted
            (window([0, 5, 50, 0], self.limits, "a0", True), [1, math.inf, 100, 0]),  # no finite bound
        ]
        s = R.score(pairs)
        self.assertEqual(s["windows"], 5)
        self.assertEqual(s["covered_all_four"]["k"], 3)
        self.assertEqual(s["covered_all_four"]["n"], 5)
        self.assertEqual(s["covered_all_four_finite_bound"], dict(s["covered_all_four_finite_bound"], k=2, n=4))
        self.assertEqual(s["covered"]["errors"]["k"], 3)
        self.assertEqual(s["exceeded_two_or_more"], 1)
        self.assertEqual(s["no_finite_bound"], 1)
        self.assertEqual(s["disturbed_windows"], 1)
        self.assertEqual(s["admission"]["change"], dict(windows=4, admitted=3, violated=2, admitted_violated=1,
                                                        forbidden_harmless=0, forbidden_violated=1))
        self.assertEqual(s["admission"]["keep"]["forbidden_harmless"], 1)
        self.assertEqual(s["exceedance_size"]["p95_ms"]["n"], 1)
        self.assertEqual(s["exceedance_size"]["p95_ms"]["max"], 2.0)

    def test_quantile(self):
        self.assertEqual(R.quantile([1, 2, 3, 4], .5), 2.5)
        self.assertIsNone(R.quantile([], .5))

    def test_cpu_cap(self):
        self.assertEqual(R.cap([1, 2, 130.0, 3]), [1, 2, 100.0, 3])
        self.assertTrue(math.isinf(R.cap([1, 2, math.inf, 3])[2]))


class Data(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.W = R.load()
        cls.result = json.loads(R.RESULT.read_text(encoding="utf-8"))

    def test_table_checksum_and_size(self):
        src = json.loads((HERE / "data" / "SOURCES.json").read_text(encoding="utf-8"))
        text = R.TABLE.read_text(encoding="utf-8")          # line ends are normalised on reading
        self.assertEqual(hashlib.sha256(text.encode("utf-8")).hexdigest(), src["table_sha256"])
        self.assertEqual(len(self.W), src["windows"])
        self.assertEqual(len(self.W), 1532)
        self.assertEqual(len(src["archives"]), 8)

    def test_stored_components_equal_recomputed(self):
        self.assertEqual(sum(w[f"X{j}"] != w[f"R{j}"] for w in self.W for j in "1234"), 0)

    def test_time_order_inside_series(self):
        for s in R.ORDER:
            stamps = [w["utc_completed"] for w in self.W if w["series"] == s]
            self.assertEqual(stamps, sorted(stamps))

    def test_every_planned_split_is_ordered_as_declared(self):
        C = R.cells(self.W)
        for family, name, sources, target, stages, earlier in R.plan_splits(C):
            src = [w for k in sources for w in C[k]["calibration"]]
            test = [w for st in stages for w in C[target].get(st, [])]
            self.assertTrue(src and test, name)
            if earlier:
                self.assertLess(max(w["key"] for w in src), min(w["key"] for w in test), name)
            else:
                self.assertIn("source later", family)

    def test_rule_reproduces_recorded_forecast(self):
        r = R.stated(self.W)["rule_reproduction"]
        self.assertEqual((r["identical"], r["windows"]), (990, 990))

    def test_stated_numbers(self):
        s = R.stated(self.W)
        r8 = s["r08_evaluation"]
        self.assertEqual((r8["exceeded"], r8["windows"]), (4, 144))
        self.assertEqual(sum(c["exceeded_readiness_only"] for c in r8["by_action"].values()), 4)
        self.assertEqual(sum(c["exceeded_with_delay"] for c in r8["by_action"].values()), 4)
        self.assertEqual(r8["by_cycle"]["2"]["delay_assigned"] if "2" in r8["by_cycle"] else r8["by_cycle"][2]["delay_assigned"], 0)
        t = s["environment_transfer_fixed_actions"]["ci_tables_on_local"]
        self.assertEqual((t["windows_exceeding_any"], t["windows"], t["pairs_exceeded"], t["pairs"]), (129, 324, 252, 648))
        same = s["two_versions_same_windows"]["r08"]
        self.assertEqual(same["table2_on_cycle1"]["exceeded"], same["table1_on_cycle1"]["exceeded"])

    def test_known_exceedance_counts_of_earlier_review(self):
        rec = R.recorded(self.W)["all_windows"]
        def misses(series):
            s = rec[f"series {series}|all"]["covered_all_four"]
            return s["n"] - s["k"], s["n"]
        self.assertEqual(misses("r01"), (3, 72))
        self.assertEqual(misses("r02"), (11, 144))
        self.assertEqual(misses("r06"), (28, 180))      # 28 of 144 evaluation windows, 0 of 36 qualification windows

    def test_stored_result_is_reproduced(self):
        self.assertEqual(R.main([]), 0)

    def test_malformed_table_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "windows.csv"
            text = R.TABLE.read_text(encoding="utf-8").splitlines()
            bad.write_text("\n".join([text[0], text[1].replace(",local,", ",local,x", 1)]) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                R.load(bad)


class ThirdPilot(unittest.TestCase):
    def test_counts(self):
        s = pilot3.summary(pilot3.episodes())
        t = s["total"]
        self.assertEqual(s["episodes"], 800)
        self.assertEqual((t["routine_lost_norm_ok"], t["routine_norm_ok"], t["routine_assigned"]), (24, 390, 400))
        self.assertEqual(t["routine_lost"], 34)
        self.assertEqual(t["forecast_exceeded"], 0)
        self.assertEqual([s["by_policy"][p]["routine_lost_norm_ok"] for p in ("static", "phase", "linked", "direct", "reactive")],
                         [0, 4, 10, 10, 0])

    def test_incomplete_log_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            for f in pilot3.OBSERVED.iterdir():
                shutil.copy(f, tmp)
            path = Path(tmp) / "service.jsonl"
            lines = path.read_text(encoding="utf-8").splitlines()
            last_step = max(i for i, line in enumerate(lines) if '"kind":"step"' in line.replace(" ", ""))
            del lines[last_step]
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                pilot3.episodes(Path(tmp))


if __name__ == "__main__":
    unittest.main()
