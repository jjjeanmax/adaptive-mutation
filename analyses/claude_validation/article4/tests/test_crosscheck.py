"""Tests of the additions made after the blind second pass.

Evidence kind of everything checked here: recomputation of old logs, reading of
code and documents; the group-based spread is a calculation model.
"""
import datetime
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "crosscheck"))
import bounds as B
import lab_records as L
import pilot3
import reliability as R
import render


def window(x, b, u=None, action="aE"):
    return dict(X=list(x), b=list(b), U=list(u) if u else None, action=action)


class GroupSpread(unittest.TestCase):
    def test_hand_example(self):
        g = B.group_spread([(8, 10), (10, 10)])
        self.assertEqual((g["groups"], g["k"], g["n"]), (2, 18, 20))
        self.assertAlmostEqual(g["share"], 0.9)
        # 2/1 * ((8 - 9)^2 + (10 - 9)^2) / 20^2 = 0.01
        self.assertAlmostEqual(g["se_between_groups"], 0.1)
        self.assertAlmostEqual(g["se_independent_windows"], math.sqrt(0.9 * 0.1 / 20))
        self.assertEqual((g["group_share_min"], g["group_share_max"]), (0.8, 1.0))
        self.assertIsNone(g["t_interval"])              # the quantile for one degree of freedom is not tabulated

    def test_equal_groups_have_no_spread(self):
        g = B.group_spread([(9, 10)] * 7)
        self.assertAlmostEqual(g["se_between_groups"], 0.0)
        self.assertEqual(g["t_interval"], [0.9, 0.9])

    def test_interval_is_cut_to_the_unit_segment(self):
        g = B.group_spread([(10, 10)] * 6 + [(0, 10)])
        self.assertEqual(g["t_interval"][1], 1.0)
        self.assertGreaterEqual(g["t_interval"][0], 0.0)

    def test_one_group_is_an_error(self):
        with self.assertRaises(ValueError):
            B.group_spread([(5, 10)])
        with self.assertRaises(ValueError):
            B.group_spread([(0, 0), (0, 0)])


class JointScales(unittest.TestCase):
    def test_seven_scales_and_the_first_is_the_first_pass_scale(self):
        self.assertEqual(len(B.JOINT_SCALES), 7)
        self.assertEqual(next(iter(B.JOINT_SCALES.values())), B.JOINT_SCALE)
        self.assertEqual(len(set(B.JOINT_SCALES.values())), 7)

    def test_scale_changes_the_bound_but_not_the_rank(self):
        cols = [[0, 1, 2, 3, 4, 5, 6, 7, 8], [10] * 9, [50] * 9, [0.1] * 9]
        wide = B.conformal_joint(cols, .90, (1, 1000, 1000, 1000))
        self.assertEqual(wide[0], 8)                    # the score is the error count: rank 9 of 9
        narrow = B.conformal_joint(cols, .90, (1000, 1, 1000, 1000))
        self.assertEqual(narrow[1], 10)
        self.assertEqual(narrow[0], 10 * 1000)


class TwoDefinitionsOfViolation(unittest.TestCase):
    def test_flag_counts_a_spent_budget_without_new_errors(self):
        w = window([0, 5, 50, 0], [-1, 25, 80, .1], action="a0")
        self.assertFalse(R.violated(w))
        self.assertTrue(R.flag_violation(w))

    def test_both_agree_when_the_budget_is_not_spent(self):
        for x in ([2, 5, 50, .1], [3, 5, 50, .1], [0, 26, 50, .1]):
            w = window(x, [2, 25, 80, .1])
            self.assertEqual(R.violated(w), R.flag_violation(w))

    def test_event_totals(self):
        rows = [window([0, 5, 50, 0], [-1, 25, 80, .1], [1, 10, 100, 0]),      # flag only
                window([0, 12, 50, 0], [2, 25, 80, .1], [1, 10, 100, 0]),      # exceeded, not violated
                window([3, 30, 50, 0], [2, 25, 80, .1], [1, 10, 100, 0])]      # exceeded and violated
        a = R.event_totals(rows, R.violated)
        b = R.event_totals(rows, R.flag_violation)
        self.assertEqual((a["forecast_exceeded"], a["limit_violated"], a["both"]), (2, 1, 1))
        self.assertEqual((b["limit_violated"], b["violated_without_exceedance"]), (2, 1))
        self.assertEqual(a["exceeded_without_violation"], 1)
        self.assertEqual(a["failed_after_decision"], 3)


class Additions(unittest.TestCase):
    """The stored numbers of result.json["crosscheck"] against a fresh run on data/windows.csv."""

    @classmethod
    def setUpClass(cls):
        W = R.load()
        pooled = {}
        split = R.run_splits(W, pooled)
        cls.c = json.loads(json.dumps(R.crosscheck(W, split, pooled), sort_keys=True))
        cls.stored = json.loads(R.RESULT.read_text(encoding="utf-8"))

    def test_stored_section_equals_fresh_run(self):
        self.assertEqual(self.stored["crosscheck"], self.c)

    def test_two_rules(self):
        r = self.c["bound_rules"]
        self.assertEqual((r["v1"]["identical"], r["v1"]["windows_with_forecast"], r["v1"]["series"]),
                         (270, 270, ["r01", "r02", "r03"]))
        self.assertEqual((r["v2"]["identical"], r["v2"]["windows_with_forecast"]), (720, 720))

    def test_structure_behind_990_windows(self):
        s = self.c["coverage_structure"]
        self.assertEqual((s["series"], s["series_cycle_pairs"], s["calibration_cells"], s["tables"], s["nodes"]),
                         (7, 11, 13, 39, 2))
        self.assertEqual(sum(q["covered"]["k"] for q in s["by_series_cycle"]), 937)
        self.assertEqual(sum(q["covered"]["n"] for q in s["by_series_cycle"]), 990)
        self.assertEqual((s["pair_share_min"]["k"], s["pair_share_min"]["n"]), (71, 90))
        self.assertEqual(s["pairs_fully_covered"], 4)
        self.assertEqual(s["pair_span_minutes"], [1.36, 10.1])
        m = s["calculation_model"]["by_series_cycle"]
        self.assertGreater(m["se_between_groups"], 2 * m["se_independent_windows"])

    def test_best_case_is_pooled_over_two_cycles(self):
        best = [b for b in self.c["full_coverage_cases_for_change_actions"] if b["kept"] == 58]
        self.assertEqual(sorted(b["action"] for b in best), ["aE", "aS"])
        for b in best:
            self.assertEqual([(p["cycle"], p["kept"], p["delay_windows_dropped"], p["delay_windows_exceeded"])
                              for p in b["parts"]], [(1, 28, 2, 2), (2, 30, 0, 0)])

    def test_transfer_pair_by_pair(self):
        t = self.c["transfer_by_pair"]
        def kn(v):
            return v["k"], v["n"]
        self.assertEqual([kn(t["r03_on_r04"][c]) for c in ("cycle1", "cycle2")], [(0, 36), (0, 36)])
        self.assertEqual([kn(t["r03_on_r05"][c]) for c in ("cycle1", "cycle2")], [(0, 126), (1, 126)])
        self.assertEqual([kn(t["r04c2_on_r05"][c]) for c in ("cycle1", "cycle2")], [(126, 126), (126, 126)])
        self.assertEqual(kn(t["load_down"]["all"]), (229, 360))
        self.assertEqual(kn(t["load_down"]["inside_one_series"]), (103, 108))
        self.assertEqual([(r["k"], r["n"]) for r in t["load_down"]["by_split"]], [(35, 36), (68, 72), (0, 126), (126, 126)])
        self.assertEqual(kn(t["next_cycle"]["all"]), (930, 1026))
        self.assertEqual(kn(t["next_cycle"]["inside_one_series"]), (525, 540))
        self.assertEqual(kn(t["next_cycle"]["between_series"]), (405, 486))
        self.assertEqual(kn(t["ci_to_local"]["first_cycle_table_on_both_cycles"]["both"]), (220, 252))
        self.assertEqual(kn(t["ci_to_local"]["same_cycle_tables"]["both"]), (219, 252))
        self.assertEqual(t["conditions"]["r03"]["window_seconds"], [1.45])
        self.assertEqual(t["conditions"]["r05"]["window_seconds"], [5.2])

    def test_joint_conformal_bound(self):
        j = self.c["joint_conformal_090"]
        self.assertEqual((j["pooled"]["k"], j["pooled"]["n"]), (831, 918))
        self.assertEqual((j["splits"], j["splits_below_level"]), (11, 3))
        self.assertEqual((j["split_share_min"]["k"], j["split_share_min"]["n"]), (56, 72))
        self.assertEqual((j["split_share_max"]["k"], j["split_share_max"]["n"]), (71, 72))
        self.assertEqual((j["same_cycle_range"], j["next_cycle_range"]), ([816, 836], [792, 827]))
        self.assertEqual(len(j["scale_sensitivity"]), 7)
        single = self.c["conformal_090_per_indicator"]
        self.assertEqual(single["same_cycle"]["covered"], dict(errors=899, p95_ms=849, cpu_pct=834, ready_s=854))
        self.assertEqual(single["next_cycle"]["covered"], dict(errors=881, p95_ms=837, cpu_pct=795, ready_s=828))
        self.assertEqual((single["same_cycle"]["covered_all_four"]["k"], single["next_cycle"]["covered_all_four"]["k"]),
                         (745, 723))
        d = j["inserted_delay"]
        self.assertEqual((d["d_joint90"]["delay_windows"]["k"], d["d_conformal90"]["delay_windows"]["k"],
                          d["d_joint90"]["delay_windows"]["n"]), (18, 0, 24))

    def test_inserted_delay_exists_only_in_evaluation(self):
        d = self.c["inserted_delay_by_stage"]
        self.assertEqual({st: (v["windows"], v["assigned"], v["applied"]) for st, v in d.items()},
                         {"pilot": (38, 0, 0), "calibration": (504, 0, 0), "qualification": (162, 0, 0),
                          "evaluation": (828, 108, 24)})

    def test_admission_with_and_without_r01(self):
        a = self.c["admission_by_subset"]
        got = {m: (a[m]["r01"]["forbidden_harmless"], a[m]["other_series"]["forbidden_harmless"],
                   a[m]["other_series"]["missed_violations"]) for m in a}
        self.assertEqual(got, {"b_envelope": (1, 30, 4), "a_mean": (1, 1, 5), "d_conformal90": (46, 19, 5),
                               "d_joint90": (46, 48, 3)})
        self.assertEqual({a[m]["other_series"]["harmless"] for m in a}, {416})
        self.assertEqual({a[m]["other_series"]["violated"] for m in a}, {40})
        self.assertEqual(a["d_conformal90"]["r01"]["no_finite_bound"], 48)

    def test_events_under_two_definitions(self):
        e = self.c["events_in_evaluation"]
        a, b = e["all_series"]["residual_budget_definition"], e["all_series"]["recorded_flag_definition"]
        self.assertEqual((a["windows"], a["forecast_exceeded"], a["limit_violated"], a["both"]), (828, 51, 46, 9))
        self.assertEqual((b["limit_violated"], b["both"], b["exceeded_without_violation"]), (70, 11, 40))
        self.assertEqual((e["definitions_differ"]["windows"], e["definitions_differ"]["by_series"]), (24, {"r02": 24}))
        late = e["r07_r08"]["residual_budget_definition"]
        self.assertEqual((late["windows"], late["forecast_exceeded"], late["limit_violated"], late["failed_after_decision"]),
                         (288, 9, 0, 300))

    def test_price_of_a_change(self):
        p = self.c["refusals_per_change"]
        self.assertEqual(p["r07_r08_evaluation"], dict(change_windows=192, with_refusal=192, refusals=300))
        self.assertEqual(p["r07_r08_all_stages"], dict(change_windows=340, with_refusal=340, refusals=523))
        self.assertEqual((p["all_series_all_stages"]["with_refusal"], p["all_series_all_stages"]["change_windows"]),
                         (843, 864))
        self.assertEqual(p["without_refusal_by_series_rate_action"], {"r01|80|aE": 20, "r04|160|aE": 1})
        every = p["series_with_refusal_in_every_change_window"]
        self.assertEqual((every["series"], every["with_refusal"], every["change_windows"]),
                         (["r02", "r03", "r05", "r06", "r07", "r08"], 734, 734))
        self.assertEqual((p["same_without_r07_r08"]["change_windows"], p["same_without_r07_r08"]["refusals"]), (394, 945))
        self.assertEqual(p["r07_r08_evaluation_by_action"]["aE"]["windows_by_refusals"], {"1": 96})
        self.assertEqual(p["r07_r08_evaluation_by_action"]["aS"]["windows_by_refusals"], {"2": 85, "3": 10, "4": 1})

    def test_table_is_older_than_the_window(self):
        t = self.c["table_before_window"]
        self.assertEqual((t["last_calibration_completed_before_window_start"], t["windows"]), (990, 990))

    def test_section_eight_is_rendered(self):
        text = "\n".join(render.crosscheck_tables(self.stored))
        for title in ("### 8.1.", "### 8.5.", "### 8.9.", "расчётная модель"):
            self.assertIn(title, text)
        self.assertIn(text, R.TABLES.read_text(encoding="utf-8"))


class ThirdPilotAdditions(unittest.TestCase):
    def test_changes_on_routine_tasks(self):
        s = pilot3.summary(pilot3.episodes())
        t = s["total"]
        self.assertEqual((t["routine_changed"], t["routine_lost_changed"], t["routine_lost_kept"]), (38, 34, 0))
        self.assertEqual({k: v["routine_changed"] for k, v in s["routine_by_case"].items() if v["routine_changed"]},
                         {"wrong": 38})
        w = s["forecast_width"]
        self.assertEqual((w["observed_over_bound"], w["observed_over_constant_10ms"]), (0, 0))
        self.assertLess(w["largest_observed_ms"], 10.0)
        self.assertGreater(w["smallest_bound_ms"], 10.0)


class LabRecordsLogic(unittest.TestCase):
    """Parts of crosscheck/lab_records.py that need no archive."""

    def test_clock_origin(self):
        w = dict(utc_completed="2026-12-13T19:10:35+00:00", window_end_ns=10_000_000_000)
        self.assertEqual(L.iso(L.clock_origin(w)), "2026-12-13T19:10:25Z")

    def test_origin_groups_split_by_restart(self):
        t = lambda s: datetime.datetime(2026, 12, 13, 6, 0, s, tzinfo=datetime.timezone.utc)
        late = datetime.datetime(2026, 12, 13, 19, 10, 25, tzinfo=datetime.timezone.utc)
        g = L.origin_groups({"r01": [t(0), t(1)], "r02": [t(1)], "r04": [late], "r05": [late]})
        self.assertEqual([x["series"] for x in g], [["r01", "r02"], ["r04", "r05"]])
        self.assertEqual([x["windows"] for x in g], [3, 2])
        self.assertEqual(g[0]["spread_s"], 1.0)

    def test_missing_quote_is_reported_not_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.md").write_text("# Часть\nпервая строка\nвторая строка\n", encoding="utf-8")
            q = L.check_quotes(Path(tmp), (("a.md", 2, "первая"), ("a.md", 3, "первая"), ("a.md", 9, "первая")))
            self.assertEqual((q["quotes"], q["found_at_stated_line"]), (3, 1))
            self.assertEqual(q["items"][0]["section"], "Часть")

    def test_runner_status_counts_exact_and_partial_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i, name in enumerate(L.RUNNERS):
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                status = "empirical envelope; no probability guarantee" if i < 2 else "other; no probability guarantee"
                path.write_text('x = {"status": "%s"}\n' % status, encoding="utf-8")
            r = L.runner_status(Path(tmp))
            self.assertEqual((r["files"], r["files_with_exact_string"], r["files_with_words_no_probability_guarantee"]),
                             (7, 2, 7))

    def test_stored_flags_logic(self):
        rows = [dict(series="r02", cycle=0, id="a", stage="evaluation", X=[0, 1, 1, 0], b=[-1, 25, 80, .1],
                     U=[1, 10, 100, 0], violation_flags=[True, False, False, False],
                     exceedance_flags=[False] * 4, prefix_target=5),
                dict(series="r02", cycle=0, id="b", stage="evaluation", X=[3, 12, 1, 0], b=[2, 25, 80, .1],
                     U=[1, 10, 100, 0], violation_flags=[True, False, False, False],
                     exceedance_flags=[True, True, False, False], prefix_target=0)]
        v = L.violation_flags(rows)
        self.assertEqual((v["stored_violation_flags_equal_X_over_b"], v["stored_exceedance_flags_equal_X_over_U"]), (2, 2))
        self.assertEqual(v["evaluation"]["by_stored_flags"]["limit_violated"], 2)
        self.assertEqual(v["evaluation"]["by_residual_budget"]["limit_violated"], 1)
        self.assertEqual(v["evaluation"]["definitions_differ"]["windows"], 1)


class LabRecords(unittest.TestCase):
    """Reruns crosscheck/lab_records.py on the archives of the lab and compares with lab_records.json."""

    @classmethod
    def setUpClass(cls):
        cls.lab = L.find_lab()
        if cls.lab is None:
            raise unittest.SkipTest("the article 4 lab (branch article4-external-analysis-v0.2, commit 4a16641) is not "
                                    "available: set ARTICLE4_LAB or ARTICLE4_BRANCH_ROOT, or place the work tree wt-article4-ext "
                                    "next to the repository")
        cls.fresh = json.loads(L.dump(L.report(cls.lab)))
        cls.stored = json.loads(L.STORED.read_text(encoding="utf-8"))

    def test_stored_file_equals_fresh_run(self):
        self.assertEqual(self.stored, self.fresh)

    def test_archives_are_the_ones_of_the_first_pass(self):
        self.assertEqual(self.fresh["archives"], dict(files=8, sha256_equal_to_SOURCES=8))
        self.assertEqual(self.fresh["windows"], 1532)

    def test_node_instances(self):
        n = self.fresh["node_identity"]
        self.assertEqual([g["series"] for g in n["groups_by_clock_origin"]],
                         [["r01", "r02", "r03"], ["r04", "r05", "r06", "r07"], ["r08"]])
        self.assertEqual([n["by_series"][s]["manifests_with_boot_id"] for s in R.ORDER], [0, 0, 0, 0, 7, 7, 7, 7])
        self.assertEqual(len({n["by_series"][s]["boot_ids"][0] for s in ("r05", "r06", "r07")}), 1)
        self.assertNotEqual(n["by_series"]["r08"]["boot_ids"], n["by_series"]["r07"]["boot_ids"])
        # r01-r03 were finished before the instance of r04-r07 started
        self.assertLess(n["by_series"]["r03"]["measured_utc"][1], n["groups_by_clock_origin"][1]["origin_first"])

    def test_flags_requests_reasons(self):
        f = self.fresh
        self.assertEqual(f["violation_flags"]["stored_violation_flags_equal_X_over_b"], 1532)
        self.assertEqual(f["violation_flags"]["stored_exceedance_flags_equal_X_over_U"], 990)
        ch = f["requests_r07_r08"]["change_windows"]
        self.assertEqual((ch["windows"], ch["requests"], ch["requests_before_decision"], ch["requests_after_decision"],
                          ch["failed_after_decision"], ch["failed_before_decision"]), (192, 38400, 7680, 30720, 300, 0))
        r = f["decision_reasons"]
        self.assertEqual([r["r03"][p]["reasons"] for p in ("monitor", "frozen")], [{"baseline_missing": 12}] * 2)
        self.assertEqual([r["r05"][p]["reasons"] for p in ("monitor", "frozen")], [{"no_feasible": 48}] * 2)

    def test_manuscript_statement_about_r02(self):
        t = self.fresh["r02_reference_table"]
        self.assertEqual(t["all"], dict(windows=72, old_table_exceeded=27, new_table_exceeded=6))
        self.assertEqual(t["windows_with_other_action"], 0)

    def test_texts(self):
        f = self.fresh
        self.assertEqual(f["quotes"]["found_at_stated_line"], f["quotes"]["quotes"])
        s = f["runner_status"]
        self.assertEqual((s["files_with_exact_string"], s["files_with_words_no_probability_guarantee"], s["files"]),
                         (2, 7, 7))
        self.assertEqual(f["table_before_window"]["calibration_ended_before_window_start"], 990)

    def test_agrees_with_the_table_of_windows(self):
        """The same counts from data/windows.csv (reliability.py) and from the raw records (lab_records.py)."""
        c = json.loads(R.RESULT.read_text(encoding="utf-8"))["crosscheck"]["events_in_evaluation"]["all_series"]
        v = self.fresh["violation_flags"]["evaluation"]
        for mine, theirs in (("residual_budget_definition", "by_residual_budget"), ("recorded_flag_definition", "by_stored_flags")):
            for key in ("limit_violated", "both", "exceeded_without_violation", "violated_without_exceedance"):
                self.assertEqual(c[mine][key], v[theirs][key], (mine, key))


if __name__ == "__main__":
    unittest.main()
