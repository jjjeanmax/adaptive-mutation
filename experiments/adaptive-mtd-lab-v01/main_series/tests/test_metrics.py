"""Metrics on synthetic logs with a known answer; reproducible block bootstrap."""
import contextlib
import io
import json
import math
import random
import tempfile
import unittest
from pathlib import Path

from support import synth_series
import metrics

FORBIDDEN = ("оракул", "плеч", "вето", "зерн", "контраст", "компаратор", "семья")


class MetricsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.series = synth_series(Path(cls.tmp.name))
        cls.result = metrics.analyse(cls.series)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_denominators_and_counts(self):
        r = self.result
        self.assertEqual(r["assigned_runs"], 24)
        self.assertEqual(r["status_counts"], {"executed": 24, "technical_failure": 0, "not_started": 0})
        self.assertEqual(r["window"]["planned_slots_per_stream"], 40)
        cached = r["conditions"]["cached_ip/switch"]["probe"]
        self.assertEqual((cached["n_ok"], cached["planned_slots"], cached["mean_L"]), (0, 120, 1.0))
        refresh = r["conditions"]["refresh_after_failure/switch"]["probe"]
        self.assertEqual((refresh["n_ok"], refresh["planned_slots"]), (114, 120))
        self.assertAlmostEqual(refresh["mean_L"], 6 / 120)
        self.assertEqual(refresh["ok_by_instance"], {"A": 0, "B": 114})
        self.assertEqual(refresh["http_attempted_not_ok"], 6)
        self.assertEqual(refresh["http_attempted"], 120)
        legit = r["conditions"]["cached_ip/switch"]["legit"]
        self.assertEqual((legit["n_ok"], legit["planned_slots"], legit["mean_L"]), (120, 120, 0.0))

    def test_run_level_metric(self):
        run = self.result["runs"]["synth-b003-refresh_after_failure-switch"]["probe"]
        self.assertEqual((run["n_ok"], run["L"]), (37, 3 / 40))
        self.assertEqual(run["outcomes"]["connect_error"], 3)
        self.assertEqual(sum(run["outcomes"].values()), 40)
        self.assertEqual(run["max_consecutive_not_ok_slots"], 3)
        self.assertEqual(run["ok_per_second"], 37 / 20)
        self.assertEqual(run["http_failure_fraction"], 3 / 40)
        self.assertEqual(run["resolver"]["calls"], 1)
        self.assertEqual(run["resolver"]["addresses"], ["172.28.100.12"])
        self.assertEqual(run["latency_ok_ms"]["p50"], 3.0)
        parts = run["partition_all_slots"]
        self.assertEqual(sum(sum(p.values()) for p in parts.values()), 60)      # no slot is dropped
        self.assertEqual(parts["pre"], {"ok_A": 20, "ok_B": 0, "not_ok_admitted": 0, "skipped": 0})
        self.assertEqual(parts["overlap"]["not_ok_admitted"], 1)                 # the crossing request is counted

    def test_recovery_states(self):
        runs = self.result["runs"]
        rec = runs["synth-b001-refresh_after_failure-switch"]["probe"]["recovery"]
        self.assertEqual(rec["status"], "recovered")
        self.assertAlmostEqual(rec["T_recovery_ms"], 476.456, places=6)
        self.assertAlmostEqual(rec["T_after_failure_ms"], 503.0, places=6)
        cen = runs["synth-b001-cached_ip-switch"]["probe"]["recovery"]
        self.assertEqual(cen["status"], "censored")
        self.assertIsNone(cen["T_recovery_ms"])
        self.assertAlmostEqual(cen["censored_T_recovery_lower_bound_ms"], 30000 - 10151, places=6)
        none = runs["synth-b001-cached_ip-static"]["probe"]["recovery"]
        self.assertEqual(none["status"], "no_disruption")
        self.assertIsNone(none["T_recovery_ms"])                                 # not zero
        self.assertEqual(runs["synth-b001-cached_ip-switch"]["mutation"]["duration_ms"], 150.0)
        self.assertIsNone(runs["synth-b001-cached_ip-static"]["mutation"]["duration_ms"])

    def test_block_differences_and_sign(self):
        blocks = self.result["blocks"]
        self.assertEqual(blocks["complete"], [1, 2, 3])
        self.assertEqual([b["D_cached_ip"] for b in blocks["per_block_numerators"]], [40, 40, 40])
        self.assertEqual([b["D_refresh_after_failure"] for b in blocks["per_block_numerators"]], [1, 1, 3])
        self.assertEqual([b["C"] for b in blocks["per_block_numerators"]], [39, 39, 37])
        c = self.result["bootstrap"]["quantities"]["C"]
        self.assertEqual((c["sum_numerator"], c["denominator"]), (115, 120))
        self.assertAlmostEqual(c["mean"], 115 / 120)
        self.assertEqual(self.result["bootstrap"]["quantities"]["D_legit_with_probe_gateway"]["mean"], 0.0)

    def test_bootstrap_is_reproducible_and_follows_the_protocol(self):
        boot = self.result["bootstrap"]
        self.assertEqual((boot["replicates"], boot["seed"], boot["blocks"]), (5000, 2026110101, 3))
        self.assertEqual(metrics.analyse(self.series)["bootstrap"], boot)
        rng = random.Random(2026110101)                       # independent re-implementation
        values = [39, 39, 37]
        means = sorted(sum(values[rng.randrange(3)] for _ in range(3)) / 120 for _ in range(5000))
        expected = [means[math.ceil(0.025 * 5000) - 1], means[math.ceil(0.975 * 5000) - 1]]
        self.assertEqual(boot["quantities"]["C"]["ci95"], expected)
        self.assertEqual(expected, [means[124], means[4874]])
        self.assertTrue(expected[0] <= 115 / 120 <= expected[1])

    def test_percentile_method(self):
        self.assertEqual(metrics.nearest_rank([5, 1, 3, 2, 4], 0.5), 3)
        self.assertEqual(metrics.nearest_rank(list(range(1, 101)), 0.95), 95)
        self.assertEqual(metrics.nearest_rank([7], 0.95), 7)
        self.assertIsNone(metrics.nearest_rank([], 0.5))
        self.assertEqual(metrics.percentile_interval(list(range(1, 5001))), (125, 4875))

    def test_markdown(self):
        text = metrics.to_markdown(self.result)
        self.assertIn("115 / 120", text)
        self.assertIn("конечной цели нет", text)
        self.assertIn("не измерение", text)
        low = text.lower()
        for word in FORBIDDEN:
            self.assertNotIn(word, low)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(metrics.main(["--series-dir", str(self.series)]), 0)
        self.assertEqual(json.loads((self.series / "metrics.json").read_text(encoding="utf-8"))["bootstrap"],
                         self.result["bootstrap"])


class SkippedAndIncompleteTest(unittest.TestCase):
    def test_skipped_slots_are_not_http_requests(self):
        with tempfile.TemporaryDirectory() as name:
            series = synth_series(Path(name), blocks=1, bad_outcome="deadline_exceeded",
                                  fails=lambda s, m, b: 1 if m == "switch" else 0)
            run = metrics.analyse(series)["runs"]["synth-b001-cached_ip-switch"]["probe"]
        # One action ran to its 0.8 s deadline; the next planned slot was busy.
        self.assertEqual(run["outcomes"]["deadline_exceeded"], 1)
        self.assertEqual(run["outcomes"]["skipped_busy"], 1)
        self.assertEqual((run["n_ok"], run["L"]), (38, 2 / 40))        # both stay in the primary denominator
        self.assertEqual(run["http_attempted"], 39)                    # the skipped slot is not an HTTP request
        self.assertEqual(run["http_attempted_not_ok"], 1)
        self.assertEqual(run["http_failure_fraction"], 1 / 39)
        self.assertEqual(run["not_attempted_slots"], 1)
        self.assertEqual(run["max_consecutive_not_ok_slots"], 2)

    def test_stopped_series_keeps_every_assignment_in_the_count(self):
        with tempfile.TemporaryDirectory() as name:
            series = synth_series(Path(name), stop_after=10)
            result = metrics.analyse(series)
        self.assertEqual(result["assigned_runs"], 24)
        self.assertEqual(result["status_counts"], {"executed": 10, "technical_failure": 1, "not_started": 13})
        self.assertEqual((result["blocks"]["complete"], result["blocks"]["incomplete"]), ([1], [2, 3]))
        self.assertIsNone(result["bootstrap"]["quantities"]["C"]["ci95"])
        self.assertIn("Назначено прогонов: 24. Исполнено: 10. Технический отказ: 1. Не начато: 13.",
                      metrics.to_markdown(result))


if __name__ == "__main__":
    unittest.main()
