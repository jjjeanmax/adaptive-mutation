"""Regression and boundary checks for the local GitLab job metadata audit."""
import itertools
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gitlab118 as g


def example(*jobs):
    return {"scenario": [[0, 1, list(jobs)]]}


class TimingTests(unittest.TestCase):
    def test_pinned_projection(self):
        result = g.calculate()
        self.assertEqual(result, json.loads((g.HERE / "gitlab118_result.json").read_bytes()))
        x = result["total"]
        self.assertEqual((x["jobs"], x["runs"], x["samples"]), (1440, 360, 33723))
        self.assertEqual((x["sequential"]["pairs"], x["parallel"]["pairs"]), (1920, 240))
        self.assertEqual(x["sequential"]["pairs_with_window"], 326)
        self.assertEqual(x["sequential"]["at_ttl_boundary"], 1)
        self.assertEqual(x["parallel"]["nested"], 120)
        self.assertEqual(x["min_last_sar_to_end_us"], 1_744_000)
        self.assertEqual(x["jobs_with_sar_ttl_after_finish"], 0)
        self.assertEqual(x["union_per_run_us"], 102_731_000)

    def test_expires_exactly_at_start(self):
        d = g.analyse(example((1, 0, 1_100_000, [1]), (2, 1_350_000, 2_500_000, [2])))
        self.assertEqual(d["jobs_with_sar_ttl_after_finish"], 1)
        self.assertEqual(d["sequential"]["pairs_with_window"], 0)
        self.assertEqual(d["sequential"]["expanded_pairs"], 1)

    def test_sar_trigger_is_not_finish(self):
        d = g.analyse(example((1, 0, 1_100_000, [1]), (2, 1_200_000, 2_500_000, [2])))
        self.assertEqual(d["sequential"]["sum_pair_us"], 150_000)
        self.assertEqual(d["sequential"]["pairs_with_last_sar_window"], 1)
        d = g.analyse(example((1, 0, 1_100_000, [0]), (2, 1_200_000, 2_500_000, [2])))
        self.assertEqual(d["sequential"]["pairs_with_last_sar_window"], 0)

    def test_nested_and_end_order(self):
        a = (1, 500_000, 2_000_000, [1])
        b = (2, 0, 2_100_000, [1, 2])
        d = g.analyse(example(a, b))
        self.assertEqual(d, g.analyse(example(b, a)))
        self.assertEqual(d["parallel"]["nested"], 1)
        self.assertEqual(d["parallel"]["sum_pair_us"], 100_000)
        self.assertEqual(d["parallel"]["other_sar_marks_in_window"], 1)
        self.assertEqual(d["parallel"]["other_sar_marks_certain"], 0)

    def test_sar_at_right_edge_excluded(self):
        d = g.analyse(example((1, 0, 1_750_000, [1]), (2, 500_000, 2_100_000, [2])))
        self.assertEqual(d["parallel"]["other_sar_marks_in_window"], 0)
        self.assertEqual(d["parallel"]["other_sar_marks_possible"], 1)

    def test_sum_of_windows_above_union(self):
        jobs = [(1, 0, 1_050_000, [1]), (2, 0, 1_200_000, [1]), (3, 0, 2_100_000, [1])]
        d = g.analyse(example(*jobs))
        self.assertEqual(d["union_per_run_us"], 400_000)
        self.assertEqual(d["parallel"]["sum_pair_us"], 650_000)

    def test_envelope_contains_perturbations(self):
        for start in [500_000, 1_249_000, 1_250_000, 1_252_000]:
            core = g.envelope(1_000_000, start, 1_500_000, -g.JITTER)
            outer = g.envelope(1_000_000, start, 1_500_000, g.JITTER)
            for x, y, z in itertools.product([-g.JITTER, 0, g.JITTER], repeat=3):
                lo, hi = g.envelope(1_000_000+x, start+y, 1_500_000+z)
                if hi > lo:
                    self.assertTrue(outer[0] <= lo < hi <= outer[1])
                if core[1] > core[0]:
                    self.assertTrue(lo <= core[0] < core[1] <= hi)

    def test_reject_ambiguous_or_invalid_inputs(self):
        valid = (1, 0, 1_050_000, [1])
        for bad in [(1, 0, 2_000_000, [1]), (2, 0, 2_000_000, [2]),
                    (2, 0, 2_000_000, [1, 1]), (2, 0, 1_050_000, [1]),
                    (2, 1_051_000, 3_000_000, [2]), (2, 100, 2_000_000, [1])]:
            with self.assertRaises(ValueError):
                g.analyse(example(valid, bad))


if __name__ == "__main__":
    unittest.main()
