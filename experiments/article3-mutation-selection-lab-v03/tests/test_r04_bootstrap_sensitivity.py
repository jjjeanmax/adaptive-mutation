"""Resampling-unit and denominator regressions; no live experiments."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))
import r04_bootstrap_sensitivity as sensitivity

SERIES = LAB / "results/r04/ci_42402502702/attempt_1/main_eps0"


def record(case, block, difference):
    return {"case": case, "block": block, "jointly_verifiable": difference is not None,
            "difference": difference}


class ResamplingUnitTests(unittest.TestCase):
    def test_strata_preserve_condition_mix_when_effect_is_constant_inside_condition(self):
        rows = [record("A", 0, 1), record("A", 1, 1), record("B", 0, 0), record("B", 1, 0)]
        stratified = sensitivity.resample(rows, "within_cases", 200, 19)
        pooled = sensitivity.resample(rows, "families", 200, 19)
        self.assertEqual(stratified["central_95_percent_range"], [.5, .5])
        self.assertEqual(stratified["sampled_joint_denominator_min"], 4)
        self.assertLess(pooled["central_95_percent_range"][0], .5)
        self.assertGreater(pooled["central_95_percent_range"][1], .5)

    def test_whole_blocks_preserve_missingness_and_recompute_ratio_denominator(self):
        # Both observed blocks have two declared families. Block 1 has one
        # undefined pair; a draw of both blocks is 2/3, not mean(1, 0) = 1/2.
        rows = [record("A", 0, 1), record("B", 0, 1), record("A", 1, 0), record("B", 1, None)]
        actual = sensitivity.resample(rows, "whole_blocks", 200, 1)
        self.assertEqual(actual["sampled_joint_denominator_min"], 2)
        self.assertEqual(actual["sampled_joint_denominator_max"], 4)
        self.assertEqual(actual["central_95_percent_range"], [0.0, 1.0])
        self.assertIsNone(rows[-1]["difference"])

        class EachObservedBlockOnce:
            def __init__(self):
                self.calls = 0

            def randrange(self, size):
                if size != 2:
                    raise AssertionError("must sample the two complete blocks")
                value = self.calls % 2
                self.calls += 1
                return value

        # A prescribed draw of block 0 then block 1 has 2 successes out of
        # 3 defined pairs. Averaging the block effects would incorrectly give .5.
        with patch.object(sensitivity.random, "Random", return_value=EachObservedBlockOnce()):
            coupled = sensitivity.resample(rows, "whole_blocks", 40, 1)
        self.assertEqual(coupled["central_95_percent_range"], [2 / 3, 2 / 3])
        self.assertEqual((coupled["sampled_joint_denominator_min"], coupled["sampled_joint_denominator_max"]), (3, 3))

    def test_undefined_block_draw_is_rejected_not_filled_or_dropped(self):
        rows = [record("A", 0, 1), record("A", 1, None)]
        with self.assertRaisesRegex(ValueError, "zero-denominator"):
            sensitivity.resample(rows, "whole_blocks", 200, 1)

    def test_duplicate_policy_pair_is_rejected(self):
        row = {"case": "A", "block": 0, "policy": "PI_phase", "action": "aE", "relevant": True}
        with self.assertRaisesRegex(ValueError, "duplicate policy"):
            sensitivity.pair_table([row, row], {"cases": [{"id": "A"}]}, "PI_phase", "Prule")

    def test_unknown_and_abstained_pairs_remain_undefined(self):
        rows = [{"case": "A", "block": 0, "policy": p, "action": "a0" if p == "PI_phase" else "aE",
                 "relevant": None if p == "PI_phase" else True} for p in ("PI_phase", "Prule")]
        pair = sensitivity.pair_table(rows, {"cases": [{"id": "A"}]}, "PI_phase", "Prule")[0]
        self.assertFalse(pair["jointly_verifiable"])
        self.assertIsNone(pair["difference"])
        self.assertIsNone(pair["first_relevant"])


@unittest.skipUnless((SERIES / "summary.json").exists(), "frozen series not present")
class PublishedTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = sensitivity.analyse(SERIES)

    def test_original_family_sampler_reproduces_unchanged_analysis(self):
        saved = json.loads((SERIES.parent / "analysis.json").read_bytes())
        by = {(item["a"], item["b"]): item for item in saved["contrasts"]}
        for contrast in self.result["contrasts"]:
            expected = by[(contrast["first"], contrast["second"])]["delta_R_bootstrap_95"]
            self.assertEqual(contrast["schemes"][0]["central_95_percent_range"], expected)

    def test_table13a_published_ranges_and_pair_support(self):
        published = {
            "Prule": [[.236, .386], [.271, .343], [.272, .341]],
            "Pstate": [[.143, .271], [.207, .207], [.201, .213]],
            "PI_obs": [[.157, .293], [.171, .271], [.171, .271]],
        }
        for contrast in self.result["contrasts"]:
            self.assertEqual(contrast["jointly_verifiable_pairs"], 140)
            self.assertEqual(list(contrast["jointly_verifiable_by_case"].values()), [29, 29, 24, 29, 0, 0, 29])
            self.assertEqual(contrast["completed_blocks"], 29)
            self.assertEqual(len(contrast["pair_table"]), 203)
            ranges = [[round(v, 3) for v in scheme["central_95_percent_range"]] for scheme in contrast["schemes"]]
            self.assertEqual(ranges, published[contrast["second"]])

    def test_blocks_have_article_denominator_range_and_limits_are_explicit(self):
        block = self.result["contrasts"][0]["schemes"][2]
        self.assertEqual((block["sampled_joint_denominator_min"], block["sampled_joint_denominator_max"]), (131, 145))
        self.assertEqual(block["percentile_positions_one_based"], [251, 9750])
        self.assertFalse(self.result["nominal_coverage_after_stopping_established"])
        self.assertFalse(self.result["stopping_rule_replayed"])
        self.assertFalse(self.result["unknown_outcomes_imputed"])


if __name__ == "__main__":
    unittest.main()
