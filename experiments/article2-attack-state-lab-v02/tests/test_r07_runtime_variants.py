"""Compare frozen tiers through the same deployment evidence boundary."""
import copy
import unittest
from unittest.mock import patch

import numpy as np

import evaluator_runtime as runtime
from r07_features import P1, P2, P3
from test_r07_corporate_output import bundle, window, FixedStates


def all_tiers():
    value=bundle([1])
    for tier,features in (("P1",P1),("P2",P2)):
        value["feature_sets"][tier]=features
        value["state_models"][tier]=FixedStates([1])
        value["attack_thresholds"][tier]=.5
        value["uncertainty_thresholds"][tier]=copy.deepcopy(value["uncertainty_thresholds"]["P3"])
    return value


class RuntimeVariantTests(unittest.TestCase):
    def test_each_tier_uses_its_frozen_model_and_only_p3_filters_sequence(self):
        for tier,features in (("P1",P1),("P2",P2),("P3",P3)):
            with self.subTest(tier=tier):
                value=all_tiers()
                selected=value["state_models"][tier]
                with patch.object(selected,"predict_proba",wraps=selected.predict_proba) as predict, \
                     patch.object(runtime,"causal_filter",wraps=runtime.causal_filter) as causal:
                    result=runtime.evaluate_windows([window()],value,variant=tier)
                self.assertEqual(predict.call_args.args[0].shape,(1,len(features)))
                self.assertEqual(causal.call_count,1 if tier=="P3" else 0)
                self.assertEqual(result["model_variant"],tier)

    def test_tier_specific_attack_threshold_is_not_replaced_with_p3_threshold(self):
        value=all_tiers()
        value["attack_thresholds"]["P1"]=1.0
        p1=runtime.evaluate_windows([window()],copy.deepcopy(value),variant="P1")["results"][0]
        p2=runtime.evaluate_windows([window()],copy.deepcopy(value),variant="P2")["results"][0]
        self.assertFalse(p1["attack_detected"])
        self.assertTrue(p2["attack_detected"])

    def test_all_tiers_preserve_unverified_identity_abstention(self):
        for tier in ("P1","P2","P3"):
            row=runtime.evaluate_windows([window(verified=False)],all_tiers(),variant=tier,
                                         enterprise_profile={})["results"][0]
            self.assertEqual(row["decision"],"abstain")
            self.assertIsNone(row["predicted_state"])
            self.assertFalse(row["attack_detected"])
            self.assertEqual(row["alert_decision"],"candidate_unattributed")

    def test_unknown_tier_or_mismatched_schema_refuses_before_feature_extraction(self):
        bad=all_tiers()
        bad["feature_sets"]["P1"]=P2
        with patch.object(runtime,"vectorize_records") as vectorize:
            with self.assertRaisesRegex(ValueError,"variant"):
                runtime.evaluate_windows([window()],all_tiers(),variant="P4")
            with self.assertRaisesRegex(ValueError,"schema"):
                runtime.evaluate_windows([window()],bad,variant="P1")
            vectorize.assert_not_called()

    def test_default_p3_preserves_distribution_and_existing_p3_only_bundle(self):
        implicit=runtime.evaluate_windows([window()],bundle([1]))
        explicit=runtime.evaluate_windows([window()],bundle([1]),variant="P3")
        self.assertEqual(implicit,explicit)
        np.testing.assert_allclose(list(implicit["results"][0]["state_distribution"].values()),
                                   list(explicit["results"][0]["state_distribution"].values()))


if __name__=="__main__":unittest.main()
