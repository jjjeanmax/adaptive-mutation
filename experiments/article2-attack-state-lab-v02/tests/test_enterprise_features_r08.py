"""End-to-end signed input/feature fixtures, not corporate performance data."""
import copy
from pathlib import Path
import tempfile
import unittest

from contextual_baseline import ContextualBaselineModel
import enterprise_features_r08 as features
import enterprise_inputs_r08 as inputs
import test_enterprise_inputs_r08 as source_fixture


class EnterpriseFeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source_fixture.EnterpriseInputTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        source_fixture.EnterpriseInputTests.tearDownClass()

    def batch(self, root):
        fixture = source_fixture.EnterpriseInputTests(methodName="runTest")
        rows, profile, native, authorization = fixture.loaded(root)
        return inputs.admit_inputs(rows, profile, authorization, native)

    def fitted_baseline(self, row, *, eligible=True):
        policy = features.baseline_policy()
        if eligible:
            policy.update(fixture=True, min_windows=3, min_sessions=3, min_captures=3)
        model = ContextualBaselineModel(features.RAW_FEATURE_NAMES, policy, protocol_sha256=inputs.PROTOCOL_SHA256)
        model.fit([row["features"]]*3, [row["context"]]*3, [0, 0, 0],
                  [{"sample_id": str(i), "session_id": "session"+str(i), "capture_id": "capture"+str(i)} for i in range(3)],
                  partition="train", provenance={"kind": "artificial_fixture_only"})
        return model

    def test_registry_and_units_cover_every_model_feature(self):
        policy = features.baseline_policy()
        self.assertEqual(set(policy["feature_floor_by_name"]), set(features.RAW_FEATURE_NAMES))
        self.assertNotIn("previous_route_growth", features.RAW_FEATURE_NAMES)
        self.assertNotIn("rolling_route_diversity", features.RAW_FEATURE_NAMES)
        self.assertEqual(len(features.FEATURE_NAMES), 2*len(features.RAW_FEATURE_NAMES)+1)

    def test_unreported_coverage_stays_unobserved_with_actual_current_events(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = self.batch(Path(directory))
            prepared = features.prepare_features(batch)
            self.assertTrue(all(row["coverage"] == "unobserved" for row in prepared))
            self.assertTrue(all(row["features"]["short_event_count"] > 0 for row in prepared))
            self.assertTrue(all(row["context"]["principal_role"] == "quality_assurance" for row in prepared))

    def test_under_supported_normal_profile_has_no_feature_substitute(self):
        with tempfile.TemporaryDirectory() as directory:
            prepared = features.prepare_features(self.batch(Path(directory)))
            model = self.fitted_baseline(prepared[0], eligible=False)
            normalized = features.contextualize(prepared, model)
            self.assertTrue(all(row["model_features"] is None for row in normalized))
            self.assertTrue(all(not row["model_applicable"] for row in normalized))
            self.assertTrue(all("normal_baseline_unavailable" in row["model_reasons"] for row in normalized))

    def test_context_normalization_keeps_raw_observations_and_artifact_fixed(self):
        with tempfile.TemporaryDirectory() as directory:
            prepared = features.prepare_features(self.batch(Path(directory)))
            before = copy.deepcopy(prepared)
            model = self.fitted_baseline(prepared[0])
            artifact = model.to_dict()
            result = features.contextualize(prepared, model)
            self.assertEqual(prepared, before)
            self.assertEqual(model.to_dict(), artifact)
            self.assertEqual(set(result[0]["model_features"]), set(features.FEATURE_NAMES))
            self.assertTrue(result[0]["model_applicable"])

    def test_capacity_refusal_is_retained_before_model_vectorization(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = self.batch(Path(directory))
            protocol = inputs.load_protocol()
            protocol["history_policy"].update(max_events_per_entity=1, max_total_events=1)
            result = features.prepare_features(batch, protocol=protocol)
            self.assertTrue(all(row["features"] is None for row in result))
            self.assertTrue(all(row["history_diagnostics"]["status"] == "refused_capacity" for row in result))

    def test_feature_decision_cannot_use_future_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = self.batch(Path(directory))
            with self.assertRaisesRegex(ValueError, "first receipt"):
                features.prepare_features(batch, decision_times=[0]*len(batch.records))

    def test_slow_decision_keeps_original_history_watermark_and_feature_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = self.batch(Path(directory))
            at_receipt = features.prepare_features(batch)
            late = features.prepare_features(batch, decision_times=[row["decision_time_s"]+120 for row in at_receipt])
            for original, delayed in zip(at_receipt, late):
                self.assertEqual(original["features"], delayed["features"])
                self.assertEqual(original["model_asof_s"], delayed["model_asof_s"])
                self.assertEqual(delayed["decision_time_s"], original["decision_time_s"]+120)


if __name__ == "__main__":
    unittest.main()
