"""J training-driver SOFTWARE wiring, no measured source or accuracy claim."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/corporate-services-v4"), str(Path(__file__).parent)]
import entity_training_v4j as training
from test_entity_estimator_v4 import fixture


class EntityTrainingV4jTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original, cls.original_annotations = fixture()
        cls.selected, cls.annotations = cls.original[:-1], cls.original_annotations[:-1]
        cls.original_digest = training.reference.training_digest(cls.original, cls.original_annotations)
        cls.selected_digest = training.reference.training_digest(cls.selected, cls.annotations)
        cls.selection = {"kind": "J_asof_TRAIN_quality_selection_v1",
            "original_TRAIN_inventory_sha256": cls.original_digest,
            "selected_TRAIN_inventory_sha256": cls.selected_digest,
            "quality_amendment_sha256": training.sha(training.runtime.amendment()),
            "excluded_features": [{"feature_id": cls.original[-1].record()["feature_id"],
                "reason": "SOFTWARE_quality_selection_driver_fixture"}],
            "components_or_labels_renamed": False, "TRAIN_only_normalization_or_support_minima_changed": False,
            "formal_capture_authorized": False}
        cls.streams = training.memory_tools.streams(cls.selected, cls.annotations)
        next(s for s in cls.streams if len(s["samples"]) > 1)["samples"][1]["discontinuity"] = True
        cls.stream_report = {**cls.selection, "public_source_gap_discontinuities": 1,
            "optimizer_or_minimum_pair_support_changed": False,
            "state_or_private_oracle_boundaries_used_for_discontinuities": False}
        recipe = training.estimator.crossfit.crossfit_recipe(cls.selected, cls.annotations,
            expected_train_digest=cls.selected_digest)
        cls.options = {"partition": "train", "classifier_variant": training.estimator.VARIANTS[0],
            "expected_original_TRAIN_digest": cls.original_digest, "expected_selected_TRAIN_digest": cls.selected_digest,
            "expected_recipe_sha256_by_family": {"api": training.sha(recipe)},
            "classifier_provenance": {"label_evidence_inventory_sha256": "a" * 64,
                "component_inventory_sha256": "b" * 64, "public_context_enrollment_sha256": "c" * 64},
            "memory_provenance": {"cohort_index_sha256": "d" * 64,
                "source_inventory_sha256": "e" * 64, "oracle_inventory_sha256": "f" * 64},
            "reference_clock_id": "clock", "software_fixture": True}
        # The genuine signed source/selection seam is covered end to end by
        # test_source_opportunity_quality_v4j. Here only that seam is replaced
        # by explicit SOFTWARE fixtures so the actual numerical optimizer and
        # classifier fit can verify the driver consumes its selected inventory.
        with patch.object(training.runtime, "training_selection", return_value=(cls.selected, cls.annotations, cls.selection)), \
             patch.object(training.runtime, "training_memory_streams", return_value=(cls.streams, cls.stream_report)):
            cls.trained = training.fit([], cls.original_annotations, **cls.options)

    def test_selected_TRAIN_not_original_inventory_drives_references_classifier_and_memory(self):
        lineage = self.trained.record()
        self.assertNotEqual(self.original_digest, self.selected_digest)
        self.assertEqual(self.trained.classifier().artifact()["TRAIN_inventory_sha256"], self.selected_digest)
        self.assertEqual(self.trained.memory()["TRAIN_inventory_sha256"], self.selected_digest)
        self.assertEqual(lineage["original_TRAIN_inventory_sha256"], self.original_digest)
        self.assertEqual(lineage["selected_TRAIN_inventory_sha256"], self.selected_digest)
        self.assertEqual(self.trained.classifier().artifact()["classifier"]["max_iter"], 2000)
        self.assertFalse(lineage["numerical_model_features_thresholds_or_support_minima_changed"])
        self.assertFalse(lineage["CALIBRATION_POLICY_TEST_opened"])

    def test_public_discontinuity_is_consumed_before_original_pair_counting(self):
        memory = self.trained.memory()
        self.assertGreater(memory["numeric_endpoint_candidate"]["support"]["skipped"]["explicit_discontinuity"], 0)
        self.assertEqual(memory["observation_policy_variant"], "J_public_source_gap_discontinuities_v1")
        self.assertNotEqual(memory["numeric_endpoint_candidate"]["status"], "fitted_label_memory_candidate")
        self.assertIsNone(memory["numeric_endpoint_candidate"]["lambda_per_s"])
        self.assertEqual(self.trained.classifier().artifact()["train_support"]["groups"], 4)
        for variant in training.memory_tools.VARIANTS:
            self.assertTrue(training.runtime.variant_sha256(self.trained.classifier(), memory, variant))

    def test_wrong_selected_digest_or_nonTRAIN_partition_cannot_fit(self):
        with self.assertRaisesRegex(ValueError, "requires_TRAIN"):
            training.fit([], [], **{**self.options, "partition": "test"})
        with patch.object(training.runtime, "training_selection", return_value=(self.selected, self.annotations, self.selection)), \
             patch.object(training.estimator, "fit") as forbidden:
            with self.assertRaisesRegex(ValueError, "separately_reserved_J_selected"):
                training.fit([], self.original_annotations, **{**self.options, "expected_selected_TRAIN_digest": "0" * 64})
            forbidden.assert_not_called()

    def test_JSON_or_other_model_is_not_a_typed_J_training_lineage(self):
        with self.assertRaisesRegex(ValueError, "J_TRAIN_driver_or_pinned"):
            training.TrainedEntityV4j(self.trained.classifier(), self.trained.memory(), self.trained.record())
        with self.assertRaisesRegex(ValueError, "typed_J_TRAIN_lineage"):
            training.score(self.trained.record(), None, public_contexts=[], variant="raw")


if __name__ == "__main__":
    unittest.main()
