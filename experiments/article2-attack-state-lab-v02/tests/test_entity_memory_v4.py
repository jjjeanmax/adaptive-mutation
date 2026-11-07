"""Scheduled-anchor controls on software source fixtures; no measured accuracy."""
from pathlib import Path
import sys
import unittest
import numpy as np

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/"deployment/corporate-services-v4"),str(Path(__file__).parent)]
import entity_memory_v4 as memory
import entity_estimator_v4 as estimator
import train_normal_reference_v4 as reference
from test_entity_estimator_v4 import fixture,fitted,CTX


class EntityMemoryV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.obs,cls.ann=fixture();cls.model=fitted(cls.obs,cls.ann)
        cls.digest=reference.training_digest(cls.obs,cls.ann)
        cls.memory=memory.fit(cls.model,cls.obs,cls.ann,partition="train",expected_train_digest=cls.digest,
            provenance={"cohort_index_sha256":"a"*64,"source_inventory_sha256":"b"*64,"oracle_inventory_sha256":"c"*64})

    def test_actual_scheduled_anchors_and_insufficient_memory_not_repainted(self):
        streams=memory.streams(self.obs,self.ann)
        anchors=[s["samples"][0]["original_receipt_s"]for s in streams]
        self.assertTrue(all(t%2==0 for t in anchors))
        self.assertEqual(self.memory["anchor_semantics"],"original_scheduled_decision_epoch_not_raw_or_proof_receipt")
        self.assertNotEqual(self.memory["numeric_endpoint_candidate"]["status"],"fitted_label_memory_candidate")
        scored=memory.score(self.model,self.memory,[self.obs[-1]],public_contexts=[CTX],variant="elapsed_memory",allow_software_fixture=True)["rows"][0]
        self.assertFalse(scored["applicable"])
        self.assertIsNone(scored["final_uncalibrated_distribution"])
        self.assertIn("memory_TRAIN_support_or_identifiability_unavailable",scored["reasons"])

    def test_static_control_is_exact_prior_ratio_on_same_classifier(self):
        scored=memory.score(self.model,self.memory,[self.obs[-1]],public_contexts=[CTX],variant="static_prior",allow_software_fixture=True)["rows"][0]
        self.assertTrue(scored["applicable"])
        raw=np.asarray(scored["raw_classifier_distribution"])
        pi=np.asarray(self.memory["numeric_endpoint_candidate"]["pi"])
        expected=raw*pi/(1/6);expected/=expected.sum()
        np.testing.assert_allclose(scored["final_uncalibrated_distribution"],expected)
        self.assertEqual(scored["classifier_model_sha256"],self.model.sha256)
        self.assertNotEqual(scored["model_sha256"],self.model.sha256)
        self.assertFalse(scored["temporal_diagnostics"]["calibrated_feedback"])

    def test_no_TEST_fitting_or_replayed_source_window_into_fake_update(self):
        with self.assertRaisesRegex(estimator.EstimatorError,"requires_TRAIN"):
            memory.fit(self.model,self.obs,self.ann,partition="test",expected_train_digest=self.digest,provenance={})
        with self.assertRaisesRegex(estimator.EstimatorError,"duplicate_public_entity_decision"):
            memory.score(self.model,self.memory,[self.obs[-1]]*2,public_contexts=[CTX]*2,variant="static_prior",allow_software_fixture=True)


if __name__=="__main__":unittest.main()
