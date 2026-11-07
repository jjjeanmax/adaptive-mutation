"""Software-only source fixtures: numerical fit, OOD and portable artifact tests."""
import copy
import hashlib
from pathlib import Path
import sys
import unittest

import numpy as np

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/"deployment/corporate-services-v4"),str(Path(__file__).parent)]
import entity_estimator_v4 as estimator
import reference_crossfit_v4 as crossfit
import train_normal_reference_v4 as reference
import causal_features_v4 as features
from test_reference_crossfit_v4 import inventory,CTX
from test_causal_features_v4 import window


def fixture():
    observations,annotations=inventory()
    for component in range(4):
        for label in range(1,6):
            w=window(["/api/items/"+str(2000+10*label+i) for i in range(label+1)],
                [200 if label%2 else 401]*(label+1),
                sid=f"numeric-C{component}-Q{label}",event_prefix=f"numeric-{component}-{label}-")
            p=features.CausalFeatureProjectorV4().project(w)
            observation=reference.observation_from_pair(p,w);observations.append(observation)
            annotations.append({"feature_id":observation.record()["feature_id"],"partition":"train",
                "state_label":label,"component_id":"C-"+str(component),"public_context":dict(CTX)})
    return observations,annotations


def fitted(observations,annotations,**changes):
    digest=reference.training_digest(observations,annotations)
    recipe=crossfit.crossfit_recipe(observations,annotations,expected_train_digest=digest)
    options={"variant":estimator.VARIANTS[0],"expected_train_digest":digest,
        "expected_recipe_sha256_by_family":{"api":crossfit.sha(recipe)},
        "provenance":{"label_evidence_inventory_sha256":"a"*64,
            "component_inventory_sha256":"b"*64,"public_context_enrollment_sha256":"c"*64},
        "reference_clock_id":"clock","software_fixture":True}
    options.update(changes)
    return estimator.fit(observations,annotations,**options)


class EntityEstimatorV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observations,cls.annotations=fixture()
        cls.model=fitted(cls.observations,cls.annotations)

    def test_crossfit_fit_and_class_reference_prior_not_divided_twice(self):
        artifact=self.model.artifact()
        self.assertEqual(artifact["classifier"]["max_iter"],2000)
        self.assertEqual(artifact["train_support"]["groups"],4)
        self.assertTrue(artifact["software_fixture"])
        self.assertIsNone(artifact["calibration"])
        self.assertFalse(artifact["class_prior_division_applied"])
        np.testing.assert_allclose(artifact["effective_classifier_reference_prior"],[1/6]*6)
        self.assertFalse(set(artifact["feature_names"])&estimator.QUALITY_ONLY)
        for name in artifact["feature_names"]:
            self.assertNotIn("principal",name)
            self.assertNotIn("fixture",name)
            self.assertNotIn("component",name)

    def test_portable_json_coefficients_reproduce_scores_and_fixture_cannot_be_measured(self):
        raw=estimator.save_numeric(self.model)
        with self.assertRaisesRegex(estimator.EstimatorError,"software_model_cannot_be_measured"):
            estimator.load_numeric(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest())
        loaded=estimator.load_numeric(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest(),allow_software_fixture=True)
        a=self.model.score(self.observations[-1],public_context=CTX,allow_software_fixture=True)
        b=loaded.score(self.observations[-1],public_context=CTX,allow_software_fixture=True)
        np.testing.assert_allclose(a["final_uncalibrated_distribution"],b["final_uncalibrated_distribution"],atol=0,rtol=0)
        self.assertFalse(a["TEST_labels_used"])
        self.assertFalse(a["source_labels_or_physical_actor_attested"])
        with self.assertRaisesRegex(estimator.EstimatorError,"genuine_source"):
            loaded.score(self.observations[-1].record(),public_context=CTX,allow_software_fixture=True)

    def test_far_outside_training_is_a_separate_ood_refusal_despite_argmax(self):
        w=window([f"/api/items/{5000+i}" for i in range(40)],
            sid="extreme-software-session",event_prefix="extreme-",step=.001)
        obs=reference.observation_from_pair(features.CausalFeatureProjectorV4().project(w),w)
        scored=self.model.score(obs,public_context=CTX,allow_software_fixture=True)
        self.assertIsNotNone(scored["candidate_state"])
        self.assertFalse(scored["applicable"])
        self.assertIn("ood_TRAIN_neighbour_distance",scored["reasons"])
        self.assertGreater(scored["ood_distance"],scored["ood_threshold"])

    def test_empirical_support_and_frozen_train_recipe_cannot_be_bypassed(self):
        with self.assertRaisesRegex(estimator.EstimatorError,"actual_TRAIN_state_component_support"):
            fitted(self.observations,self.annotations,software_fixture=False)
        with self.assertRaisesRegex(crossfit.CrossfitError,"recipe_mismatch"):
            fitted(self.observations,self.annotations,expected_recipe_sha256_by_family={"api":"0"*64})
        changed=copy.deepcopy(self.annotations);changed[-1]["partition"]="test"
        with self.assertRaisesRegex(reference.ReferenceError,"non_TRAIN"):
            fitted(self.observations,changed)

    def test_status_ablation_is_a_different_frozen_model_without_dropping_windows(self):
        names=estimator.feature_names(estimator.VARIANTS[1])
        self.assertTrue(names)
        self.assertFalse(any("status" in name for name in names))
        self.assertEqual(len(estimator.STATUS_INFORMATION),8)
        self.assertEqual(set(estimator.PRIMARY)-set(names),estimator.STATUS_INFORMATION)
        self.assertNotIn("api_recent_404_object_diversity",names)
        self.assertIn("api_recent_auth_failure_count",names)
        alternate=fitted(self.observations,self.annotations,variant=estimator.VARIANTS[1])
        self.assertEqual(alternate.artifact()["train_support"],self.model.artifact()["train_support"])
        self.assertNotEqual(alternate.sha256,self.model.sha256)
        no_chain=estimator.feature_names(estimator.VARIANTS[2])
        self.assertFalse(set(no_chain)&set(features.NATIVE_EFFECT_NAMES))
        self.assertEqual(self.model.artifact()["method_profile_raw_sha256"],estimator.METHOD_SHA)

    def test_404_history_cannot_change_ablated_coordinates_or_missingness(self):
        # Only the indirect 404 history varies; direct status columns are equal.
        # All four coordinates must disappear, including missingness/deviation.
        base={"TRAIN_median_filled_values":{n:0. for n in estimator.PRIMARY},
            "availability":{n:1. for n in estimator.PRIMARY},
            "deviations":{n:0. for n in estimator.PRIMARY},
            "deviation_available":{n:1. for n in estimator.PRIMARY},
            "selected_profile":"same-public-context","context_fallback_used":False}
        changed=copy.deepcopy(base)
        name="api_recent_404_object_diversity"
        changed["TRAIN_median_filled_values"][name]=1000.
        changed["availability"][name]=0.
        changed["deviations"][name]=27.
        changed["deviation_available"][name]=0.
        names=estimator.feature_names("corrected_entity_without_status")
        self.assertEqual(estimator.vector(base,names),estimator.vector(changed,names))
        self.assertNotEqual(estimator.vector(base,estimator.PRIMARY),estimator.vector(changed,estimator.PRIMARY))
        self.assertEqual(self.model.artifact()["feature_selection_version"],
            "lab02-v4-status-information-ablation-v2")


if __name__=="__main__":unittest.main()
