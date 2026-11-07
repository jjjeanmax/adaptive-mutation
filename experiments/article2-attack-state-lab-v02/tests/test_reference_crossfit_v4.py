"""No empirical training: software source fixtures verify preprocessing leakage."""
from pathlib import Path
import sys
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/"deployment/corporate-services-v4"),str(Path(__file__).resolve().parent)]
import causal_features_v4 as features
import train_normal_reference_v4 as reference
import reference_crossfit_v4 as crossfit
from test_causal_features_v4 import window

CTX={"service_class":"public_api","authentication_class":"authenticated_session","business_role":"employee"}
NAMES=("event_count","route_entropy_bits","http_status_404_fraction",
       "train_new_route_fraction","train_new_object_fraction")


def inventory(components=4):
    observations=[];annotations=[]
    for component in range(components):
        for session in range(10):
            for tick in range(3):
                number=component*30+session*3+tick
                w=window([f"/api/items/{1001+component}"],sid=f"S-{component}-{session}",
                    event_prefix=f"E-{number}-",start=100.1+tick*2,observed=100.5+tick*2)
                p=features.CausalFeatureProjectorV4().project(w)
                item=reference.observation_from_pair(p,w);observations.append(item)
                annotations.append({"feature_id":item.record()["feature_id"],"partition":"train",
                    "state_label":0,"component_id":f"C-{component}","public_context":dict(CTX)})
    return observations,annotations


def prepare(observations,annotations,**options):
    digest=reference.training_digest(observations,annotations)
    recipe=crossfit.crossfit_recipe(observations,annotations,expected_train_digest=digest)
    provenance={"kind":"external_TRAIN_label_component_provenance_v4","train_inventory_sha256":digest,
        "label_evidence_inventory_sha256":"a"*64,"component_inventory_sha256":"b"*64,
        "public_context_enrollment_sha256":"c"*64}
    arguments={"partition":"train","expected_train_digest":digest,
        "expected_recipe_sha256":crossfit.sha(recipe),"provenance":provenance,
        "expected_reference_clock_id":"clock","expected_window_seconds":2.,
        "feature_names":NAMES,"software_fixture":True}
    arguments.update(options)
    return crossfit.fit_cross_component_references(observations,annotations,**arguments)


class CrossComponentReferenceV4Tests(unittest.TestCase):
    def test_held_component_objects_are_unseen_while_template_is_known(self):
        observations,annotations=inventory()
        fitted=prepare(observations,annotations)
        self.assertEqual(len(fitted["training_transforms"]),120)
        self.assertFalse(fitted["full_reference_used_for_TRAIN_rows"])
        for row in fitted["training_transforms"]:
            self.assertEqual(row["status"],"transformed")
            self.assertEqual(row["transform"]["observed_values"]["train_new_route_fraction"],0.)
            self.assertEqual(row["transform"]["observed_values"]["train_new_object_fraction"],1.)
        full=reference.transform_reference(fitted["full_reference"],observations[0],public_context=CTX,allow_software_fixture=True)
        self.assertEqual(full["observed_values"]["train_new_object_fraction"],0.)
        self.assertEqual(fitted["full_reference"].record()["schema_version"],4)
        self.assertTrue(fitted["full_reference"].record()["imputation"]["route_entropy_bits"]["all_missing"])

    def test_missing_fold_support_is_reported_not_relaxed(self):
        observations,annotations=inventory(3)
        fitted=prepare(observations,annotations)
        self.assertEqual(fitted["fold_references"],{})
        self.assertTrue(all(row["transform"] is None and row["reason"]==
            "leave_component_out_normal_support_unavailable" for row in fitted["training_transforms"]))

    def test_recipe_and_partition_cannot_change_after_reservation(self):
        observations,annotations=inventory()
        with self.assertRaisesRegex(crossfit.CrossfitError,"recipe_mismatch"):
            prepare(observations,annotations,expected_recipe_sha256="0"*64)
        for partition in("test","policy","calibration"):
            with self.assertRaisesRegex(crossfit.CrossfitError,"only_accepts_TRAIN"):
                prepare(observations,annotations,partition=partition)

    def test_V3_proposal_or_cross_pair_is_refused(self):
        import causal_features_v3 as original
        a=window(["/api/items/1001"])
        b=window(["/api/items/1002"],event_prefix="other")
        with self.assertRaisesRegex(reference.ReferenceError,"exact_sealed"):
            reference.observation_from_pair(original.CausalFeatureProjectorV3().project(a),a)
        with self.assertRaisesRegex(reference.ReferenceError,"pair_mismatch"):
            reference.observation_from_pair(features.CausalFeatureProjectorV4().project(a),b)


if __name__=="__main__":unittest.main()
