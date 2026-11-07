"""Versioned numeric semantics using explicit software source-boundary fixtures."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB/"deployment/corporate-services-v4"), str(Path(__file__).resolve().parent)]
import causal_features_v4 as features
import causal_features_v3 as old
import causal_windows_v3 as windows
from test_causal_features_v3 import structural_window


def window(routes, statuses=None, **kw):
    original = structural_window(events=len(routes), routes=routes, **kw)
    if statuses is None:return original
    row = original.as_record()
    scheduler = windows.CausalAdmissionWindowsV3(run_id=row["run_id"],
        run_origin_epoch=row["run_origin_epoch"], reference_clock_id=row["reference_clock_id"],window_seconds=2.)
    for envelope,status in zip(row["activity"],statuses):
        admission = copy.deepcopy(envelope["admission"])
        admission["payload"]["api_fact"]["status"] = status
        with patch.object(windows,"_protected_record",lambda v:copy.deepcopy(v)):
            scheduler.ingest(admission,pipeline_observed_epoch=envelope["pipeline_observed_epoch"])
    return scheduler.advance(reference_epoch=row["emitted_at_epoch"])[0]


class CausalFeaturesV4Tests(unittest.TestCase):
    def test_object_ID_renaming_preserves_route_distribution_not_object_identity(self):
        left=features.CausalFeatureProjectorV4().project(window([
            "/api/session","/api/items/1","/api/items/2"])).authorized_record()
        right=features.CausalFeatureProjectorV4().project(window([
            "/api/session","/api/items/1001","/api/items/1002"])).authorized_record()
        for name in ("observed_route_diversity","route_entropy_bits","observed_object_diversity",
                     "short_route_diversity","short_new_route_count","short_object_diversity"):
            self.assertEqual(left["numeric_features"][name],right["numeric_features"][name])
        self.assertEqual(left["numeric_features"]["observed_route_diversity"],2.)
        self.assertEqual(left["numeric_features"]["observed_object_diversity"],2.)
        self.assertNotEqual(left["feature_id"],right["feature_id"])

    def test_repeated_template_keeps_many_object_enumeration_signal(self):
        w=window(["/api/items/1","/api/items/2","/api/items/3"])
        row=features.CausalFeatureProjectorV4().project(w).authorized_record()
        values=row["numeric_features"]
        self.assertEqual(values["observed_route_diversity"],1.)
        self.assertEqual(values["route_entropy_bits"],0.)
        self.assertEqual(values["observed_object_diversity"],3.)
        self.assertAlmostEqual(values["object_entropy_bits"],1.584962500721156)
        self.assertEqual(values["short_new_object_count"],3.)
        # The historical V3 definition and source window stay untouched.
        self.assertEqual(old.CausalFeatureProjectorV3().project(w).authorized_record()["numeric_features"]["observed_route_diversity"],3.)
        self.assertEqual(w.as_record()["activity"][1]["admission"]["payload"]["api_fact"]["route"],"/api/items/2")

    def test_404_is_observed_not_missing_or_attack_truth(self):
        row=features.CausalFeatureProjectorV4().project(window([
            "/api/session","/api/items/1001","/api/items/999999999"],[200,200,404])).authorized_record()
        values=row["numeric_features"]
        self.assertEqual(values["http_status_4xx_fraction"],1/3)
        self.assertEqual(values["http_status_404_fraction"],1/3)
        self.assertAlmostEqual(values["status_entropy_bits"],0.9182958340544896)
        self.assertEqual(row["availability"]["http_status_404_fraction"],1.)
        self.assertFalse(row["operational"]["attack_state_assigned"])
        self.assertNotIn("forbidden-role",json.dumps(row))
        self.assertFalse(row["tokenization"]["fixture_arm_or_manifest_used_as_feature"])

    def test_sparse_status_remains_observed_but_distributions_unavailable(self):
        row=features.CausalFeatureProjectorV4().project(window(["/api/items/1001"],[404])).authorized_record()
        self.assertEqual(row["numeric_features"]["http_status_404_fraction"],1.)
        self.assertIsNone(row["numeric_features"]["status_entropy_bits"])
        self.assertIsNone(row["numeric_features"]["object_entropy_bits"])

    def test_age_uses_actual_occurrence_and_proof_not_a_fixed_poll_offset(self):
        w=window(["/api/items/1001"])
        row=features.CausalFeatureProjectorV4().project(w).authorized_record()
        value=row["numeric_features"]
        t=row["timing"]["event_times"][0]
        self.assertAlmostEqual(value["latest_evidence_age_s"],102.-t["occurred_epoch"])
        self.assertAlmostEqual(value["latest_evidence_age_upper_s"],102.-t["occurred_interval_lower_epoch"])
        self.assertAlmostEqual(value["mean_source_proof_delay_s"],t["proof_complete_epoch"]-t["occurred_epoch"])
        self.assertAlmostEqual(value["latest_proof_age_s"],102.-t["proof_complete_epoch"])

    def test_template_parser_is_not_general_identifier_redaction(self):
        self.assertEqual(features.route_tokens("/api/items/1001"),(features.ITEM_TEMPLATE,"1001"))
        for route in ("/api/items/01","/api/items/0","/api/items/1001/extra","/api/v2","/api/items/1000000000"):
            self.assertEqual(features.route_tokens(route),(route,None))

    def test_new_schema_seal_and_replay_refusal(self):
        projector=features.CausalFeatureProjectorV4();w=window(["/api/items/1"])
        with self.assertRaisesRegex(features.FeatureProjectionError,"exact_sealed"):
            projector.project(w.as_record())
        row=projector.project(w);record=row.authorized_record()
        self.assertEqual(record["schema_version"],4)
        self.assertEqual(set(record["numeric_features"]),set(features.FEATURE_NAMES))
        copied=row.authorized_record();copied["numeric_features"]["event_count"]=999
        self.assertEqual(row.authorized_record(),record)
        with self.assertRaisesRegex(features.FeatureProjectionError,"backwards"):
            projector.project(w)
        with self.assertRaisesRegex(features.FeatureProjectionError,"halted"):
            projector.project(window(["/api/items/2"],event_prefix="other"))


if __name__=="__main__":unittest.main()
