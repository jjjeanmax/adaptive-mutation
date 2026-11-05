"""Signed-source/entity and numeric software checks, never measured quality."""
import copy
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import enterprise_features_r08b as features
from enterprise_inputs_r08 import admit_inputs
from anomaly_model import RobustAnomalyModel
import test_continuous_native_r08b as signed


class EnterpriseFeaturesR08bTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):signed.ContinuousNativeR08bTests.setUpClass()
    @classmethod
    def tearDownClass(cls):signed.ContinuousNativeR08bTests.tearDownClass()

    def batch(self,root,**options):
        case=signed.ContinuousNativeR08bTests(methodName="runTest")
        values,_,_=case.load(root,case.index(root,**options))
        return admit_inputs(values[0],values[1],values[4],values[2])

    def prepared(self,root):return features.prepare_features(self.batch(root))

    @staticmethod
    def numeric_training(row):
        result=[]
        for i in range(12):
            value=copy.deepcopy(row);value.update(sample_id="fixture-"+str(i),server_session_id="session-"+str(i),independent_group="campaign-"+str(i))
            result.append(value)
        return result

    def preprocessing(self,row):
        rows=self.numeric_training(row)
        return features.fit_preprocessing(rows,[0]*12,provenance={"software":"fixture"},software_fixture=True,
            support_override={"min_windows":3,"min_sessions":3,"min_campaigns":3})

    def test_frozen_pin_and_corrected_units(self):
        self.assertEqual(features.load_protocol()["protocol_id"],"lab02-enterprise-entity-r08b")
        self.assertEqual(len(features.LEGACY_NAMES),47)
        self.assertNotIn("rate_per_s",features.RAW_NAMES)
        self.assertNotIn("new_object_count",features.RAW_NAMES)
        self.assertIn("observed_density_per_s",features.RAW_NAMES)

    def test_actual_same_actor_remote_chain_keeps_target_scopes_separate(self):
        with tempfile.TemporaryDirectory()as directory:
            batch=self.batch(Path(directory),assets=("DMZ","INTERNAL"));views=features.entity_views(batch)
            self.assertEqual({r["target_scope_id"] for r in views},{"DMZ","INTERNAL"})
            self.assertEqual(len({r["public_entity_id"] for r in views}),1)
            self.assertEqual(sum(len(r["events"])for r in views),sum(len(r["events"])for r in batch.records))
            self.assertEqual(len({e["event_id"]for r in views for e in r["events"]}),sum(len(r["events"])for r in views))
            derived=features.derived_batch(batch,features.prepare_entity_windows(batch))
            self.assertEqual(sum(len(r["events"])for r in derived.normalized_records()),sum(len(r["events"])for r in batch.records))
            self.assertFalse(any(r["physical_client_agent_proved"]for r in views))

    def test_unresolved_late_origin_binding_is_retained_not_grafted_from_future(self):
        with tempfile.TemporaryDirectory()as directory:
            batch=self.batch(Path(directory),assets=("DMZ","INTERNAL"),receipts={"DMZ":[signed.T+3],"INTERNAL":[signed.T+2]})
            views=features.prepare_features(batch)
            unknown=[r for r in views if not r["entity_resolved"]]
            self.assertTrue(unknown);self.assertTrue(all(r["public_entity_id"]is None for r in unknown))
            self.assertEqual(sum(len(r["event_ids"])for r in views),sum(len(r["events"])for r in batch.records))

    def test_projection_rejects_rewritten_events_despite_unchanged_sample_id(self):
        with tempfile.TemporaryDirectory()as directory:
            batch=self.batch(Path(directory));prepared=features.prepare_entity_windows(batch)
            prepared[0]["record"]["events"][0]["received_s"]+=1
            with self.assertRaisesRegex(ValueError,"differs from immutable"):features.derived_batch(batch,prepared)

    def test_projection_rejects_rebound_public_metadata_without_changing_events(self):
        with tempfile.TemporaryDirectory()as directory:
            batch=self.batch(Path(directory));prepared=features.prepare_entity_windows(batch)
            for field,value in(("public_entity_id","other-actor"),("model_asof_s",999.),("target_scope_id","other-asset")):
                changed=copy.deepcopy(prepared);changed[0][field]=value
                with self.assertRaisesRegex(ValueError,"differs from immutable"):features.derived_batch(batch,changed)

    def test_fixed_density_and_missing_distribution_stats_on_sparse_windows(self):
        with tempfile.TemporaryDirectory()as directory:
            rows=self.prepared(Path(directory))
            for row in rows:
                n=len(row["event_ids"])
                self.assertEqual(row["features"]["observed_density_per_s"],n/2.)
                self.assertFalse(row["diagnostics"]["density_is_complete_traffic_rate"])
                if n<3:
                    self.assertIsNone(row["features"]["operation_entropy"])
                    self.assertIsNone(row["features"]["inter_event_gap_mean_s"])
            artifact=self.preprocessing(rows[0]);result=features.transform(rows,artifact,allow_software_fixture=True)
            self.assertTrue(all(r["model_features"]is not None for r in result))
            self.assertTrue(all(set(r["model_features"])==set(features.feature_names())for r in result))

    def test_unknown_coverage_does_not_erase_positive_prefix_after_30_seconds(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];history=features.PositiveHistory()
            first,_=history.observe(row)
            later=copy.deepcopy(row);later["model_asof_s"]+=35
            for event in later["record"]["events"]:
                event["event_id"]="later-"+event["event_id"];event["occurred_s"]+=35;event["received_s"]+=35
            second,diagnostic=history.observe(later)
            self.assertEqual(second["short_prior_event_count"],first["short_event_count"])
            self.assertFalse(diagnostic["unobserved_completeness_reset"])
            self.assertFalse(diagnostic["healthy_idle_proved"])

    def test_idempotent_exact_view_and_changed_first_receipt(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];history=features.PositiveHistory()
            first,_=history.observe(row);again,_=history.observe(row)
            self.assertEqual(first["long_event_count"],again["long_event_count"])
            changed=copy.deepcopy(row);changed["record"]["events"][0]["received_s"]+=.1;changed["model_asof_s"]+=1
            with self.assertRaisesRegex(ValueError,"changed bytes or first receipt"):history.observe(changed)

    def test_new_equal_receipt_window_requires_coalescence(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];history=features.PositiveHistory();history.observe(row)
            second=copy.deepcopy(row)
            for event in second["record"]["events"]:event["event_id"]="new-"+event["event_id"]
            values,diagnostic=history.observe(second)
            self.assertIsNone(values);self.assertEqual(diagnostic["status"],"refused_equal_receipt_requires_coalescence")

    def test_normal_known_sets_are_frozen_and_unknown_truth_never_normal(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];rows=self.numeric_training(row)
            for value in rows:
                value["record"]["events"][0].update(source="http",route="/known",object_id="normal-object")
            attack=copy.deepcopy(rows[0]);attack["sample_id"]="unknown";attack["record"]["events"][0].update(route="/unseen",object_id="unseen-object")
            artifact=features.fit_preprocessing(rows+[attack],[0]*12+[None],provenance={"fixture":True},software_fixture=True,
                support_override={"min_windows":3,"min_sessions":3,"min_campaigns":3})
            before=copy.deepcopy(artifact)
            result=features.transform([attack],artifact,allow_software_fixture=True)[0]
            self.assertGreater(result["model_features"]["train_new_route_fraction"],0)
            self.assertGreater(result["model_features"]["train_new_object_fraction"],0)
            self.assertEqual(artifact,before)
            self.assertNotIn(features.sha("/unseen"),artifact["profiles"][0]["known_routes"])

    def test_missing_role_falls_back_without_fabricating_business_role(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];artifact=self.preprocessing(row)
            unknown=copy.deepcopy(row);unknown["context"]["business_role"]=None;unknown["quality_features"]["role_available"]=0.
            result=features.transform([unknown],artifact,allow_software_fixture=True)[0]
            self.assertIsNone(result["context"]["business_role"])
            self.assertEqual(result["baseline"]["tier"],1)
            self.assertTrue(result["model_applicable"])

    def test_ledger_quality_is_explicit_and_cannot_leak_into_no_action_control(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];artifact=self.preprocessing(row)
            known_empty=copy.deepcopy(row);known_empty["action_diagnostics"]={"ledger_available":True}
            missing=features.transform([row],artifact,allow_software_fixture=True)[0]
            empty=features.transform([known_empty],artifact,allow_software_fixture=True)[0]
            self.assertEqual(missing["model_features"],empty["model_features"])
            self.assertEqual(missing["quality_stratum"],empty["quality_stratum"])
            action_missing=features.transform([row],artifact,action=True,allow_software_fixture=True)[0]
            action_empty=features.transform([known_empty],artifact,action=True,allow_software_fixture=True)[0]
            self.assertEqual(action_missing["model_features"]["defender_ledger_available"],0.)
            self.assertEqual(action_empty["model_features"]["defender_ledger_available"],1.)
            self.assertNotEqual(action_missing["quality_stratum"],action_empty["quality_stratum"])

    def test_legacy_numeric_anomaly_matches_frozen_formula(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];artifact=self.preprocessing(row)
            expected=RobustAnomalyModel(features.CORPORATE_P2_BASE).fit([row["legacy_features"]]*12,[0]*12)
            altered=copy.deepcopy(row);altered["legacy_features"]["rate_per_s"]+=1
            result=features.transform([altered],artifact,legacy=True,allow_software_fixture=True)[0]
            self.assertAlmostEqual(result["model_features"]["anomaly_score"],expected.score_one(altered["legacy_features"])["anomaly_score"])

    def test_no_normal_profile_is_not_a_valid_benign_zero(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0];rows=self.numeric_training(row)
            artifact=features.fit_preprocessing(rows,[None]*12,provenance={"fixture":True},software_fixture=True,
                support_override={"min_windows":3,"min_sessions":3,"min_campaigns":3})
            result=features.transform([row],artifact,allow_software_fixture=True)[0]
            self.assertFalse(result["model_applicable"]);self.assertIn("normal_baseline_unavailable",result["model_reasons"])
            self.assertEqual(result["model_features"]["normal_baseline_available"],0.)

    def test_measured_support_cannot_be_lowered_by_fixture_switch_omission(self):
        with tempfile.TemporaryDirectory()as directory:
            row=self.prepared(Path(directory))[0]
            with self.assertRaisesRegex(ValueError,"cannot be lowered"):
                features.fit_preprocessing([row],[0],provenance={"bad":"pin"},support_override={"min_windows":1,"min_sessions":1,"min_campaigns":1})

    def test_real_typed_action_API_is_causal_and_missing_capabilities_remain_masked(self):
        import defender_action_evidence_r08b as actions
        def ledger(root,received):
            root.mkdir();blobs={}
            def put(name,value):
                raw=value if isinstance(value,bytes)else json.dumps(value,sort_keys=True,separators=(",",":")).encode()
                (root/name).write_bytes(raw);blobs[name]=hashlib.sha256(raw).hexdigest();return {"path":name,"sha256":blobs[name]}
            enrollment=put("enrollment.json",{"schema_version":1,"kind":"root_ssh_operator_defender_context_r08b","reference_clock_id":signed.CLOCK,
                "transport":{"route":["software-fixture-controller"],"host_key_fingerprints":{"fixture":"SHA256:fixture"},"agent_forwarding":False},
                "trust_assumption":"operator_and_controller_root_trusted_no_remote_attestation"})
            source=put("reader.py",actions.reader_source())
            record={"action_id":"software-action","target_scope_id":"DMZ","reference_clock_id":signed.CLOCK,"effective_interval_epoch":[signed.T+1,signed.T+1.1],
                "status":"applied","kind":"service_rebind","old_infrastructure_version":"v1","new_infrastructure_version":"v2","outcome_refs":["a"*64]}
            raw=json.dumps(record,sort_keys=True).encode()+b"\n"
            capture=put("capture.json",{"schema_version":1,"kind":"root_operator_defender_ledger_prefix_r08b",
                "source_path":"/root/lab02-defender-actions-r08b/actions.jsonl","source_uid":0,"source_mode":384,"source_device":1,"source_inode":1,
                "source_read_before_epoch_ns":int((signed.T+1.2)*1e9),"source_read_after_epoch_ns":int((signed.T+1.3)*1e9),
                "source_prefix_sha256":hashlib.sha256(raw).hexdigest(),"raw_ledger_base64":base64.b64encode(raw).decode()})
            manifest=put("manifest.json",{"schema_version":1,"kind":"pinned_operator_defender_context_r08b","protocol_sha256":features.PROTOCOL_SHA256,
                "enrollment":enrollment,"source_code":source,"capture":capture,"receipt":{"reference_clock_id":signed.CLOCK,
                    "reference_before_epoch":received-.01,"reference_received_epoch":received,
                    "collector_before_monotonic_ns":1000000000,"collector_received_monotonic_ns":1010000000}})
            return actions.load_defender_actions(root,manifest["sha256"],enrollment_sha256=enrollment["sha256"],source_code_sha256=source["sha256"])
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);source_root=root/"source";source_root.mkdir();batch=self.batch(source_root)
            early=features.prepare_features(batch,action_admission=ledger(root/"early",signed.T+1.5))
            late=features.prepare_features(batch,action_admission=ledger(root/"late",signed.T+3.))
            self.assertTrue(any(r["action_features"]["time_since_known_change"]is not None for r in early))
            self.assertTrue(all(r["action_features"]["time_since_known_change"]is None for r in late))
            self.assertTrue(all(r["action_features"][n]is None for r in early for n in features.ACTION_NAMES[1:]))
            with self.assertRaisesRegex(ValueError,"typed independently admitted"):features.prepare_features(batch,action_admission={"trusted":True})


if __name__ == "__main__":unittest.main()
