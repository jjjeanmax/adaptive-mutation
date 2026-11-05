"""Five-control composition tests on signed sources and artificial model rows."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import numpy as np

import enterprise_features_r08b as features
import enterprise_runtime_r08b as runtime
from enterprise_inputs_r08 import admit_inputs
from probability_calibration import fit_temperature,select_policy,apply_temperature
import test_continuous_native_r08b as signed


class EnterpriseRuntimeR08bTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signed.ContinuousNativeR08bTests.setUpClass();cls.temp=tempfile.TemporaryDirectory()
        case=signed.ContinuousNativeR08bTests(methodName="runTest");root=Path(cls.temp.name)
        values,_,_=case.load(root,case.index(root,assets=("DMZ","INTERNAL")))
        cls.batch=admit_inputs(values[0],values[1],values[4],values[2]);cls.prepared=features.prepare_features(cls.batch)
        training=[]
        for i in range(18):
            row=copy.deepcopy(cls.prepared[i%len(cls.prepared)])
            row.update(sample_id="fixture-"+str(i),server_session_id="session-"+str(i),independent_group="campaign-"+str(i))
            training.append(row)
        preprocessing=features.fit_preprocessing(training,[0]*len(training),provenance={"software_fixture":True},software_fixture=True,
            support_override={"min_windows":3,"min_sessions":3,"min_campaigns":3})
        models={};ood={}
        for name in runtime.CLASSIFIERS:
            rows=features.transform(training,preprocessing,action=name=="corrected_action",legacy=name=="legacy",allow_software_fixture=True)
            for i,row in enumerate(rows):row["model_features"]["event_count"]+=10*(i%6)
            models[name]=runtime.fit_classifier(rows,[i%6 for i in range(len(rows))],classifier=name)
            ood[name]=runtime.fit_ood(rows,models[name],runtime.classifier_names(name))
            # Wide fixture support isolates evidence/score/call-order semantics;
            # this is not a learned or measured OOD claim.
            ood[name]["threshold"]=1e6
        streams=[{"stream_id":"s"+str(q),"entity_id":"e"+str(q),"scope_id":"scope","episode_id":"episode"+str(q),"clock_id":"clock",
            "dependence_groups":{k:[k+str(q)]for k in ("capture","session","identity","campaign")},
            "samples":[{"original_receipt_s":float(i),"state_label":q,"discontinuity":False}for i in range(1,7 if q==0 else 3)]}for q in range(6)]
        memory=runtime.fit_memory(streams,classifier_pin=runtime.classifier_sha256(models["corrected_action"],runtime.classifier_names("corrected_action")),
            reference_prior=[1/6]*6,provenance={"cohort_index_sha256":"a"*64,"source_inventory_sha256":"b"*64,"oracle_inventory_sha256":"c"*64},software_fixture=True)
        cls.base={"schema_version":1,"kind":runtime.KIND,"protocol_sha256":runtime.PROTOCOL_SHA256,"feature_schema_id":features.FEATURE_SCHEMA_ID,
            "preprocessing":preprocessing,"classifiers":models,"ood":ood,"memory":memory,
            "variants":{v:{"calibration":None,"policy":None,"status":"unavailable_or_unselected"}for v in runtime.VARIANTS},
            "quality_support":{},"diagnostics":{runtime.ACTION_ONLY:runtime.empty_action_diagnostic()},"supplemental":runtime.empty_supplemental(),"provenance":{"software":"fixture_only"},"software_fixture":True}

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup();signed.ContinuousNativeR08bTests.tearDownClass()

    def score(self,bundle=None,**kwargs):return runtime.score_candidate(self.batch,self.base if bundle is None else bundle,allow_software_fixture=True,**kwargs)

    def configured(self):
        bundle=copy.deepcopy(self.base);labels=np.arange(240)%6
        for variant in runtime.VARIANTS:
            scores=self.score(bundle,variant=variant,apply_quality_support=False)["results"]
            bundle["quality_support"][variant]={r["quality_stratum"]:{"calibration_groups":5,"policy_groups":5}for r in scores}
            cal=fit_temperature(np.eye(6)[labels]*4,labels,group_ids=["c"+str(i//3)for i in range(240)],protocol_sha256=runtime.PROTOCOL_SHA256)
            cal["score_source_sha256"]=runtime.score_source_sha256(bundle,variant)
            p=np.full((240,6),.002);p[np.arange(240),labels]=.99
            policy=select_policy(p,labels,group_ids=["p"+str(i//3)for i in range(240)],applicability_mask=[True]*240,
                protocol_sha256=runtime.PROTOCOL_SHA256,calibration_artifact=cal)
            bundle["variants"][variant]={"calibration":cal,"policy":policy,"status":"selected_research_candidate"}
        return bundle

    def test_fixture_cannot_be_used_as_measured(self):
        with self.assertRaisesRegex(ValueError,"fixture cannot be measured"):runtime.score_candidate(self.batch,self.base)

    def test_five_controls_retain_identical_entity_inventory(self):
        expected={r["sample_id"]for r in self.prepared}
        for variant in runtime.VARIANTS:
            result=self.score(variant=variant)
            self.assertEqual({r["sample_id"]for r in result["results"]},expected)
            self.assertFalse(result["ground_truth_used"])

    def test_refused_memory_disables_only_elapsed_not_raw_or_static(self):
        self.assertEqual(self.base["memory"]["status"],"refused_insufficient_train_support")
        raw=self.score(variant=runtime.VARIANTS[2])["results"]
        static=self.score(variant=runtime.VARIANTS[3])["results"]
        elapsed=self.score(variant=runtime.VARIANTS[4])["results"]
        self.assertTrue(all(r["final_uncalibrated_distribution"]is not None for r in raw))
        self.assertTrue(all(r["final_uncalibrated_distribution"]is not None for r in static))
        self.assertTrue(all(r["final_uncalibrated_distribution"]is None for r in elapsed))
        self.assertTrue(all(r["raw_distribution"]is not None for r in elapsed))
        for a,b in zip(raw,static):np.testing.assert_allclose(a["raw_distribution"],b["raw_distribution"],rtol=0,atol=0)

    def test_missing_quality_stratum_support_blocks_claim_but_preserves_scores(self):
        result=self.score(variant=runtime.VARIANTS[0])
        self.assertTrue(all(r["raw_distribution"]is not None for r in result["results"]))
        self.assertTrue(all("quality_stratum_calibration_or_policy_support_unavailable"in r["applicability_reasons"]for r in result["results"]))

    def test_absent_calibration_never_becomes_temperature_one_or_q0(self):
        result=runtime.evaluate_batch(self.batch,self.base,allow_software_fixture=True)
        for row in result["results"]:
            self.assertIsNone(row["calibrated_distribution"]);self.assertIsNone(row["aggregate_attack_risk"])
            self.assertEqual(row["decision"]["decision"],"abstain");self.assertIsNone(row["decision"]["predicted_state"])

    def test_calibration_does_not_feed_back_into_raw_static_scores(self):
        bundle=self.configured();variant=runtime.VARIANTS[3]
        before=self.score(bundle,variant=variant)
        evaluated=runtime.evaluate_batch(self.batch,bundle,variant=variant,allow_software_fixture=True)
        after=self.score(bundle,variant=variant)
        for a,b,c in zip(before["results"],evaluated["results"],after["results"]):
            self.assertEqual(a["raw_distribution"],b["raw_distribution"]);self.assertEqual(a["final_uncalibrated_distribution"],c["final_uncalibrated_distribution"])
            self.assertIsNotNone(b["calibrated_distribution"])
            self.assertAlmostEqual(sum(b["conditional_phase_scores"]),1.)

    def test_calibration_bound_to_exact_classifier_variant_and_features(self):
        bundle=self.configured();bundle["classifiers"]["corrected_action"][-1].intercept_[0]+=.01
        with self.assertRaisesRegex(ValueError,"memory model/provenance/source binding|calibration source path"):runtime.validate_bundle(bundle,allow_software_fixture=True)

    def test_selected_bundle_rejects_missing_state_POLICY_support(self):
        bundle=self.configured();variant=runtime.VARIANTS[0]
        # Generic policy validation checks coherent counts, but B must also
        # reject a forged selected path with fewer than five q5 components.
        bundle["variants"][variant]["policy"]["support"]["groups_per_state"]["q5"]=4
        with self.assertRaisesRegex(ValueError,"five actual components"):
            runtime.validate_bundle(bundle,allow_software_fixture=True)

    def test_selected_matched_point_rejects_missing_state_POLICY_support(self):
        import enterprise_train_r08b as train
        labels=np.arange(240)%6
        cal=fit_temperature(np.eye(6)[labels]*4,labels,group_ids=["cal"+str(i//3)for i in range(240)],protocol_sha256=features.PROTOCOL_SHA256)
        p=[]
        for i,q in enumerate(labels):
            confidence=.5001+.489*i/239;row=[(1-confidence)/5]*6;row[q]=confidence;p.append(row)
        point=train.fit_matched_points(p,labels,group_ids=["policy"+str(i//2)for i in range(240)],
            applicability_mask=[True]*240,calibration_artifact=cal)["0.7"]
        self.assertEqual(point["status"],"selected")
        point["support_record"]["support"]["groups_per_state"]["q5"]=4
        with self.assertRaisesRegex(ValueError,"five actual components"):
            runtime.validate_matched_point(point,cal,.7)

    def test_old_a_memory_cannot_be_promoted_by_protocol_only(self):
        bundle=copy.deepcopy(self.base);bundle["memory"]["kind"]="r08a_receipt_label_memory_numeric_candidate"
        with self.assertRaisesRegex(ValueError,"new B memory"):runtime.validate_bundle(bundle,allow_software_fixture=True)

    def test_actual_max_iter_matches_frozen_hyperparameters(self):
        for model in self.base["classifiers"].values():self.assertEqual(model[-1].max_iter,2000)
        bundle=copy.deepcopy(self.base);bundle["classifiers"]["legacy"][-1].max_iter=3000
        with self.assertRaisesRegex(ValueError,"preregistered converged"):runtime.validate_bundle(bundle,allow_software_fixture=True)

    def test_clock_scope_session_change_resets_memory_without_private_episode(self):
        rows=[{"public_entity_id":"e","server_session_id":"s","target_scope_id":"a","reference_clock_id":"c","run_start_epoch":1.,"model_asof_s":1.},
              {"public_entity_id":"e","server_session_id":"s","target_scope_id":"b","reference_clock_id":"c","run_start_epoch":1.,"model_asof_s":2.}]
        artifact=copy.deepcopy(self.base["memory"]);artifact.update(status="fitted_label_memory_candidate",lambda_per_s=.1)
        raw=[[.2,.7,.025,.025,.025,.025]]*2
        final,diag=runtime._temporal_rows(rows,raw,artifact,runtime.VARIANTS[4])
        self.assertTrue(all(r["reset_to_train_pi"]for r in diag));np.testing.assert_allclose(final[0],final[1])

    def test_missing_current_score_and_equal_receipt_never_supply_prior_probability(self):
        row={"public_entity_id":"e","server_session_id":"s","target_scope_id":"a","reference_clock_id":"c","run_start_epoch":1.,"model_asof_s":1.}
        artifact=copy.deepcopy(self.base["memory"]);artifact.update(status="fitted_label_memory_candidate",lambda_per_s=.1)
        values,diagnostics=runtime._temporal_rows([row,row],[None,[1/6]*6],artifact,runtime.VARIANTS[4])
        self.assertIsNone(values[0]);self.assertIsNone(values[1])
        values,diagnostics=runtime._temporal_rows([row,row],[[1/6]*6,[1/6]*6],artifact,runtime.VARIANTS[4])
        self.assertIsNone(values[1]);self.assertEqual(diagnostics[1]["status"],"equal_or_backwards_receipt_refused")

    def test_ood_requires_leave_campaign_out_not_nearest_self(self):
        rows=[]
        for i in range(3):rows.append({"model_features":{n:float(i)for n in runtime.classifier_names("legacy")},"independent_group":"same"})
        result=runtime.fit_ood(rows,self.base["classifiers"]["legacy"],runtime.classifier_names("legacy"))
        self.assertEqual(result["status"],"unavailable_independent_train_campaigns");self.assertIsNone(result["threshold"])

    def test_action_only_missing_source_retains_every_unknown_without_fake_probabilities(self):
        result=self.score(variant=runtime.ACTION_ONLY)
        self.assertEqual({r["sample_id"]for r in result["results"]},{r["sample_id"]for r in self.prepared})
        self.assertTrue(all(r["raw_distribution"]is None for r in result["results"]))
        self.assertTrue(all("action_only_train_source_or_variation_unavailable"in r["applicability_reasons"]for r in result["results"]))

    def test_action_only_vector_does_not_contain_actor_event_or_outcome_features(self):
        a=copy.deepcopy(self.prepared[0]);b=copy.deepcopy(a)
        b["features"]["event_count"]+=1000;b["legacy_features"]["endpoint_collection_read_count"]+=100
        vectors=runtime.action_only_features([a,b],self.base["preprocessing"])
        self.assertEqual(vectors[0]["model_features"],vectors[1]["model_features"])
        self.assertEqual(set(vectors[0]["model_features"]),set(runtime.ACTION_ONLY_NAMES))
        self.assertNotIn("source_ticket_active_fraction",runtime.ACTION_ONLY_NAMES)

    def test_rules_only_preserves_entities_and_never_fabricates_probability_or_benign(self):
        result=runtime.rules_only(self.batch)
        self.assertEqual({r["sample_id"]for r in result["results"]},{r["sample_id"]for r in self.prepared})
        for row in result["results"]:
            self.assertIsNone(row["raw_distribution"]);self.assertIsNone(row["calibrated_distribution"])
            self.assertFalse(row["probability_claimed"]);self.assertNotEqual(row["decision"]["predicted_state"],0)
            self.assertTrue(all(v["state"]in range(1,6)for v in row["rule_votes"]))
            if len(row["phase_candidates"])!=1:self.assertIsNone(row["decision"]["predicted_state"])

    def test_static_prior_has_no_spurious_temporal_order_at_equal_receipts(self):
        row={"public_entity_id":"e","server_session_id":"s","target_scope_id":"a","reference_clock_id":"c","run_start_epoch":1.,"model_asof_s":1.}
        values,diagnostics=runtime._temporal_rows([row,row],[[1/6]*6,[1/6]*6],self.base["memory"],runtime.VARIANTS[3])
        self.assertTrue(all(v is not None for v in values));np.testing.assert_allclose(values[0],values[1])

    def test_final_log_scores_preserve_representable_small_mass(self):
        logits=runtime.final_logits([[1.,1e-100,0.,0.,0.,0.]])
        self.assertAlmostEqual(logits[0,1],np.log(1e-100))
        self.assertAlmostEqual(logits[0,2],np.log(np.finfo(float).tiny))
        self.assertTrue(np.isfinite(logits).all())

    def test_additive_no_action_memory_keeps_parent_five_and_same_raw_classifier(self):
        no_action=self.score(variant=runtime.VARIANTS[1]);memory=self.score(variant=runtime.NO_ACTION_MEMORY)
        self.assertEqual(set(self.base["variants"]),set(runtime.VARIANTS))
        self.assertEqual(self.base["supplemental"]["protocol_sha256"],runtime.CONTROLS_SHA256)
        for raw,filtered in zip(no_action["results"],memory["results"]):
            self.assertEqual(raw["raw_distribution"],filtered["raw_distribution"])
            self.assertIsNone(filtered["final_uncalibrated_distribution"])
        wrong=copy.deepcopy(self.base);wrong["supplemental"]["variants"][runtime.NO_ACTION_MEMORY]["memory"]=wrong["memory"]
        with self.assertRaisesRegex(ValueError,"actual classifier|model/provenance/source binding"):
            runtime.validate_bundle(wrong,allow_software_fixture=True)

    def test_nn_chunks_preserve_exact_small_vectorized_distances(self):
        rng=np.random.default_rng(7);matrix=rng.normal(size=(513,3));reference=rng.normal(size=(17,3))
        expected=runtime.cdist(matrix,reference).min(axis=1)
        with mock.patch.object(runtime,"cdist",wraps=runtime.cdist)as distances:
            actual=runtime._nearest_distances(matrix,reference)
            self.assertEqual(distances.call_count,3);self.assertTrue(all(call.args[0].shape[0]<=256 for call in distances.call_args_list))
        np.testing.assert_array_equal(actual,expected)

    def test_shared_raw_diagnostic_uses_raw_temperature_and_thresholds(self):
        bundle=self.configured();labels=np.arange(240)%6;logits=np.eye(6)[labels]*4
        logits[:40]=np.roll(logits[:40],1,axis=1)
        variant=runtime.VARIANTS[3]
        cal=fit_temperature(logits,labels,group_ids=["new-cal"+str(i//3)for i in range(240)],protocol_sha256=runtime.PROTOCOL_SHA256)
        cal["score_source_sha256"]=runtime.score_source_sha256(bundle,variant)
        p=np.full((240,6),.002);p[np.arange(240),labels]=.99
        policy=select_policy(p,labels,group_ids=["new-policy"+str(i//3)for i in range(240)],applicability_mask=[True]*240,
            protocol_sha256=runtime.PROTOCOL_SHA256,calibration_artifact=cal)
        bundle["variants"][variant]={"calibration":cal,"policy":policy,"status":"selected_research_candidate"}
        result=runtime.evaluate_batch(self.batch,bundle,variant=variant,allow_software_fixture=True)
        raw_cal=bundle["variants"][runtime.VARIANTS[2]]["calibration"]
        for row in result["results"]:
            expected=apply_temperature(runtime.final_logits([row["final_uncalibrated_distribution"]]),raw_cal,protocol_sha256=runtime.PROTOCOL_SHA256)[0]
            shared=row["shared_raw_policy_diagnostic"]
            np.testing.assert_allclose(shared["shared_calibrated_distribution"],expected)
            self.assertFalse(shared["transferred_temperature_calibration_is_individual_claim"])
            self.assertEqual(shared["parent_raw_variant"],runtime.VARIANTS[2])


if __name__=="__main__":unittest.main()
