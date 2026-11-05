"""Orchestration/custody software fixtures; no measured model performance."""
import copy
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

import numpy as np

import enterprise_features_r08b as features
import enterprise_runtime_r08b as runtime
import enterprise_train_r08b as train
import test_enterprise_runtime_r08b as runtime_tests


def reviewed_role_records(rows,benign_session_ids,extra=()):
    """Arithmetic fixture at the independently reviewed-role trust boundary.

    The explicit fixture designation is independent of window truth. Source
    admission and typed-provider validation are tested by the oracle suite.
    """
    grouped={}
    fields=("public_entity_id","server_session_id","target_scope_id","reference_clock_id","run_start_epoch")
    for row in rows:grouped.setdefault(tuple(row.get(k)for k in fields),[]).append(row)
    return [{**dict(zip(fields,key)),"role":"confirmed_benign"if key[1]in benign_session_ids else"non_benign",
        "independent_group":values[0].get("independent_group","arithmetic-fixture-component"),
        "observed_sample_ids":[row["sample_id"]for row in values]}for key,values in grouped.items()]+list(extra)


class EnterpriseTrainR08bTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):runtime_tests.EnterpriseRuntimeR08bTests.setUpClass()
    @classmethod
    def tearDownClass(cls):runtime_tests.EnterpriseRuntimeR08bTests.tearDownClass()

    def part(self,name):
        batch=runtime_tests.EnterpriseRuntimeR08bTests.batch
        views=features.entity_views(batch)
        return {"partition":name,"admitted":[batch],"entries":[{"capture_id":"capture-"+name,
            "groups":{k:[name+"-"+k]for k in ("capture","session","identity","campaign")}}],
            "entry_components":["campaign-"+name],"entity_views":[views],"actions":{},"reserved_action_sources":{},
            "provenance":{"source_inventory_sha256":"a"*64,"oracle_inventory_sha256":"b"*64,"software_fixture":"mocked_loader_only"}}

    def test_unknown_train_labels_refuse_without_fake_classifier_or_other_partitions(self):
        part=self.part("train");truth={r["sample_id"]:None for r in part["entity_views"][0]};order=[]
        original=train._prepared
        def prepared(value,actions):order.append("features");return original(value,actions)
        def labels(index,part):
            self.assertEqual(order,["features"]);order.append("labels");return {"truth":truth,"label_details":[]}
        with tempfile.TemporaryDirectory()as directory, mock.patch.object(train,"_source_pins",return_value={"source":"fixed"}),\
                mock.patch.object(train.cohort,"load_index",return_value=object()),\
                mock.patch.object(train.cohort,"load_partition",return_value=part)as loader,\
                mock.patch.object(train.cohort,"load_partition_truth",side_effect=labels),\
                mock.patch.object(train,"_prepared",side_effect=prepared),\
                mock.patch.object(runtime,"fit_classifier",side_effect=AssertionError("must not fake fit")):
            out=Path(directory)/"refusal";report=train.fit("reserved-index","c"*64,out)
            self.assertEqual(report["status"],"refused_insufficient_train_support")
            self.assertEqual(report["train_unknown_truth"],len(truth))
            self.assertTrue(report["features_constructed_before_train_oracle"])
            self.assertFalse(report["test_bodies_opened"]);self.assertFalse((out/"models.joblib").exists())
            self.assertTrue((out/"training-manifest.json").exists());self.assertEqual(loader.call_count,1)
            self.assertEqual(loader.call_args.kwargs,{"labels":False,"for_fit":True})

    def test_complete_fit_path_separates_calibration_policy_and_refused_memory(self):
        self.complete_fit_fixture(action=False)

    def test_action_only_diagnostic_has_separate_final_calibration_and_policy(self):
        self.complete_fit_fixture(action=True)

    def complete_fit_fixture(self,action):
        # The independent source/oracle loader is a software trust-boundary
        # stub here. Artificial numeric rows exercise real preprocessing/LR,
        # final calibration, policy, validation and serialization only.
        base=runtime_tests.EnterpriseRuntimeR08bTests.prepared[0];prepared=[];truth={};details=[]
        for i in range(252):
            row=copy.deepcopy(base);sample="train-"+str(i);q=i%6
            row.update(sample_id=sample,server_session_id="session-"+str(i),session_id="session-"+str(i),capture_id="capture-train-"+str(i),
                independent_group="campaign-"+str(i),model_asof_s=float(i+3))
            row["features"]["event_count"]+=10*q;row["legacy_features"]["event_count"]+=10*q
            if action:
                row["action_features"].update(time_since_known_change=float(3*q+i%3),old_binding_attempts=float(q))
                row["action_diagnostics"]={"ledger_available":True,"status":"software_numeric_fixture_only"}
            prepared.append(row);truth[sample]=q;details.append({"sample_id":sample,"oracle_episode_ref":"episode"})
        parts={name:self.part(name)for name in ("train","calibration","policy")}
        parts["train"]["entries"]=[{"capture_id":"capture-train-"+str(i),
            "groups":{k:[k+str(i)]for k in ("capture","session","identity","campaign")},
            "label_oracle":{"timeline":{"sha256":"e"*64}}}for i in range(len(prepared))]
        numeric_truth={name:{name+"-"+str(i):i%6 for i in range(240)}for name in ("calibration","policy")}
        order=[]
        def labels(index,name):
            order.append("labels-"+name)
            if name=="train":return {"truth":truth,"label_details":details}
            self.assertIn("scores-"+name,order)
            return {"truth":numeric_truth[name],"label_details":[]}
        def scores(part,bundle,variant,**kwargs):
            name=part["partition"];order.append("scores-"+name);rows=[]
            for i in range(240):
                p=[.002]*6;p[i%6]=.99
                rows.append({"sample_id":name+"-"+str(i),"final_uncalibrated_distribution":None if variant in(runtime.VARIANTS[4],runtime.NO_ACTION_MEMORY)or variant==runtime.ACTION_ONLY and not action else p,
                    "independent_group":name+"-component-"+str(i//3),"quality_stratum":"fixture","model_applicable":variant!=runtime.VARIANTS[4]})
            return rows
        with tempfile.TemporaryDirectory()as directory,mock.patch.object(train,"_source_pins",return_value={"source":"fixture-fixed"}),\
                mock.patch.object(train.cohort,"load_index",return_value=object()),\
                mock.patch.object(train.cohort,"load_partition",side_effect=lambda index,name,**kw:parts[name])as loader,\
                mock.patch.object(train.cohort,"load_partition_truth",side_effect=labels),\
                mock.patch.object(train,"_prepared",return_value=prepared),mock.patch.object(train,"_scores",side_effect=scores):
            out=Path(directory)/"fit";report=train.fit("reserved-index","c"*64,out)
            self.assertEqual(report["status"],"research_candidate_fitted_not_tested_or_deployed")
            self.assertEqual([call.args[1]for call in loader.call_args_list],["train","calibration","policy"])
            self.assertTrue((out/"models.joblib").exists())
            bundle=train.joblib.load(io.BytesIO((out/"models.joblib").read_bytes()));runtime.validate_bundle(bundle)
            self.assertEqual(bundle["memory"]["status"],"refused_insufficient_train_support")
            self.assertTrue(all(bundle["variants"][v]["calibration"]["status"]=="fitted"for v in runtime.VARIANTS[:4]))
            self.assertTrue(all(bundle["variants"][v]["policy"]["status"]=="selected"for v in runtime.VARIANTS[:4]))
            self.assertIsNone(bundle["variants"][runtime.VARIANTS[4]]["calibration"])
            diagnostic=bundle["diagnostics"][runtime.ACTION_ONLY]
            if action:
                self.assertIsNotNone(diagnostic["classifier"]);self.assertEqual(diagnostic["calibration"]["status"],"fitted")
                self.assertEqual(diagnostic["policy"]["status"],"selected")
                self.assertNotEqual(diagnostic["calibration"]["score_source_sha256"],bundle["variants"][runtime.VARIANTS[2]]["calibration"]["score_source_sha256"])
            else:self.assertIsNone(diagnostic["classifier"]);self.assertIsNone(diagnostic["calibration"])
            self.assertFalse(report["test_bodies_opened"])

    def test_source_change_during_refusal_prevents_sealed_manifest(self):
        part=self.part("train");truth={r["sample_id"]:None for r in part["entity_views"][0]}
        with tempfile.TemporaryDirectory()as directory, mock.patch.object(train,"_source_pins",side_effect=[{"source":"before"},{"source":"after"}]),\
                mock.patch.object(train.cohort,"load_index",return_value=object()),mock.patch.object(train.cohort,"load_partition",return_value=part),\
                mock.patch.object(train.cohort,"load_partition_truth",return_value={"truth":truth,"label_details":[]}):
            out=Path(directory)/"refusal"
            with self.assertRaisesRegex(ValueError,"sources changed"):train.fit("reserved","d"*64,out)
            self.assertFalse((out/"training-manifest.json").exists())

    def test_all_known_abstentions_are_misses_and_unknowns_separate(self):
        predictions=[];truth={}
        for i,q in enumerate((0,1,3,4,None)):
            sample=str(i);truth[sample]=q
            predictions.append({"sample_id":sample,"public_entity_id":"entity","server_session_id":"session","target_scope_id":"target","run_start_epoch":1,
                "raw_distribution":[1/6]*6,"calibrated_distribution":None,
                "decision":{"predicted_state":None,"attack_detected":False,"decision":"abstain"}})
        result=train.decision_metrics(predictions,truth)
        self.assertEqual((result["known_truth"],result["unknown_truth"]),(4,1))
        self.assertEqual(result["binary"],{"tp":0,"fn":3,"fp":0,"tn":1,"recall":0.,"fpr":0.})
        self.assertEqual(result["coverage_known"],0.);self.assertEqual(result["all_known_correct_fraction"],0.)
        self.assertIsNone(result["accepted_accuracy"]);self.assertEqual(sum(row[6]for row in result["state_confusion_matrix_6x7"]),4)
        self.assertEqual(result["state_confusion_matrix_6x7"][3][6],1)

    def test_no_known_truth_has_no_fabricated_accuracy(self):
        prediction={"sample_id":"s","decision":{"predicted_state":None,"attack_detected":False},"raw_distribution":None}
        result=train.decision_metrics([prediction],{"s":None})
        self.assertEqual(result["known_truth"],0);self.assertIsNone(result["macro_f1_abstention_as_miss"])
        self.assertIsNone(result["binary"]["recall"]);self.assertIsNone(result["binary"]["fpr"])

    def test_unknown_window_does_not_establish_whole_benign_session(self):
        rows=[]
        for sample in("known","unknown"):
            rows.append({"sample_id":sample,"public_entity_id":"e","server_session_id":"s","target_scope_id":"scope","reference_clock_id":"fixture-clock","run_start_epoch":1,
                "raw_distribution":None,"decision":{"predicted_state":1,"attack_detected":True,"decision":"accepted"}})
        report=train.decision_metrics(rows,{"known":0,"unknown":None})
        self.assertEqual(report["binary"]["fp"],1);self.assertEqual(report["unknown_truth_alerts"],1)
        self.assertEqual(report["normal_burden"]["controlled_benign_sessions"],0)
        self.assertEqual(report["normal_burden"]["sessions_with_unknown_truth"],1)

    def test_all_observed_q0_windows_do_not_establish_full_benign_session(self):
        row={"sample_id":"q0-only-observation","public_entity_id":"e","server_session_id":"attack-with-unobserved-phase",
            "target_scope_id":"scope","reference_clock_id":"reference","run_start_epoch":1.,"raw_distribution":None,
            "decision":{"predicted_state":1,"attack_detected":True}}
        burden=train.decision_metrics([row],{row["sample_id"]:0})["normal_burden"]
        self.assertEqual(burden["controlled_benign_sessions"],0)
        self.assertIsNone(burden["confirmed_benign_session_false_alert_fraction"])
        self.assertEqual(burden["sessions_with_unknown_designation"],1)

    def test_full_session_metrics_reject_unadmitted_dict_or_subclass(self):
        import receipt_oracle_r08b as oracle
        class UnadmittedRoles(oracle.ReviewedSessionRoles):
            def __init__(self):pass
        row={"sample_id":"sample","raw_distribution":None,"decision":{"predicted_state":None,"attack_detected":False}}
        for roles in({"role":"confirmed_benign"},UnadmittedRoles()):
            with self.assertRaisesRegex(ValueError,"typed independently reviewed"):
                train.decision_metrics([row],{"sample":0},session_roles=roles)

    def test_typed_session_roles_retain_resolved_and_unresolved_native_sample_inventory(self):
        import receipt_oracle_r08b as oracle
        source=runtime_tests.signed.ContinuousNativeR08bTests(methodName="runTest")
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory)
            values,source_report,_=source.load(root,source.index(root,assets=("DMZ","INTERNAL"),
                receipts={"DMZ":[runtime_tests.signed.T+3],"INTERNAL":[runtime_tests.signed.T+2]}))
            batch=runtime_tests.admit_inputs(values[0],values[1],values[4],values[2])
        views=features.entity_views(batch)
        lower=min(row["run_start_epoch"]for row in views)
        upper=max(row["run_start_epoch"]+row["model_asof_s"]for row in views)+1.
        roles=oracle.unknown_session_roles(batch,independent_group="actual-signed-fixture-component",
            acquisition_interval={"start_epoch":lower,"end_epoch":upper},capture_id="signed-fixture-capture",windows_sha256=source_report["windows_sha256"])
        document=roles.to_dict();resolved={sample for row in roles.records for sample in row["observed_sample_ids"]}
        unresolved=set(document["unresolved_sample_ids"])
        self.assertEqual(len(resolved),1);self.assertEqual(len(unresolved),4);self.assertFalse(resolved&unresolved)
        rows=[{**row,"independent_group":"actual-signed-fixture-component","raw_distribution":None,
            "decision":{"predicted_state":None,"attack_detected":False},"matched_operating_points":{"0.7":{
                "POLICY_choice_selected":False,"decision":{"predicted_state":None,"attack_detected":False}}}}
            for row in views]
        truth={row["sample_id"]:None for row in rows}
        report=train.decision_metrics(rows,truth,session_roles=roles)
        self.assertEqual(report["observed_entity_samples"],len(resolved|unresolved))
        self.assertEqual(report["unknown_truth"],len(rows));self.assertEqual(report["known_truth"],0)
        self.assertEqual(report["normal_burden"]["controlled_benign_sessions"],0)
        self.assertIsNone(report["normal_burden"]["confirmed_benign_session_false_alert_fraction"])
        self.assertEqual(report["normal_burden"]["all_observable_sessions"],1)
        self.assertEqual(report["normal_burden"]["unresolved_public_session_observations"],4)
        evidence={"whole":b"independently reviewed full-session designation software fixture",
            "identity":b"independently reviewed actual zero-observation issued-session roster fixture",
            "acquisition":b"independently reviewed actual source acquisition bounds fixture"}
        pins={ref:oracle.sha(raw)for ref,raw in evidence.items()}
        fields=("public_entity_id","server_session_id","target_scope_id","reference_clock_id","run_start_epoch")
        sessions=[{**{name:row[name]for name in fields},"role":"non_benign",
            "acquisition_interval":{"start_epoch":lower,"end_epoch":upper},"evidence_refs":["whole","acquisition"],
            "acquisition_evidence_ref":"acquisition","observed_sample_ids":row["observed_sample_ids"]}for row in roles.records]
        sessions.append({**{name:sessions[0][name]for name in fields},"public_entity_id":"independently-reviewed-empty-entity",
            "server_session_id":"independently-reviewed-actual-empty-sid","role":"confirmed_benign",
            "acquisition_interval":{"start_epoch":lower,"end_epoch":upper},"evidence_refs":["whole","identity","acquisition"],
            "acquisition_evidence_ref":"acquisition","observed_sample_ids":[]})
        role_document={"schema_version":1,"kind":oracle.SESSION_ROLE_KIND,"protocol_sha256":features.PROTOCOL_SHA256,
            "windows_sha256":source_report["windows_sha256"],"capture_id":"signed-fixture-capture",
            "reference_clock_id":views[0]["reference_clock_id"],"external_review_id":"independent-full-session-software-fixture",
            "evidence_sha256":pins,"sessions":sessions}
        role_raw=oracle.encoded(role_document)
        known_roles=oracle.load_reviewed_session_roles(role_raw,oracle.sha(role_raw),batch=batch,
            windows_sha256=source_report["windows_sha256"],capture_id="signed-fixture-capture",
            independent_group="actual-signed-fixture-component",acquisition_interval={"start_epoch":lower,"end_epoch":upper},
            evidence_bytes=evidence,independently_reviewed_evidence_pins=pins,
            evidence_kinds={"whole":"full_session_designation","identity":"public_entity_binding","acquisition":"source_clock_binding"},
            external_review_id="independent-full-session-software-fixture")
        known_report=train.decision_metrics(rows,truth,session_roles=known_roles)
        self.assertEqual(known_report["known_truth"],0);self.assertEqual(known_report["unknown_truth"],5)
        self.assertEqual(known_report["normal_burden"]["controlled_benign_sessions"],1)
        self.assertEqual(known_report["normal_burden"]["confirmed_benign_zero_observation_sessions"],1)
        self.assertEqual(known_report["normal_burden"]["confirmed_benign_all_refusal_sessions"],1)
        self.assertEqual(known_report["normal_burden"]["confirmed_non_benign_sessions"],1)
        self.assertEqual(known_report["normal_burden"]["all_observable_sessions"],2)
        self.assertEqual(known_report["normal_burden"]["unresolved_public_session_observations"],4)
        primary=train._bootstrap({variant:copy.deepcopy(rows)for variant in runtime.VARIANTS},truth,session_roles=known_roles)
        self.assertEqual(set(primary[0]["confirmed_benign_session_support"].values()),{1})
        self.assertFalse(primary[0]["confirmatory_claim_permitted"])
        self.assertIsNone(primary[1]["point_estimate"])
        # Typed admission deliberately records unresolved samples outside its
        # resolved session roster. Neither dropping them nor counting one in
        # both inventories can pass the metric source-binding check.
        for invalid_unresolved in([],document["unresolved_sample_ids"]+[next(iter(resolved))]):
            invalid=oracle.ReviewedSessionRoles(roles.records,document["sources"],invalid_unresolved,_token=oracle._ROLE_TOKEN)
            with self.assertRaisesRegex(ValueError,"another observed sample inventory"):
                train.decision_metrics(rows,truth,session_roles=invalid)

    def test_alert_episodes_use_original_receipts_and_include_all_refusal_sessions(self):
        rows=[];truth={}
        for i,instant in enumerate((1.,31.,61.1)):
            sample=str(i);truth[sample]=0
            rows.append({"sample_id":sample,"public_entity_id":"e","server_session_id":"s","target_scope_id":"scope","reference_clock_id":"fixture-clock","run_start_epoch":1,
                "model_asof_s":instant,"raw_distribution":None,"decision":{"predicted_state":1,"attack_detected":True}})
        truth["refused"]=0
        rows.append({"sample_id":"refused","public_entity_id":"other","server_session_id":"other","target_scope_id":"scope","reference_clock_id":"fixture-clock","run_start_epoch":1,
            "model_asof_s":2.,"raw_distribution":None,"decision":{"predicted_state":None,"attack_detected":False}})
        with mock.patch.object(train,"_session_role_records",return_value=reviewed_role_records(rows,{"s","other"})):
            burden=train.decision_metrics(rows,truth,session_roles=object())["normal_burden"]
        self.assertEqual(burden["all_operational_alert_episodes"],2)
        self.assertEqual(burden["confirmed_benign_session_false_alert_fraction"],.5)
        self.assertEqual(burden["confirmed_benign_all_refusal_sessions"],1)
        self.assertEqual(burden["confirmed_benign_session_coverage"],.5)
        self.assertIsNone(burden["recorded_observation_hours"])

    def test_session_burden_keeps_reference_clock_units_separate(self):
        rows=[];truth={}
        for i,clock in enumerate(("reference-a","reference-b")):
            sample=str(i);truth[sample]=0
            rows.append({"sample_id":sample,"public_entity_id":"e","server_session_id":"same-sid",
                "target_scope_id":"scope","reference_clock_id":clock,"run_start_epoch":1.,"model_asof_s":2.,
                "raw_distribution":None,"decision":{"predicted_state":1 if i==0 else None,"attack_detected":i==0}})
        with mock.patch.object(train,"_session_role_records",return_value=reviewed_role_records(rows,{"same-sid"})):
            burden=train.decision_metrics(rows,truth,session_roles=object())["normal_burden"]
        self.assertEqual(burden["controlled_benign_sessions"],2)
        self.assertEqual(burden["confirmed_benign_session_false_alert_fraction"],.5)
        self.assertEqual(burden["confirmed_benign_all_refusal_sessions"],1)

    def test_paired_bootstrap_keeps_campaigns_and_abstention_denominator(self):
        rows=[];truth={}
        for g in range(2):
            for q in range(6):
                sample=str((g,q));truth[sample]=q
                decision={"predicted_state":q,"attack_detected":q>0}
                rows.append({"sample_id":sample,"independent_group":str(g),"public_entity_id":"e"+str(g),"server_session_id":"normal"if q==0 else"attack",
                    "target_scope_id":"scope","reference_clock_id":"fixture-clock","run_start_epoch":1.,"decision":copy.deepcopy(decision),
                    "matched_operating_points":{"0.7":{"POLICY_choice_selected":True,"decision":copy.deepcopy(decision)}}})
        predictions={v:copy.deepcopy(rows)for v in runtime.VARIANTS}
        for row in predictions[runtime.VARIANTS[0]]:
            row["decision"]["predicted_state"]=None
            if truth[row["sample_id"]]==0:row["matched_operating_points"]["0.7"]["decision"].update(predicted_state=1,attack_detected=True)
        roles=reviewed_role_records(rows,{"normal"})
        with mock.patch.object(train,"_session_role_records",return_value=roles):
            result=train._bootstrap(predictions,truth,session_roles=object())
        self.assertEqual(result[0]["endpoint"],"confirmed_benign_session_false_alert_fraction")
        self.assertEqual(result[0]["difference_interval"],[-1.,-1.])
        self.assertTrue(result[0]["prespecified_direction_supported"])
        self.assertEqual(result[1]["difference_interval"],[0.,0.])
        self.assertTrue(all(r["successful"]==5000 and r["failed"]==0 for r in result))
        # Worse TEST coverage cannot be sold as a confirmatory burden gain.
        predictions[runtime.VARIANTS[1]][-1]["matched_operating_points"]["0.7"]["decision"]["predicted_state"]=None
        with mock.patch.object(train,"_session_role_records",return_value=roles):
            unmatched=train._bootstrap(predictions,truth,session_roles=object())
        self.assertFalse(unmatched[0]["confirmatory_claim_permitted"])
        self.assertFalse(unmatched[0]["prespecified_direction_supported"])

    def test_full_session_roster_keeps_zero_observation_benign_sessions_and_nonbenign_q0_prefix(self):
        truth={"normal":0,"attack-prefix":0};rows=[]
        for sample,session in(("normal","normal"),("attack-prefix","attack")):
            decision={"predicted_state":1,"attack_detected":True}
            rows.append({"sample_id":sample,"public_entity_id":"entity-"+session,"server_session_id":session,
                "target_scope_id":"scope","reference_clock_id":"clock","run_start_epoch":1.,"model_asof_s":2.,
                "independent_group":"same-actual-component","raw_distribution":None,"decision":copy.deepcopy(decision),
                "matched_operating_points":{"0.7":{"POLICY_choice_selected":True,"decision":copy.deepcopy(decision)}}})
        empty={"public_entity_id":"empty-entity","server_session_id":"empty-benign","target_scope_id":"scope",
            "reference_clock_id":"clock","run_start_epoch":1.,"role":"confirmed_benign",
            "independent_group":"same-actual-component","observed_sample_ids":[]}
        roles=reviewed_role_records(rows,{"normal"},extra=[empty])
        with mock.patch.object(train,"_session_role_records",return_value=roles):
            burden=train.decision_metrics(rows,truth,session_roles=object())["normal_burden"]
            primary=train._bootstrap({v:copy.deepcopy(rows)for v in runtime.VARIANTS},truth,session_roles=object())[0]
        self.assertEqual(burden["controlled_benign_sessions"],2)
        self.assertEqual(burden["confirmed_benign_session_false_alert_fraction"],.5)
        self.assertEqual(burden["confirmed_benign_zero_observation_sessions"],1)
        self.assertEqual(burden["confirmed_benign_all_refusal_sessions"],1)
        self.assertEqual(set(primary["confirmed_benign_session_support"].values()),{2})
        # Without independently reviewed designations the burden endpoint
        # cannot become confirmatory merely because all observed labels are q0.
        missing=train._bootstrap({v:copy.deepcopy(rows)for v in runtime.VARIANTS},truth)[0]
        self.assertFalse(missing["confirmatory_claim_permitted"]);self.assertIsNone(missing["difference_interval"])

    def test_reliability_fixed_ten_bins_and_known_score_denominator(self):
        rows=[{"sample_id":"a","calibrated_distribution":[1,0,0,0,0,0]},
            {"sample_id":"b","calibrated_distribution":None},{"sample_id":"c","calibrated_distribution":[1/6]*6}]
        result=train.reliability(rows,{"a":0,"b":1,"c":None})
        self.assertEqual(result["known_scored_windows"],1);self.assertEqual(len(result["reliability_bins"]),10)
        self.assertEqual(result["reliability_bins"][-1]["count"],1);self.assertEqual(result["multiclass_brier"],0.)

    def test_POLICY_matched_points_do_not_silently_use_maximum_coverage(self):
        labels=np.arange(240)%6
        cal=train.fit_temperature(np.eye(6)[labels]*4,labels,group_ids=["cal"+str(i//3)for i in range(240)],protocol_sha256=features.PROTOCOL_SHA256)
        probabilities=[]
        for i,q in enumerate(labels):
            p=[.002]*6 if i<120 else [.06]*6;p[q]=.99 if i<120 else .7;probabilities.append(p)
        points=train.fit_matched_points(probabilities,labels,group_ids=["policy"+str(i//2)for i in range(240)],
            applicability_mask=[True]*240,calibration_artifact=cal)
        self.assertEqual(points["0.5"]["status"],"selected")
        self.assertEqual(points["0.5"]["metrics"]["coverage_known_truth"],.5)
        for target,point in points.items():
            runtime.validate_matched_point(point,cal,float(target))
            self.assertEqual(point["support_record"]["requirements"]["max_selective_risk"],.1)
            self.assertEqual(point["support_record"]["requirements"]["min_accepted_groups"],30)
            self.assertFalse(point["deployable"])
        self.assertEqual(points["0.7"]["status"],"unavailable_exact_coverage")
        self.assertIsNone(points["0.7"]["rule"])

    def test_POLICY_unattainable_coverage_and_missing_scores_remain_refusals(self):
        labels=np.arange(240)%6
        cal=train.fit_temperature(np.eye(6)[labels]*4,labels,group_ids=["cal"+str(i//3)for i in range(240)],protocol_sha256=features.PROTOCOL_SHA256)
        points=train.fit_matched_points([None]*240,labels,group_ids=["policy"+str(i//2)for i in range(240)],
            applicability_mask=[False]*240,calibration_artifact=cal)
        self.assertTrue(all(p["status"]=="unavailable_exact_coverage"for p in points.values()))
        self.assertTrue(all(p["rule"]is None and p["support_record"]["support"]["samples"]==240 for p in points.values()))

    def test_B_POLICY_and_exact_points_require_five_actual_groups_for_every_state(self):
        cal_labels=np.arange(240)%6
        cal=train.fit_temperature(np.eye(6)[cal_labels]*4,cal_labels,group_ids=["cal"+str(i//3)for i in range(240)],protocol_sha256=features.PROTOCOL_SHA256)
        labels=np.arange(240)%2
        p=np.full((240,6),.002);p[np.arange(240),labels]=.99
        kwargs={"group_ids":["policy"+str(i//3)for i in range(240)],"applicability_mask":[True]*240,"calibration_artifact":cal}
        # The generic parent accepts this binary support. The B wrapper must
        # refuse all six-state policies and every exact coverage diagnostic.
        parent=train.select_policy(p,labels,protocol_sha256=features.PROTOCOL_SHA256,requirements=runtime._requirements()[1],**kwargs)
        self.assertEqual(parent["status"],"selected")
        policy=train.select_b_policy(p,labels,requirements=runtime._requirements()[1],**kwargs)
        self.assertEqual(policy["status"],"insufficient_support");self.assertIsNone(policy["rule"])
        self.assertIn("five_actual_components",policy["reason"])
        points=train.fit_matched_points(p,labels,**kwargs)
        self.assertTrue(all(point["status"]=="unavailable_support" and point["rule"]is None for point in points.values()))
        # Many observations of a state in four campaigns remain four groups.
        labels=np.arange(240)%6;p=np.full((240,6),.002);p[np.arange(240),labels]=.99
        groups=["q5-only-"+str((i//6)%4)if q==5 else"other-"+str(i)for i,q in enumerate(labels)]
        policy=train.select_b_policy(p,labels,group_ids=groups,applicability_mask=[True]*240,
            calibration_artifact=cal,requirements=runtime._requirements()[1])
        self.assertEqual(policy["support"]["groups_per_state"]["q5"],4)
        self.assertEqual(policy["status"],"insufficient_support")

    def test_exact_POLICY_quantile_can_be_off_operational_grid_but_cannot_deploy(self):
        labels=np.arange(240)%6
        cal=train.fit_temperature(np.eye(6)[labels]*4,labels,group_ids=["cal"+str(i//3)for i in range(240)],protocol_sha256=features.PROTOCOL_SHA256)
        probabilities=[]
        for i,q in enumerate(labels):
            confidence=.5001+.489*i/239;p=[(1-confidence)/5]*6;p[q]=confidence;probabilities.append(p)
        points=train.fit_matched_points(probabilities,labels,group_ids=["policy"+str(i//2)for i in range(240)],
            applicability_mask=[True]*240,calibration_artifact=cal)
        point=points["0.7"];self.assertEqual(point["status"],"selected")
        self.assertEqual(point["metrics"]["accepted"],168);self.assertEqual(point["one_window_resolution"],1/240)
        self.assertNotIn(point["rule"]["min_confidence"],train.calibration_tools.CONFIDENCE_GRID)
        self.assertFalse(point["deployable"])
        with self.assertRaisesRegex(ValueError,"matching policy"):train.calibration_tools._policy_artifact(point,cal,features.PROTOCOL_SHA256)

    def test_memory_unknown_endpoints_break_and_oracle_episode_only_train_boundary(self):
        base=runtime_tests.EnterpriseRuntimeR08bTests.prepared[0];rows=[];truth={};labels=[]
        for i,q in enumerate((0,None,1)):
            row=copy.deepcopy(base);row.update(sample_id=str(i),capture_id="c",independent_group="actual-c",model_asof_s=float(i+1))
            rows.append(row);truth[str(i)]=q;labels.append({"sample_id":str(i),"oracle_episode_ref":"episode"})
        entry={"capture_id":"c","label_oracle":{"timeline":{"sha256":"d"*64}},"groups":{k:[k]for k in ("capture","session","identity","campaign")}}
        streams,ties=train._memory_streams(rows,truth,labels,[entry])
        _,_,_,support=runtime.numeric_memory._statistics(runtime.numeric_memory._streams(streams),runtime.memory_policy())
        self.assertEqual(ties,0);self.assertEqual(support["pair_count"],0);self.assertEqual(support["known_endpoints"],2)
        # An unknown with NO resolvable episode cannot be moved out of the
        # stream and turn the two surrounding known endpoints into a pair.
        labels[1]["oracle_episode_ref"]=None
        streams,ties=train._memory_streams(rows,truth,labels,[entry])
        _,_,_,support=runtime.numeric_memory._statistics(runtime.numeric_memory._streams(streams),runtime.memory_policy())
        self.assertEqual(support["pair_count"],0);self.assertEqual(support["known_endpoints"],2)

    def test_equal_memory_receipts_not_retimed_into_false_pairs(self):
        base=runtime_tests.EnterpriseRuntimeR08bTests.prepared[0];rows=[];truth={};labels=[]
        for i in range(2):
            row=copy.deepcopy(base);row.update(sample_id=str(i),capture_id="c",independent_group="actual-c",model_asof_s=2.)
            rows.append(row);truth[str(i)]=i;labels.append({"sample_id":str(i),"oracle_episode_ref":"episode"})
        entry={"capture_id":"c","label_oracle":{"timeline":{"sha256":"d"*64}},"groups":{k:[k]for k in ("capture","session","identity","campaign")}}
        streams,ties=train._memory_streams(rows,truth,labels,[entry])
        self.assertEqual(ties,1);self.assertEqual([s["samples"][0]["original_receipt_s"]for s in streams],[2.,2.])
        # Numerical helper independently rejects duplicate actual endpoints;
        # orchestration must refuse memory before fitting this inventory.
        with self.assertRaisesRegex(ValueError,"duplicate original endpoint"):runtime.numeric_memory._streams(streams)
        memory=runtime.fit_memory(streams,classifier_pin="a"*64,reference_prior=[1/6]*6,provenance={
            "cohort_index_sha256":"a"*64,"source_inventory_sha256":"b"*64,"oracle_inventory_sha256":"c"*64},software_fixture=True)
        self.assertEqual(memory["status"],"refused_insufficient_train_support");self.assertIsNone(memory["lambda_per_s"])
        self.assertEqual(memory["equal_receipt_anchor_count"],1)
        self.assertEqual(memory["support"]["known_endpoints"],2);self.assertEqual(memory["support"]["pair_count"],0)

    def test_memory_uses_actual_components_without_private_oracle_inflation_or_nuisance_collapse(self):
        rows=[];truth={};details=[];entries=[]
        for c in range(10):
            capture="capture-"+str(c)
            entries.append({"capture_id":capture,"label_oracle":{"timeline":{"sha256":"d"*64}},
                "groups":{kind:[kind+str(c)]for kind in ("capture","session","identity","campaign")}})
            for j in range(2):
                sample=str((c,j));truth[sample]=3;details.append({"sample_id":sample,"oracle_episode_ref":"episode"})
                rows.append({"sample_id":sample,"public_entity_id":"entity-"+str(c),"server_session_id":"sid-"+str(c),
                    "target_scope_id":"scope","reference_clock_id":"reference","run_start_epoch":1.,"model_asof_s":float(j+1),
                    "capture_id":capture,"independent_group":"actual-shared-oracle-component"})
        def support():
            streams,_=train._memory_streams(rows,truth,details,entries)
            return runtime.numeric_memory._statistics(runtime.numeric_memory._streams(streams),runtime.memory_policy())[3]
        self.assertEqual(support()["components_per_left_state"][3],1)
        # A declared fixed platform nuisance must not rejoin distinct audited
        # components after the source/identity audit has excluded that token.
        for i,entry in enumerate(entries):entry["groups"]["identity"].append("fixed-platform-nuisance")
        for row in rows:row["independent_group"]="actual-"+row["capture_id"]
        self.assertEqual(support()["components_per_left_state"][3],10)
        provenance=train._memory_dependence_provenance(rows,entries)
        self.assertIn("fixed-platform-nuisance",provenance["captures"][0]["declared_groups_provenance_only"]["identity"])

    def test_local_tie_exclusion_keeps_adequate_untied_pair_fit_and_known_GT(self):
        import test_label_memory_r08a as numerical
        streams=numerical.generated();baseline=copy.deepcopy(streams)
        duplicate=copy.deepcopy(streams[0]);duplicate["stream_id"]="same_actual_endpoint_second_occurrence_window"
        duplicate["samples"]=[copy.deepcopy(streams[0]["samples"][50])];streams.append(duplicate)
        provenance={"cohort_index_sha256":"a"*64,"source_inventory_sha256":"b"*64,"oracle_inventory_sha256":"c"*64}
        original=runtime.fit_memory(baseline,classifier_pin="d"*64,reference_prior=[1/6]*6,provenance=provenance,software_fixture=True)
        fitted=runtime.fit_memory(streams,classifier_pin="d"*64,reference_prior=[1/6]*6,provenance=provenance,software_fixture=True)
        self.assertEqual(original["status"],"fitted_label_memory_candidate")
        self.assertEqual(fitted["status"],"fitted_label_memory_candidate")
        self.assertEqual(fitted["support"]["known_endpoints"],original["support"]["known_endpoints"]+1)
        self.assertEqual(fitted["support"]["pair_count"],original["support"]["pair_count"]-2)
        self.assertEqual(fitted["support"]["components_per_left_state"],original["support"]["components_per_left_state"])
        self.assertEqual(fitted["equal_receipt_anchor_count"],1);self.assertEqual(fitted["tied_endpoint_count"],2)
        runtime._validate_memory(fitted,"d"*64,True)

    def test_unknown_quality_labels_do_not_establish_calibration_stratum_support(self):
        rows=[{"sample_id":str(i),"final_uncalibrated_distribution":[1/6]*6,"quality_stratum":"fallback","independent_group":"g"+str(i)} for i in range(6)]
        truth={str(i):None if i<5 else 0 for i in range(6)}
        support=train._quality_support(rows,rows,truth,truth)
        self.assertEqual(support["fallback"],{"calibration_groups":1,"policy_groups":1})

    def test_test_model_uses_verified_bytes_and_labels_only_after_durable_all_variant_predictions(self):
        part=self.part("test");sample=part["entity_views"][0][0]["sample_id"]
        rows=[{"sample_id":sample,"public_entity_id":"entity","server_session_id":"session","target_scope_id":"target","run_start_epoch":1,
            "event_ids":["one"],"raw_distribution":[1/6]*6,"calibrated_distribution":None,
            "decision":{"predicted_state":None,"attack_detected":False,"decision":"abstain","reasons":[]}}]
        rows[0]["matched_operating_points"]={str(t):{"decision":copy.deepcopy(rows[0]["decision"])}for t in runtime.load_controls()["matched_operating_points"]["policy_coverage_targets"]}
        rows[0]["shared_raw_policy_diagnostic"]={"decision":copy.deepcopy(rows[0]["decision"])}
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);model=root/"model.bin";raw=b"verified exact bytes";model.write_bytes(raw);model_pin=hashlib.sha256(raw).hexdigest()
            manifest={"kind":"enterprise_entity_r08b_training_manifest","cohort_index_sha256":"c"*64,"protocol_sha256":features.PROTOCOL_SHA256,
                "source_sha256_utf8_lf":{"f":"pin"},"controls_sha256":runtime.CONTROLS_SHA256,"packages":train._packages(),"models_sha256":model_pin,"test_bodies_opened":False}
            path=root/"manifest.json";path.write_text(json.dumps(manifest),encoding="utf-8");pin=hashlib.sha256(path.read_bytes()).hexdigest();out=root/"result"
            def unpickle(value):self.assertIsInstance(value,io.BytesIO);self.assertEqual(value.getvalue(),raw);return {"opaque":"software harness","provenance":{"cohort_index_sha256":"c"*64}}
            def seal(index,path,predictions,**kwargs):
                self.assertEqual(set(predictions),set(train.SCORED_VARIANTS+("rules_only",)));self.assertTrue(all(v[0]["sample_id"]==sample for v in predictions.values()))
                with path.open("xb")as stream:stream.write(json.dumps(predictions).encode());stream.flush();train.protected.os.fsync(stream.fileno())
                return SimpleNamespace(path=path,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            def truth(index,part,prediction_seal):
                self.assertTrue(prediction_seal.path.exists());self.assertTrue((out/"sparse-sensitivity-before-labels.json").exists())
                return {"truth":{sample:1},"label_details":[]}
            with mock.patch.object(train,"_source_pins",return_value={"f":"pin"}),mock.patch.object(train.cohort,"load_index",return_value=object()),\
                    mock.patch.object(train.cohort,"load_partition",return_value=part),mock.patch.object(train.joblib,"load",side_effect=unpickle),\
                    mock.patch.object(runtime,"validate_bundle"),mock.patch.object(runtime,"evaluate_batch",return_value={"results":rows}),mock.patch.object(runtime,"rules_only",return_value={"results":rows}),\
                    mock.patch.object(train.cohort,"seal_predictions",side_effect=seal),mock.patch.object(train.cohort,"load_partition_truth",side_effect=truth),\
                    mock.patch.object(train,"_bootstrap",return_value=[]):
                result=train.score_test("index","c"*64,model,model_pin,path,pin,out)
            self.assertTrue(result["predictions_written_before_test_oracle_opened"])
            self.assertEqual(result["variants"][runtime.VARIANTS[0]]["binary"]["fn"],1)

    def test_source_changes_during_test_prediction_refuse_before_oracle(self):
        part=self.part("test")
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);model=root/"model.bin";model.write_bytes(b"model");modelpin=hashlib.sha256(b"model").hexdigest()
            manifest={"kind":"enterprise_entity_r08b_training_manifest","cohort_index_sha256":"c"*64,"protocol_sha256":features.PROTOCOL_SHA256,
                "source_sha256_utf8_lf":{"f":"old"},"controls_sha256":runtime.CONTROLS_SHA256,"packages":train._packages(),"models_sha256":modelpin,"test_bodies_opened":False}
            path=root/"manifest.json";path.write_text(json.dumps(manifest),encoding="utf-8");pin=hashlib.sha256(path.read_bytes()).hexdigest()
            with mock.patch.object(train,"_source_pins",side_effect=[{"f":"old"},{"f":"new"}]),mock.patch.object(train.cohort,"load_index",return_value=object()),\
                    mock.patch.object(train.cohort,"load_partition",return_value=part),mock.patch.object(train.joblib,"load",return_value={"provenance":{"cohort_index_sha256":"c"*64}}),\
                    mock.patch.object(runtime,"validate_bundle"),mock.patch.object(runtime,"evaluate_batch",return_value={"results":[]}),mock.patch.object(runtime,"rules_only",return_value={"results":[]}),\
                    mock.patch.object(train.cohort,"load_partition_truth")as labels:
                with self.assertRaisesRegex(ValueError,"sources changed"):train.score_test("index","c"*64,model,modelpin,path,pin,root/"out")
                labels.assert_not_called();self.assertFalse((root/"out"/"report.json").exists())


if __name__=="__main__":unittest.main()
