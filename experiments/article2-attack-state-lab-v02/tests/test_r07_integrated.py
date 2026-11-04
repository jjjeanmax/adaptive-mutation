import tempfile,unittest
from pathlib import Path
from r07_scenarios import generate
from r07_features import vectorize_records,P1,P2,P3
from r07_train import read_jsonl,run,choose_threshold_context_aware
from source_trust import assess_source_context,aggregate_source_context

class R07SourceTrustTests(unittest.TestCase):
 def test_approved_test_requires_all_conditions(self):
  good={"allowlisted":True,"identity_verified":True,"approved_ticket_active":True,
        "scope_match":True,"window_valid":True,"principal_type":"tester"}
  self.assertEqual(assess_source_context(good)["source_authorized_test"],1)
  self.assertEqual(assess_source_context({"allowlisted":True})["source_authorized_test"],0)
 def test_allowlisted_source_outside_scope_is_not_authorized(self):
  ctx={"allowlisted":True,"corporate_vpn":True,"identity_verified":True,"managed_device":True,
       "approved_ticket_active":True,"scope_match":False,"window_valid":False,"principal_type":"tester"}
  x=assess_source_context(ctx)
  self.assertEqual(x["source_authorized_test"],0);self.assertEqual(x["source_out_of_scope"],1)
  self.assertGreater(x["source_trust_score"],0.7)
 def test_unknown_external_is_not_attack_label(self):
  x=assess_source_context({"principal_type":"unknown"})
  self.assertEqual(x["source_untrusted_external"],1)
  self.assertEqual(x["source_authorized_test"],0)
 def test_aggregate_context(self):
  x=aggregate_source_context([{"source_context":{"allowlisted":True,"identity_verified":True,
    "approved_ticket_active":True,"scope_match":True,"window_valid":True,"principal_type":"tester"}}])
  self.assertEqual(x["source_authorized_test_fraction"],1.0)

class R07IntegratedTests(unittest.TestCase):
 def test_generator_and_disjoint_families(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";meta=generate(p,seed=11,families=8)
   rows=read_jsonl(p);self.assertEqual(meta["scenarios"],26)
   families={}
   for r in rows:families.setdefault(r["scenario"],set()).add(r["family_id"])
   self.assertTrue(all(len(x)==8 for x in families.values()))
 def test_behavior_labels_and_attack_mapping_are_explicit(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=21,families=8)
   rows=read_jsonl(p)
   mixed=[r for r in rows if r["scenario"]=="mixed_low_rate_attack" and r["attack_binary"]]
   self.assertTrue(mixed)
   self.assertEqual(set(mixed[0]["behavior_labels"]),{"brute_force","idor_object_enumeration"})
   self.assertEqual(mixed[0]["attack_ids"],["T1110"])
   self.assertEqual(mixed[0]["attack_mapping_status"],"partial_composite_mapping")
   api=[r for r in rows if r["scenario"]=="api_enumeration" and r["attack_binary"]][0]
   self.assertEqual(api["behavior_labels"],["api_enumeration"])
   self.assertEqual(api["attack_ids"],[])
   self.assertEqual(api["attack_mapping_status"],"no_direct_attack_mapping")
   self.assertNotIn("attack_id",api)
 def test_model_features_exclude_identity_role_shortcuts(self):
  from r07_features import P2,P3
  self.assertNotIn("role_diversity",P2)
  self.assertNotIn("unknown_role_fraction",P2)
  self.assertNotIn("session_count",P2)
  self.assertNotIn("role_diversity",P3)
 def test_attack_scenarios_use_generic_event_operations(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=33,families=12)
   rows=read_jsonl(p)
   forbidden={"probe","enumerate","discover","account_probe","object_access","mutate_input",
              "security_probe","file_read","outbound_transfer","remote_session","login"}
   attack_ops={e["operation"] for row in rows if row["attack_binary"] for e in row["events"]}
   self.assertFalse(attack_ops & forbidden)
   benign_endpoint=[e for row in rows if row["scenario"]=="ordinary_user" for e in row["events"] if e["source"]=="endpoint"]
   self.assertTrue(benign_endpoint)
 def test_network_discovery_scenarios_have_distinct_observable_semantics(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=220,families=12)
   rows=read_jsonl(p)
   by={}
   for scenario in ("network_service_discovery","remote_system_discovery","active_network_scanning"):
    selected=[r for r in rows if r["scenario"]==scenario and r["attack_binary"]]
    features=vectorize_records(selected)
    by[scenario]=[f for r,f in features]
   ns=by["network_service_discovery"]; rs=by["remote_system_discovery"]
   self.assertGreater(sum(f["flow_port_diversity"] for f in ns)/len(ns),
                      sum(f["flow_port_diversity"] for f in rs)/len(rs))
   self.assertGreater(sum(f["flow_host_diversity"] for f in rs)/len(rs),
                      sum(f["flow_host_diversity"] for f in ns)/len(ns))
 def test_exfiltration_has_outbound_flow_evidence(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=221,families=8)
   rows=read_jsonl(p)
   selected=[r for r in rows if r["scenario"]=="exfiltration_over_c2_channel" and r["attack_binary"]]
   feats=vectorize_records(selected)
   self.assertTrue(all(f["flow_event_count"]>0 for r,f in feats))
   self.assertTrue(all(f["endpoint_external_target_fraction"]==1.0 for r,f in feats))
 def test_scenario_variation_is_not_a_single_fixed_trace(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=22,families=20)
   rows=[r for r in read_jsonl(p) if r["scenario"]=="active_network_scanning" and r["attack_binary"]]
   counts={len(r["events"]) for r in rows}
   targets={tuple(sorted({e["target"] for e in r["events"]})) for r in rows}
   self.assertGreater(len(counts),1)
   self.assertGreater(len(targets),1)
 def test_feature_extraction_excludes_ground_truth_and_has_context(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=12,families=8)
   rows=read_jsonl(p);features=vectorize_records(rows[:80])
   self.assertTrue(all("state_label" not in f and "scenario" not in f for r,f in features))
   self.assertTrue(set(P1)<=set(features[0][1]));self.assertTrue(set(P2)-{"anomaly_score"}<=set(features[0][1]))
   self.assertTrue(set(P3)-{"anomaly_score"}<=set(features[0][1]))
   self.assertIn("source_trust_score_mean",features[0][1])
 def test_context_aware_threshold_constrains_benign_subgroup_fpr(self):
  rows=[]
  for i in range(20):
   rows.append(({"scenario":"anonymous_public_client","state_label":0},{}))
  for i in range(20):
   rows.append(({"scenario":"active_network_scanning","state_label":1},{}))
  probs=[]
  for i in range(20):probs.append([.8,.2,0,0,0,0])
  for i in range(20):probs.append([.1,.9,0,0,0,0])
  threshold,meta=choose_threshold_context_aware(rows,__import__("numpy").asarray(probs),.05,.05)
  self.assertTrue(meta["calibrated"])
  self.assertLessEqual(meta["validation_group_fpr"]["anonymous_public_client"],.05)
  self.assertGreaterEqual(threshold,.2)
 def test_technique_threshold_ties_do_not_exceed_fpr(self):
  import numpy as np
  from technique_classifier import TechniqueClassifier
  model=TechniqueClassifier(["x"])
  class Dummy:
   def predict_proba(self,x):
    base=np.asarray([0.1,0.2,0.2,0.9,0.9])
    return np.tile(base[:,None],(1,15))
  model.model=Dummy()
  rows=[{"x":0.0} for _ in range(5)]
  targets=np.asarray([[0]*15,[0]*15,[0]*15,[1]*15,[1]*15])
  result=model.calibrate_thresholds(rows,targets,max_fpr=0.2,min_benign=3)
  self.assertTrue(all(x["observed_validation_fpr"]<=0.2 for x in result))
 def test_inference_runtime_uses_observations_only(self):
  import joblib
  from evaluator_runtime import load_bundle,evaluate_windows
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=31,families=10)
   out=Path(d)/"out";run(p,out,31)
   bundle=load_bundle(out/"models.joblib")
   raw=read_jsonl(p)
   selected=[r for r in raw if r["scenario"]=="active_network_scanning" and r["window_index"]>=2][:4]
   observations=[{"family_id":"runtime-campaign-1","window_index":r["window_index"],
                  "events":r["events"]} for r in selected]
   result=evaluate_windows(observations,bundle)
   self.assertEqual(result["window_count"],len(observations))
   self.assertTrue(all("predicted_state" in x and "state_distribution" in x for x in result["results"]))
   self.assertTrue(all("scenario" not in x and "attack_ids" not in x for x in result["results"]))
   with self.assertRaises(ValueError):
    evaluate_windows([{"family_id":"x","window_index":0,"state_label":1,"events":[]}],bundle)
 def test_full_pipeline_smoke_and_context_subgroups(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=13,families=10)
   result=run(p,Path(d)/"out",13)
   self.assertEqual(set(result["models"]),{"P1","P2","P3"})
   self.assertIn("anonymous_public_client",result["models"]["P2"]["source_context_subgroups"])
   self.assertIn("approved_source_offscope_activity",result["models"]["P2"]["source_context_subgroups"])
   offscope=result["models"]["P2"]["source_context_subgroups"]["approved_source_offscope_activity"]
   self.assertEqual(offscope["allowlisted_fraction"],0.75)
   self.assertEqual(offscope["corporate_vpn_fraction"],0.75)
   self.assertEqual(offscope["ticket_active_fraction"],0.75)
   self.assertEqual(offscope["scope_match_fraction"],0.0)
   self.assertEqual(offscope["window_valid_fraction"],0.0)
   self.assertIn("P3_vs_P2",result["paired_family_bootstrap"])
   self.assertEqual(result["protocol_id"],"lab02-r07-p1-p2-p3-source-trust-v4")
   self.assertEqual(len(result["technique_classifier"]["per_behavior"]),15)
   self.assertEqual(len(result["technique_classifier"]["validation_calibration"]),15)
   self.assertEqual(len(result["technique_classifier"]["thresholds"]),15)
   self.assertTrue(all(x["support_positive"]>0 for x in result["technique_classifier"]["per_behavior"]))
   self.assertTrue(all(x["threshold"]>=0.0 for x in result["technique_classifier"]["per_behavior"]))
   self.assertIn("mixed_low_rate_attack",result["technique_classifier"]["composite_scenarios"])
   self.assertTrue((Path(d)/"out"/"manifest.json").exists())
if __name__=="__main__":unittest.main()
