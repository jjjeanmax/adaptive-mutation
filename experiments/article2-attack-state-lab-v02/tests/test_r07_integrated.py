import tempfile,unittest
from pathlib import Path
from r07_scenarios import generate
from r07_features import vectorize_records,P1,P2,P3
from r07_train import read_jsonl,run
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
 def test_feature_extraction_excludes_ground_truth_and_has_context(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=12,families=8)
   rows=read_jsonl(p);features=vectorize_records(rows[:80])
   self.assertTrue(all("state_label" not in f and "scenario" not in f for r,f in features))
   self.assertTrue(set(P1)<=set(features[0][1]));self.assertTrue(set(P2)-{"anomaly_score"}<=set(features[0][1]))
   self.assertTrue(set(P3)-{"anomaly_score"}<=set(features[0][1]))
   self.assertIn("source_trust_score_mean",features[0][1])
 def test_full_pipeline_smoke_and_context_subgroups(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=13,families=10)
   result=run(p,Path(d)/"out",13)
   self.assertEqual(set(result["models"]),{"P1","P2","P3"})
   self.assertIn("anonymous_public_client",result["models"]["P2"]["source_context_subgroups"])
   self.assertIn("approved_source_offscope_activity",result["models"]["P2"]["source_context_subgroups"])
   self.assertTrue((Path(d)/"out"/"manifest.json").exists())
if __name__=="__main__":unittest.main()
