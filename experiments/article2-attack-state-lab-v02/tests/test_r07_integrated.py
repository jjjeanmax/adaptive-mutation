import tempfile,unittest
from pathlib import Path
from r07_scenarios import generate
from r07_features import vectorize_records,P1,P2,P3
from r07_train import read_jsonl,run
class R07IntegratedTests(unittest.TestCase):
 def test_generator_and_disjoint_families(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";meta=generate(p,seed=11,families=8)
   rows=read_jsonl(p);self.assertEqual(meta["scenarios"],23)
   families={}
   for r in rows:families.setdefault(r["scenario"],set()).add(r["family_id"])
   self.assertTrue(all(len(x)==8 for x in families.values()))
 def test_feature_extraction_excludes_ground_truth(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=12,families=8)
   rows=read_jsonl(p);features=vectorize_records(rows[:40])
   self.assertTrue(all("state_label" not in f and "scenario" not in f for r,f in features))
   self.assertTrue(set(P1)<=set(features[0][1]));self.assertTrue(set(P2)-{"anomaly_score"}<=set(features[0][1]))
   self.assertTrue(set(P3)-{"anomaly_score"}<=set(features[0][1]))
 def test_full_pipeline_smoke(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"data.jsonl";generate(p,seed=13,families=10)
   result=run(p,Path(d)/"out",13)
   self.assertEqual(set(result["models"]),{"P1","P2","P3"})
   self.assertTrue((Path(d)/"out"/"manifest.json").exists())
if __name__=="__main__":unittest.main()
