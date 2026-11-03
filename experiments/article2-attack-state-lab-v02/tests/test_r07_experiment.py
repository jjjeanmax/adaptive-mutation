import json,tempfile,unittest
from pathlib import Path
from r07_experiment import load_jsonl,vectorize,FEATURES
class R07ExperimentTests(unittest.TestCase):
 def test_vector_has_declared_features(self):
  events=[{"source":"http","occurred_s":0.1,"received_s":0.1,"route":"/x","method":"GET","status":200,"operation":"read","result":"success","target":"api","object_id":"1","subject_id":"u","session_id":"s"}]
  row=vectorize({"events":events})
  self.assertEqual(set(row),set(FEATURES))
 def test_dataset_requires_labels_and_family(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"x.jsonl"; p.write_text(json.dumps({"family_id":"f","events":[]})+"\n")
   with self.assertRaises(ValueError): load_jsonl(p)
if __name__=="__main__": unittest.main()
