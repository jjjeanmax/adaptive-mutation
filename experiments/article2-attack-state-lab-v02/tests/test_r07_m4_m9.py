import unittest
from anomaly_model import RobustAnomalyModel
from state_estimator import estimate_state
from uncertainty import assess_uncertainty
from dataset_builder import split_by_family
from evaluation import evaluate_binary_attack
class R07M4M9Tests(unittest.TestCase):
 def test_anomaly_fit_benign_only(self):
  rows=[{"x":float(i%2)} for i in range(10)]; m=RobustAnomalyModel(["x"]).fit(rows,[0]*8+[1,1])
  self.assertEqual(m.n_fit_,8); self.assertTrue(m.score_one({"x":20})["anomalous"])
 def test_state_maps_behaviour(self):
  r=estimate_state([{"behavior":"brute_force","score":.9}],.8)
  self.assertEqual(r["status"],"estimated"); self.assertEqual(r["predicted_state"],2)
 def test_uncertainty_rejects_flat_distribution(self):
  r=assess_uncertainty([1/6]*6,{"http":True})
  self.assertFalse(r["accepted"])
 def test_family_split_is_disjoint(self):
  rows=[{"family_id":f"f{i}","x":i} for i in range(20)]
  r=split_by_family(rows); self.assertTrue(r["disjoint"])
 def test_fpr_and_recall(self):
  r=evaluate_binary_attack([0,0,1,1],[.1,.8,.7,.2])
  self.assertEqual(r["fp"],1); self.assertEqual(r["fn"],1)
if __name__=="__main__": unittest.main()
