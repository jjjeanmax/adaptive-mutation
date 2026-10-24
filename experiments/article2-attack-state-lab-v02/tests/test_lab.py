import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab import SCENARIOS, FEATURES, aggregate, smoke_baseline

class TestArticle2Lab(unittest.TestCase):
    def test_scopes_and_labels(self):
        self.assertEqual(set(SCENARIOS), {"S0","S1","S2","S3","S4","S5"})
        self.assertEqual(SCENARIOS["S5"][-2], "q5")
        for bad in ("actor","run_id","q_true","scenario","phase_index","mutation_active","mode"):
            self.assertNotIn(bad, FEATURES)

    def test_stage_boundary_excluded(self):
        truth=[{"run_id":"x","scenario":"S2","mode":"static","q_true":"q0","start_ts":1.0,"end_ts":1.5},
               {"run_id":"x","scenario":"S2","mode":"static","q_true":"q1","start_ts":1.5,"end_ts":2.0}]
        ev=[{"run_id":"x","ts":1.10,"path":"/resource","status":200,"method":"GET","latency_ms":1.5},
            {"run_id":"x","ts":1.65,"path":"/lab/probe/a","status":404,"method":"GET","latency_ms":1.5}]
        rows=aggregate(ev,truth,[],.2)
        self.assertEqual(4,len(rows))
        self.assertEqual(["q0","q0","q1","q1"],[r["q_true"] for r in rows])
        self.assertEqual("q1",smoke_baseline(rows[2]))

    def test_mutation_context_observed_separately(self):
        tr=[{"run_id":"r","scenario":"S3","mode":"mutated","q_true":"q3","start_ts":1.0,"end_ts":1.5}]
        ev=[{"run_id":"r","ts":1.10,"path":"/resource","status":409,"method":"GET","latency_ms":1}]
        muts=[{"run_id":"r","ts":0.95,"from":"A","to":"B"}]
        rows=aggregate(ev,tr,muts,.2)
        self.assertTrue(rows[0]["mutation_active"])
        self.assertEqual(1,rows[0]["n_old_target"])

if __name__ == "__main__": unittest.main()
