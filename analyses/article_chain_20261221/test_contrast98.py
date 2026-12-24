"""Verify rule slots, delayed answers, strict controls and joint denominators."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from contrast98 import anchors, contrasts, paired, START, STEP
from test_matched96 import message


class Compare(unittest.TestCase):
    def test_selective_rule_slots(self):
        rows = [message([0,3,5,3])] + [message([1,4,2,1])]*476
        results = list(anchors(rows,[0,START+STEP],[0,2]))
        self.assertEqual(len(results),120)
        q,valid,calls = results[0]
        self.assertEqual(q,0)
        self.assertEqual(calls,[1,3,2,0,3,5])
        self.assertEqual(valid,[False,True,False,True,True,True])
        self.assertFalse(any(results[-1][1]))

    def test_strict_comparison(self):
        group = {0:[('a',1,False,[True]*6,[0]*6), ('b',0,True,[True]*6,[0]*6)],
                 5:[('c',1,False,[True]*6,[6,5,6,5,6,5])]}
        row = contrasts({'same':group})['q0_q5']
        self.assertEqual(row['left_candidates'],1)
        self.assertEqual(row['pairs'],1)
        results = row['outcomes']
        self.assertEqual(results['selective95']['both'],0)
        self.assertEqual(results['selective_volume']['delta_min'],1)
        self.assertEqual(results['instant']['delta'],1)
        self.assertEqual(results['volume']['both'],0)
        self.assertEqual(results['selective_constant']['delta_max'],0)

    def test_joint_counts(self):
        pairs = paired({'late/late/late/hit/wrong/unknown':3,
                        'hit/hit/hit/wrong/unknown/hit':4})
        self.assertEqual(pairs['selective_volume'],
                         dict(n=7,gained=0,lost=3,removed_wrong=4,new_wrong=3))
        self.assertEqual(pairs['selective_constant'],
                         dict(n=7,gained=4,lost=3,removed_wrong=4,new_wrong=0))
        with self.assertRaises(ValueError):
            paired({'hit/hit/hit/wrong/unknown':1})
