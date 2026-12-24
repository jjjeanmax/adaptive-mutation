"""Pairing is fixed across rules and clock cuts are strict."""
from itertools import combinations_with_replacement, permutations
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from matched96 import RULES, START, STEP, anchors, visible, extreme, compare, contrasts


def sample(uid,phase,ok=True,change=False,routine=False):
    a = phase if ok else 6
    b = phase if ok!=change else 6
    return (uid,0,routine,[True]*6,[a,b,a,b,a,b])


def message(calls):
    values = []
    for c in calls[:3]:
        values += [int(c==i)*1_000_000 for i in range(6)] if c!=6 else [-1]*6
    return [1,*calls,*values]


def event(a,b,path):
    return dict(source='http',method='GET',occurred_s=a,received_s=b,
                target='resource',path=path,status=200,bytes=10)


class Verification(unittest.TestCase):
    def test_strict_receipt_and_latest_get(self):
        raw = [event(.01,.19,'old'),event(.12,.13,'new')]
        self.assertIsNone(visible(sorted(raw,key=lambda v:v['received_s']),raw,[0,100000000])[0])
        events = [event(.12,.20,'same')]
        self.assertIsNone(visible(events,events,[0])[0])
        events = [event(.20,.22,'same')]
        self.assertEqual(visible(events,events,[0])[1],('resource','same',200))

    def test_unknown_or_ambiguous_source(self):
        old = event(.01,.02,'old')
        other = event(.01,.02,'new')
        for raw in ([],[old,other]):
            with self.assertRaises(ValueError):
                visible([old],raw,[0])

    def test_rule_schedule(self):
        log = [message([0,5,4,0]) for _ in range(477)]
        log[1] = message([1,0,2,6])
        q,valid,calls = next(anchors(log,[0,START+STEP+1],[0,2]))
        self.assertEqual(q,0)
        self.assertEqual(dict(zip(RULES,calls)),dict(instant=0,duration=5,doubled=4,
                         selective95=0,selective=0,strict=6))
        self.assertEqual(valid,[True,True,True,True,False,False])
        self.assertFalse(any(list(anchors(log,[0],[0]))[-1][1]))

    def test_strict_negatives_and_phase_pairs(self):
        a,b = sample('a',0,True,True),sample('b',0,True,False,True)
        x,y = sample('x',5),sample('y',5,False,True)
        bag = {1:{0:[b,a],5:[x,y],4:[sample('x',4)],3:[sample('z',3)]}}
        result = contrasts(bag)
        self.assertEqual(result['all'][4]['pairs'],2)
        r = result['benign_runs'][4]
        self.assertEqual(r['pairs'],1)
        self.assertEqual(r['outcomes']['duration']['delta_min'],0)
        self.assertEqual(r['outcomes']['duration']['delta_max'],1)
        self.assertEqual(result['q4_q5']['same_run_pairs'],1)
        self.assertEqual(result['q3_q5']['outcomes']['instant']['both'],1)
        self.assertEqual(result['q4_q5']['outcomes']['instant']['delta_max'],0)

    def test_common_matching_stronger_than_separate_bounds(self):
        x,y = sample('x',0),sample('y',0,False)
        z,w = sample('z',5),sample('w',5,False)
        row = compare({1:{0:[x,y],5:[z,w]}},0,5)['outcomes']['duration']
        self.assertEqual((row['both_min'],row['both_max']),(0,1))
        self.assertEqual((row['delta_min'],row['delta_max']),(0,0))

    def test_exhaustive_common_pairings(self):
        cases = [v for n in range(4) for v in combinations_with_replacement(range(4),n)]
        for a in cases:
            for b in cases:
                ca,cb = [tuple(x.count(i) for i in range(4)) for x in (a,b)]
                delta = [sum(int(bool(i&j&2))-int(bool(i&j&1)) for i,j in zip(x,y))
                         for x in permutations(a) for y in permutations(b)]
                self.assertEqual(extreme(ca,cb,1), min(delta))
                self.assertEqual(extreme(ca,cb,-1), max(delta))


if __name__=='__main__':
    unittest.main()
