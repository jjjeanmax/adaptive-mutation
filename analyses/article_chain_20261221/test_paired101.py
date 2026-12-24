"""Synthetic timing and selection checks, independent of the r05/r06 archives."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import paired101 as p


def row(q, onset=6, confidence=0):
    log = [0]*23
    log[3:5] = q,onset
    log[21] = confidence
    return log


class Selection(unittest.TestCase):
    def test_return_immediate_or_wait(self):
        prefix = [row(3)]*4 + [row(3,3)]
        for rule in ('read','combo','strict'):
            self.assertEqual(p.choose(prefix,4,rule),(4,3))
            for start in (3,6):
                seq = [row(start),row(3,4),row(0,0)]
                self.assertEqual(p.choose(seq,0,rule),(1,3))
        for rule in ('agree','stable4'):
            self.assertEqual(p.choose(prefix,4,rule),(4,6))

    def test_conflict_and_early_decision(self):
        for rule in p.RULES[1:]:
            self.assertEqual(p.choose([row(4,4),row(3,3)],0,rule),(0,4))
            self.assertEqual(p.choose([row(2,2),row(3,3)],0,rule),(0,2))
            self.assertEqual(p.choose([row(4),row(3,3)],0,rule),(1,6))
            self.assertEqual(p.choose([row(6),row(4,4)],0,rule),(1,4))

    def test_last_probability_and_confirmation_only(self):
        for middle,last,prob,normal,strict in [
                (6,6,949999,6,6),(6,6,950000,4,4),(4,6,1,4,6),(6,4,1,4,4)]:
            log = [row(4)]*4 + [row(4,4,1_000_000),row(4,middle,1_000_000),row(4,last,prob)]
            self.assertEqual(p.choose(log,4,'agree'),(6,4))
            self.assertEqual(p.choose(log,4,'read'),(6,4))
            for rule in ('stable4','combo'):
                self.assertEqual(p.choose(log,4,rule),(6,normal))
            self.assertEqual(p.choose(log,4,'strict'),(6,strict))

    def test_suffix_truncation(self):
        for seq in product(range(7),repeat=3):
            for b in (3,4,6):
                log = [row(4)]*4 + [row(x,b) for x in seq]
                for rule in p.RULES:
                    k,q = p.choose(log,4,rule)
                    self.assertIn(k,(4,5,6))
                    self.assertIn(q,(6,log[k][3]))
                    self.assertEqual(p.choose(log[:k+1],4,rule),(k,q))

    def test_invalid_index_or_rule(self):
        for i,name in [(-1,'combo'),(1,'read'),(0,'wrong')]:
            with self.assertRaises(ValueError):
                p.choose([row(4)],i,name)


class Timing(unittest.TestCase):
    def test_transition_deadline_and_origin(self):
        # A cut coinciding with the transition cannot count on either side.
        t = p.START
        ts = [0,2*t]
        due = ts[1]+p.stats.DUE
        steps = {m:[(t,t+1,3),(2*t,2*t+1,4),(3*t,due+int(m=='strict'),4)] for m in p.RULES}
        out = {m:{k:Counter() for k in p.GROUPS} for m in p.RULES}
        p.transition_counts(out,steps,ts,[3,4])
        self.assertEqual(out['agree']['q34']['paired'],1)
        self.assertEqual(out['strict']['q34']['lost_hit'],1)
        self.assertEqual(out['strict']['q34']['no_opportunity'],1)

    def test_common_horizon(self):
        for g in p.GRIDS:
            times = [p.START+p.STEP*i for i in range(g,477,4)]
            self.assertEqual(len(times),119 if g else 120)
            self.assertLessEqual(times[p.COMMON-1]+p.stats.DUE,p.HORIZON)


class ArchiveConsistency(unittest.TestCase):
    def test_denominators_and_previous_series(self):
        stored = json.loads((p.HERE/'paired101_result.json').read_bytes())
        self.assertEqual(stored['offsets_ms'],[0,50,100,150])
        self.assertEqual(stored['common_requests'],p.COMMON)
        old = json.loads((p.HERE/'summary100_result.json').read_bytes())['paired']
        self.assertEqual(set(stored['methods']),set(p.RULES))
        for m,v in stored['methods'].items():
            self.assertEqual(v['r05']['n'],25920)
            for g,row in enumerate(v['counts']['grids']):
                self.assertEqual(row['n'],1296*(119 if g else 120))
                equal = v['common']['grids'][g]
                self.assertEqual(equal['use_n'],equal['n'])
                self.assertEqual(equal['n'],1296*p.COMMON)
                self.assertEqual(v['changes'][g]['all']['n'],15564)
                if m in ('control','agree'):
                    self.assertTrue(all(old[m]['windows'][g][k]==n for k,n in row.items()))
            if m in ('control','agree'):
                self.assertEqual(v['matched'],old[m]['matched'])
                for group,row in v['changes'][0].items():
                    self.assertTrue(all(old[m]['changes'][group][k]==n for k,n in row.items()))


if __name__ == '__main__':
    unittest.main()
