import itertools
import json
import unittest
from collections import Counter

import limits232f as m
from capture232e import Branches


class ConditionalSensitivity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(m.DEST.read_bytes())
        cls.d = cls.report['cells']

    def test_pins_and_limits(self):
        r = self.report
        self.assertEqual((r['observed_owner_at_use'],r['corporate'],r['timely']),(False,None,None))
        self.assertEqual(r['scores'],m.a.c.digest(m.s.DEST))
        self.assertEqual(r['seal'],m.s.LOCK)
        self.assertEqual(r['script'],m.a.c.digest(m.HERE/'limits232f.py'))
        self.assertEqual(r['plan'],m.a.c.digest(m.HERE/'PLAN232F.md'))
        self.assertEqual(len(self.d),90)

    def test_distinct_harms(self):
        self.assertEqual(m.effect(Branches(63,1,3),0,0),
                         dict(known=1, swap_loss=1, swap_exclusion=0, union_loss=1, all_loss=1))
        self.assertEqual(m.effect(Branches(63,1,3),1,1),
                         dict(known=1, swap_loss=0, swap_exclusion=1, union_loss=0, all_loss=0))
        self.assertEqual(m.effect(Branches(63,1,1),0,0)['union_loss'],0)

    def test_missing_witness_does_not_prove_attainment(self):
        lim = dict(robust=True,min_n=[20],max_n=[20],min_correct=[20,16],min_retained=[20,17,1])
        v = m.bound(lim,Counter(all_loss=16))
        self.assertEqual(v['swap_lower'],1)
        self.assertIsNone(v['swap_exact'])
        self.assertIsNone(v['exact']['union_loss'])
        self.assertEqual(v['exact']['all_loss'],1)

    def test_exhaustive_small_array(self):
        for alt in ((1,1,1,1,1),(3,3,3,3,3),(2,1,1,1,1)):
            rows = [Branches(63,1,x) for x in alt]
            lim = dict(robust=True,min_n=[5],max_n=[5],min_correct=[5,5],min_retained=[5,5,0])
            cnt = sum((Counter(m.effect(r,0,0)) for r in rows),Counter())
            out = m.bound(lim,cnt)
            for choice,field in ((1,'swap'),(None,'union_loss')):
                found = []
                for flags in itertools.product((0,1),repeat=5):
                    masks = [r.choose(choice if bit else 0) for r,bit in zip(rows,flags)]
                    if masks.count(1)<4 or any(not v&1 for v in masks):
                        found.append(sum(flags))
                self.assertEqual(out['swap_exact'] if field=='swap' else out['exact'][field],
                                 min(found,default=None))

    def test_all_extrema_attained_and_minimal(self):
        for v in self.d.values():
            n,c,e = v['n'],v['min_correct'],v['max_excluded']
            self.assertEqual(v['lower'],v['exact'])
            self.assertEqual(v['swap_exact'],v['swap_lower'])
            for k,x in v['exact'].items():
                self.assertGreaterEqual(v['known'][k],x)
                if k=='swap_exclusion':
                    self.assertLessEqual(20*(e+x-1),n)
                    self.assertGreater(20*(e+x),n)
                else:
                    self.assertGreaterEqual(5*(c-x+1),4*n)
                    self.assertLess(5*(c-x),4*n)

    def test_worst_phases(self):
        for mode,swap,union in [('clean',8,29),('single',8,29),('bursts',8,29),
                                ('both_single',7,26),('both_bursts',1,14)]:
            group = [v for k,v in self.d.items() if k.split('/')[1]==mode]
            self.assertEqual(len(group),18)
            self.assertEqual(min(v['swap_exact'] for v in group),swap)
            self.assertEqual(min(v['exact']['union_loss'] for v in group),union)
            self.assertEqual(min(v['exact']['all_loss'] for v in group),union)
        v = self.d['r04/both_bursts/q5']
        self.assertEqual((v['n'],v['min_correct'],v['max_excluded']),(237,203,11))
        self.assertEqual(v['known']['swap_exclusion'],198)
        self.assertEqual(v['known']['union_loss'],199)
