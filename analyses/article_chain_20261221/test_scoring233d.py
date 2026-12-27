import itertools
import json
import unittest
from collections import Counter

import score233d as s


class ConditionalBounds(unittest.TestCase):
    def test_artifacts_and_denominators(self):
        data = json.loads(s.DEST.read_bytes())
        self.assertEqual(data['prior'],s.prior.LOCK)
        self.assertEqual(data['plan'],s.a.c.digest(s.HERE/'PLAN233D.md'))
        self.assertEqual(data['script'],s.a.c.digest(s.HERE/'score233d.py'))
        self.assertEqual(data['model'],s.a.c.digest(s.a.LAB/'phase_request_independent_choice.py'))
        self.assertFalse(data['observed_confirmation'])
        self.assertIsNone(data['timely'])
        self.assertIsNone(data['corporate'])
        for mode,expected in [('clean',(2426,1480,2417,10,4)),
                              ('both_bursts',(2410,1584,2402,9,3))]:
            rows = data['stats'][mode]['phases']
            self.assertEqual([r['n'] for r in rows],[4337,760,405,352,157,77])
            result = s.totals(rows)
            self.assertEqual(result,data['stats'][mode]['total'])
            self.assertEqual(tuple(result[k] for k in ('ask','best','arbitrary_minimum',
                                                       'first_missing','first_wrong_exclusion')),expected)

    def test_order_and_no_new_exclusion_from_missing(self):
        for x,y in itertools.product(range(1,64),range(64)):
            ask,union,correct,error = s.compare(x,y)
            self.assertEqual(union,x|y)
            self.assertEqual(correct & union,correct)
            self.assertEqual(error & union,error)
            if y:
                self.assertEqual((ask,union,error,correct),s.compare(y,x))

    def test_exact_bounds_by_subset_enumeration(self):
        # Original mask, alternative mask. Only bit 0 is true.
        cases = [(1,0),(1,2),(1,3),(3,2),(2,1),(3,5),(2,4)]
        for n in range(1,6):
            for pairset in itertools.combinations_with_replacement(cases,n):
                row = Counter()
                for x,y in pairset:
                    row.update(s.count(x,y,1))
                options = [s.compare(x,y) for x,y in pairset]
                k = sum(a for a,_,_,_ in options)
                target = (4*n+4)//5
                good = []
                failed = []
                failed_c = []
                failed_e = []
                missed = []
                for flags in itertools.product((0,1),repeat=k):
                    num = sum(flags)
                    f = iter(flags)
                    selected = [next(f) if a else 0 for a,_,_,_ in options]
                    branch = [t if v else u for v,(_,u,t,_) in zip(selected,options)]
                    correct = sum(m==1 for m in branch)
                    exclusions = sum(m&1==0 for m in branch)
                    (good if correct>=target and exclusions<=n//20 else failed).append(num)
                    if correct<target:
                        missed.append(k-num)
                    wrong = [w if v else t for v,(_,_,t,w) in zip(selected,options)]
                    if sum(m==1 for m in wrong)<target:
                        failed_c.append(num)
                    if sum(m&1==0 for m in wrong)>n//20:
                        failed_e.append(num)
                res = s.limits(row)
                self.assertEqual(res['best'],min(good,default=None))
                self.assertEqual(res['arbitrary_minimum'],None if k in failed else max(failed,default=-1)+1)
                self.assertEqual(res['first_missing'],min(missed,default=None))
                self.assertEqual(res['first_wrong_correct'],min(failed_c,default=None))
                self.assertEqual(res['first_wrong_exclusion'],min(failed_e,default=None))

    def test_global_worst_case_can_concentrate_all_misses_in_one_phase(self):
        small = Counter({k:v*5 for k,v in s.count(1,2,1).items()})
        large = Counter({k:v*20 for k,v in s.count(1,2,1).items()})
        self.assertEqual(s.totals([large,small]),dict(ask=25,best=20,arbitrary_minimum=24,
                          first_missing=2,first_wrong_correct=2,first_wrong_exclusion=1))
        self.assertEqual(s.limits(large)['first_wrong_exclusion'],2)
        self.assertEqual(s.totals([s.count(1,0,1)])['arbitrary_minimum'],0)
        self.assertIsNone(s.totals([s.count(2,0,1)])['best'])
