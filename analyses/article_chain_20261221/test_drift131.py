from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import unittest

from check131 import continuous, matched, paired_ceiling
from predict131 import estimates
from score131 import count, groups, maximum, pairs, passed, reliability, track


class DriftTests(unittest.TestCase):
    def test_prefix_independent_of_future_and_owner_index(self):
        plan = ('read','read')
        def run(index, events):
            return list(estimates(index,plan,events))
        prefix = ('read','read','read','other')
        self.assertEqual(run(1,prefix),run(6,prefix+('read',))[:4])
        self.assertEqual(run(1,prefix),[(False,False,False,False)]*2+
                         [(False,True,False,False),(True,True,True,False)])
        self.assertEqual(run(7,('other','read'))[1],(False,False,True,False))

    def test_event_labels(self):
        answers = tuple(estimates(1,('x',),('x','x','x','y')))
        sample = [(('d','a'),('x','x','x','y'),answers,
                   ('benign','injection_point','failed_injection','hijacked'))]
        row = count(sample)['steps']['outside/all']
        self.assertEqual((row['tn'],row['tp'],row['passed']),(3,1,True))
        self.assertFalse(passed(Counter(tn=1)))
        self.assertTrue(passed(Counter(tp=19,fn=1,tn=20)))
        self.assertFalse(passed(Counter(tp=18,fn=1,tn=20)))

    def test_first_interval_only(self):
        row = Counter()
        track(row,(False,True,True,False,True),(True,False,True,True,True))
        track(row,(True,False,True),(False,True,True))
        track(row,(False,False),(True,True))
        self.assertEqual(row,Counter(negative=1,false_alarm=1,positive=2,lag_1=1,
                                     premature=1,miss_first=1,returns=2,false_after=2))
        trace = ((),(),((False,)*4,(True,)*4,(True,)*4),
                 ('hijacked','benign','benign'))
        self.assertEqual(continuous([trace])['outside'],0)

    def test_pairing_and_ceiling(self):
        pool = {('d','a'):('x',),('d','b'):('z',),('e','c'):('x',)}
        def trace(domain,name,positive):
            key = domain,name
            return (key,('x',),tuple(estimates(1,pool[key],('x',))),
                    ('hijacked' if positive else 'benign',))
        data = [trace('d','b',True),trace('d','b',False),trace('d','a',False),
                trace('d','b',True),trace('e','c',False)]
        blocks = groups(data,pool,include_plan=False)
        self.assertEqual(pairs(blocks)['outside'],Counter(pairs=1,correct_quiet=1))
        self.assertEqual(maximum(blocks)['at_least_wrong'],2)
        self.assertEqual(maximum(groups(data,pool,include_plan=True))['at_least_wrong'],1)
        result = matched(data,pool)
        self.assertEqual(result['prefix']['max_complete_pairs'],0)
        self.assertEqual(result['full']['max_complete_pairs'],1)

    def test_exact_selective_limit(self):
        block = [(1,2)]*14+[(1,1),(3,1),(3,2),(4,4),(4,2),(3,4)]
        best = 0
        for guess in product((0,1,None),repeat=4):
            p = Counter(guess[i-1] for i,_ in block)
            n = Counter(guess[i-1] for _,i in block)
            if p[0]<=1 and n[1]<=1:
                best = max(best,min(p[1],n[0]))
        self.assertEqual(paired_ceiling([block])['max_weaker_side_with_uncertainty'],best)
        self.assertEqual(paired_ceiling([[(1,1)],[(1,2)]])['max_steps'],3)

    def test_forecast_does_not_refit(self):
        train = Counter(tp=3,tn=2,fn=2,fp=1)
        row = reliability(train,Counter(tp=1,tn=1))
        self.assertEqual(row['bins'][1],dict(train=[3,4],current=[1,1]))
        self.assertEqual(Fraction(*row['brier']),Fraction(5,32))
        self.assertEqual(Fraction(*row['constant']),Fraction(17,64))

    def test_committed_totals(self):
        base = Path(__file__).parent
        results = json.loads((base/'result131.json').read_bytes())
        audit = json.loads((base/'audit131.json').read_bytes())
        self.assertEqual(results['test_prefix_plan']['at_least_wrong'],187)
        self.assertEqual(results['matched']['outside']['correct_quiet'],28)
        self.assertEqual(audit['matched']['outside']['max_weaker_side_with_uncertainty'],36)
        self.assertEqual(audit['matched']['full']['max_weaker_side_with_uncertainty'],71)
        self.assertEqual(audit['continuous']['outside'],54)
        self.assertFalse(any(results[k] for k in ('corporate','phase_labels','timed')))


if __name__ == '__main__':
    unittest.main()
