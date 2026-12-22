from fractions import Fraction
import json
from pathlib import Path
import unittest

from audit import exact_power


class Check(unittest.TestCase):
    def test_exact_low_n(self):
        # Even every pair favouring the new treatment is insufficient for five.
        self.assertEqual(exact_power(5,1,0),0)
        self.assertEqual(exact_power(6,1,0),1)
        self.assertEqual(exact_power(6,'0.5','0.5'),Fraction(1,64))
        self.assertEqual(exact_power(6,0,0),0)

    def test_power_includes_ties(self):
        self.assertEqual(exact_power(6,'0.2','0.1'),Fraction(1,5)**6)
        self.assertEqual(exact_power(6,0,1),0)
        with self.assertRaises(ValueError):
            exact_power(60,'0.9','0.2')

    def test_curve_matches_every_grid_cut(self):
        arms = json.loads(Path(__file__).with_name('result.json').read_bytes())['arms']
        for arm in arms.values():
            jumps = arm['jumps_time_s_static_phase']
            self.assertEqual(jumps[-1][1:],[174,174])
            times = [Fraction(t) for t,_,_ in jumps]
            self.assertEqual(times,sorted(set(times)))
            for j,p in enumerate(('P0','PI_phase'),1):
                grid = arm['reached_at_tenths_from_zero'][p]
                for i,n in enumerate(grid):
                    exact = max([r[j] for t,r in zip(times,jumps) if t <= Fraction(i,10)],default=0)
                    self.assertEqual(n,exact)
            self.assertTrue(all(Fraction(v['minimum_slack_s'])>0 for v in arm['by_policy'].values()))

    def test_comparison_preserves_unresolved(self):
        data = json.loads(Path(__file__).with_name('result.json').read_bytes())['arms']
        for s in ('main_eps0','eps0.10','eps0.25'):
            arm = data[s]['post_hoc']
            self.assertEqual(arm['counts']['paired_proxy']+arm['counts']['unknown_either'],174)
            for tally in arm['stored'].values():
                self.assertEqual(sum(tally.get(v,0) for v in ('True','False','None')),174)
