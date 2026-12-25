from fractions import Fraction
from itertools import product
from math import comb
import unittest

import order_bounds147 as s


class OrderBounds(unittest.TestCase):
    def test_one_shared_cut(self):
        # The first request wants the current phase and the next wants
        # the previous phase. No single placement can satisfy both.
        rows = [(0,1,2),(0,1,1)]
        choices = list(s.options(rows,2,None))
        self.assertEqual(choices,[((2,1,1),1),((2,0,2),0),((2,1,1),0)])
        self.assertEqual(s.attainable([],[(rows,2)],None),{(2,0,2):0,(2,1,1):0})
        with self.assertRaises(ValueError):
            list(s.options(rows,1,None))
        with self.assertRaises(ValueError):
            list(s.options([(0,1,2),(1,2,1)],2,None))

    def test_prior_return_same_stamp(self):
        rows = [(0,1,2)]
        self.assertEqual(list(s.options(rows,1,None)),[((1,1,0),1),((1,0,1),0)])
        self.assertEqual(list(s.options(rows,2,None)),[((1,1,0),0),((1,0,1),0)])

    def test_joint_numerators(self):
        # Separately taking max correct and min exclusions would give a false pass.
        values = {(20,16,2):0,(20,15,1):0,(20,16,1):2}
        r = s.bounds(values)
        self.assertFalse(r['returns']['some_pass'])
        self.assertTrue(r['clock']['some_pass'])
        self.assertTrue(s.passed((20,16,1)))
        self.assertEqual(r['failure']['cost'],0)

    def test_exact_costs_with_missing_results(self):
        fixed = [(q,1<<q) for q in range(6)]
        for a,b in product((1,2,63),repeat=2):
            groups = [([(0,1,a)],1), ([(1,0,a),(1,0,b)],2), ([(0,1,b)],2)]
            tables = {q:s.attainable(fixed,groups,q) for q in s.Q}
            self.assertEqual(s.enumerate_orders(fixed,groups,s.Q,False,tables)['patterns'],12)
            self.assertEqual(s.enumerate_orders(fixed,groups,s.Q,True,tables)['patterns'],4)

    def test_pins_and_archive(self):
        data = s.read('order_bounds147')
        self.assertEqual(s.digest(s.HERE/'times143c.json'),data['trace'])
        self.assertEqual(s.digest(s.HERE/'reference_order146.json'),data['reference'])
        for name,value in data['pins'].items():
            f = s.p.m.PUBLIC if name==s.p.m.PUBLIC.name else s.HERE/name
            self.assertEqual(s.digest(f),value)
        a = data['counts']
        self.assertEqual((a['changes'],a['groups'],a['return_only']),(108,98,10))
        self.assertEqual((a['fixed'],a['tied'],a['slack']),(5983,105,400))
        self.assertEqual(int(a['clock_patterns']),2**91*3**7)
        self.assertEqual(a['return_patterns'],1024)
        self.assertEqual((a['nested'],a['earlier_nested'],a['same_clock_rotation']),(9,1,20))
        clean = data['cases']['clean']
        self.assertEqual(clean['audit']['slack_right'],380)
        table = clean['bounds']
        self.assertEqual(table['all']['clock']['right'],[5785,5863])
        self.assertEqual(table['all']['clock']['excluded'],[10,88])
        self.assertEqual(table['all']['returns']['right'],[5859,5863])
        self.assertEqual(table['all']['returns']['excluded'],[10,14])
        self.assertEqual([x and x['cost'] for x in
                          (table[f'q{q}']['failure'] for q in s.Q)],[None,None,19,19,9,4])
        self.assertEqual(table['q5']['failure']['example'],[78,62,4])
        self.assertEqual(table['q5']['clock']['right_rate'],['59/77','31/37'])

    def test_full_enumeration_checks(self):
        cases = s.read('order_bounds147')['cases']
        for mode,item in cases.items():
            verified = item['checks']['returns']
            self.assertEqual(verified['patterns'],1024)
            self.assertEqual(verified['fail'],0 if mode=='clean' else 1024)
            for cell in item['bounds'].values():
                for field in ('n','right','excluded','right_rate','excluded_rate'):
                    lo,hi = map(Fraction,cell['clock'][field])
                    a,b = map(Fraction,cell['returns'][field])
                    self.assertTrue(lo<=a<=b<=hi)
        self.assertFalse(cases['single']['bounds']['q3']['clock']['some_pass'])
        self.assertFalse(cases['bursts']['bounds']['q4']['clock']['some_pass'])
        for q,n,threshold,fail in ((4,17,9,1093),(5,9,4,196)):
            out = cases['clean']['checks'][f'clock_q{q}']
            self.assertEqual((out['patterns'],out['fail']),(2**n,fail))
            for k in range(n+1):
                total,bad = out['by_cost'][str(k)]
                self.assertEqual(total,comb(n,k))
                self.assertEqual(bad>0,k>=threshold)


if __name__=='__main__':
    unittest.main()
