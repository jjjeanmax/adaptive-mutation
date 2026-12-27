"""Checks independent of the private r08b observations."""
from itertools import product
from pathlib import Path
import json
import unittest

import ordering228 as o


class TestBounds(unittest.TestCase):
    def test_deadlines_and_mask(self):
        # Equality at either strict boundary fails. A correct but late
        # singleton is a miss, but it does not exclude the true phase.
        ts = [0,1,2,3,4,5,6]
        ctrl = [0,1,2,3,4,4,6]
        self.assertFalse(o.prior.prior.timing(ts,ctrl)[1])
        self.assertFalse(o.prior.prior.timing(ts[:-1]+[250000000],ts)[1])
        self.assertTrue(o.prior.prior.timing(ts,ts)[1])
        votes = [(1,False),(1,True),(63,True),(2,False)]
        table = o.contribution(range(4),0,[(0,1)]*4,votes)
        self.assertEqual(table[0],[4,1,1])
        self.assertTrue(o.valid_counts([20,16,1]))
        self.assertFalse(o.valid_counts([20,15,0]))
        self.assertFalse(o.valid_counts([20,16,2]))

    def test_stage_boundary(self):
        masks = [(2,True),(1,True)]
        tables = [o.contribution([0,1],k,[(1,0)]*2,masks) for k in range(3)]
        self.assertEqual([sum(v[1] for v in rows) for rows in tables],[1,0,1])
        self.assertEqual([sum(v[2] for v in rows) for rows in tables],[1,2,1])
        low,high,gains = o.constraints([0]*12,[(1,list(map(o.margins,tables)))])
        self.assertEqual(low[:4],[-4,-19,-4,-19])
        self.assertEqual(high[:4],[0,0,0,0])
        self.assertEqual(gains[0][:4],(0,0,0,0))

    def test_joint_coverage(self):
        # Separate minima can use incompatible choices.
        a = ([-1,0],[0,1],[(1,0),(0,0)])
        b = ([-1,0],[0,1],[(0,0),(1,0)])
        self.assertEqual(o.coverage({'a':a,'b':b})['minimum'],2)
        self.assertEqual(o.coverage({'a':a,'b':a})['minimum'],1)
        self.assertEqual(o.minimum_cover([],[]),0)
        self.assertIsNone(o.minimum_cover([1],[]))
        with self.assertRaises(ValueError):
            o.minimum_cover([1],[(-1,)])

    def test_dp_by_brute_force(self):
        gains = [(1,0),(0,1),(1,1),(1,1),(3,0),(0,2),(0,0)]
        for a,b in product(range(8),repeat=2):
            costs = []
            for pick in product((False,True),repeat=len(gains)):
                active = [g for g,p in zip(gains,pick,strict=True) if p]
                if sum(x for x,y in active)>=a and sum(y for x,y in active)>=b:
                    costs.append(sum(pick))
            self.assertEqual(o.minimum_cover([a,b],gains),min(costs,default=None))


class TestArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((o.HERE/'ordering228.json').read_bytes())

    def test_inputs(self):
        doc = self.doc
        self.assertIsNone(doc['corporate'])
        self.assertIsNone(doc['original_delivery'])
        self.assertEqual(doc['path'],'unique/common')
        self.assertEqual(doc['pins'],o.PINS)
        self.assertEqual(doc['script'],o.prior.a.c.digest(Path(o.__file__)))
        for name,pin in o.PINS.items():
            self.assertEqual(pin,o.prior.a.c.digest(o.HERE/name))
        self.assertEqual(doc['trace'],o.prior.LOCK)
        self.assertEqual(doc['conditional_orders'],1024)
        self.assertEqual(int(doc['clock_orders']),2**91*3**7)
        self.assertEqual(doc['groups'],98)
        self.assertEqual(doc['counters']['pairs'],524)
        self.assertEqual(doc['counters']['first'],93)

    def test_scope_and_margins(self):
        self.assertEqual(len(self.doc['stats']),8)
        for key,row in self.doc['stats'].items():
            small = key.endswith('/4096')
            self.assertEqual(row['failures'],[[[0] if small else [],1024]])
            self.assertEqual(row['all'][0],[6088,6088])
            self.assertEqual(len(row['per_phase']),6)
            self.assertEqual(len(row['clock_margins']),12)
            for i,((lo,hi),(a,b)) in enumerate(zip(row['clock_margins'],
                                                    row['returns_margins'],strict=True)):
                self.assertTrue(lo<=a<=b<=hi)
                if small and i==0:
                    self.assertLess(b,0)
                else:
                    self.assertGreaterEqual(a,0)
        self.assertEqual(self.doc['stats']['clean/0/4096']['returns_margins'][0],[-32,-13])

    def test_common_budget(self):
        for mode,expected in [('clean',13),('both_bursts',18),('both',18)]:
            short = self.doc['joint'][mode+'/4096']
            long = self.doc['joint'][mode+'/65536']
            self.assertEqual(short['passing'],0)
            self.assertIsNone(short['minimum'])
            self.assertEqual(long['passing'],1024)
            self.assertEqual(long['minimum'],expected)
            self.assertEqual(sum(n for g,n in long['gains']),98)
        gains = self.doc['joint']['both/65536']['gains']
        self.assertEqual(sum(n for g,n in gains if g[:8]!=g[8:]),1)
        # Independent arithmetic certificate without the DP. A,B,C,D
        # contribute 19 each in successive coordinates and 1 to the prior
        # coordinate for B,C,D. Extra individual gains are used as needed.
        for mode,budget in (('clean',13),('both_bursts',18)):
            doc = self.doc['joint'][mode+'/65536']
            targets = [row[-1] for row in doc['constrained'][:4]]
            denominations = {tuple(g[:4]):n for g,n in doc['gains']}
            self.assertEqual(denominations[(19,0,0,0)],22)
            self.assertEqual(denominations[(1,19,0,0)],20)
            self.assertEqual(denominations[(0,1,19,0)],9)
            self.assertEqual(denominations[(0,0,1,19)],6)
            self.assertEqual(denominations[(0,1,0,0)],12)
            self.assertEqual(denominations[(0,0,1,0)],2)
            self.assertEqual(len(denominations),8)
            costs = []
            for a,b,c,d in product(range(23),range(21),range(10),range(7)):
                if 19*a+b < targets[0]:
                    continue
                x,y,z = [max(0,m-n) for m,n in zip(targets[1:],
                            [19*b+c,19*c+d,19*d],strict=True)]
                if x<=12 and y<=2 and z<=denominations[(0,0,0,1)]:
                    costs.append(a+b+c+d+x+y+z)
            self.assertEqual(min(costs),budget)


if __name__=='__main__':
    unittest.main()
