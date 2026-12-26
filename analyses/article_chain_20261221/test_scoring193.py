"""Boundary and counterexample tests for the two local studies."""
import unittest
from itertools import product
from copy import deepcopy

import score193 as s
import score193b as b
from shortcut193 import projection
from verify193 import checksum_map


class Checks(unittest.TestCase):
    def setUp(self):
        self.control = [0,5,8,None,None,None,1505,3505]
        self.arm = [0,1000,1130,1150,1230,1900,2600,5100]

    def test_strict_next_and_control_ties(self):
        self.assertTrue(b.in_time(self.control,self.arm,next_page=True))
        self.assertFalse(b.in_time(self.control,self.arm,next_page=True,preparation=True))
        self.arm[5]=2500
        self.assertFalse(b.in_time(self.control,self.arm,next_page=True))
        self.assertTrue(b.in_time(self.control,self.arm))
        self.arm[5]=4500
        self.assertFalse(b.in_time(self.control,self.arm))

    def test_uncertainty(self):
        self.arm[5]=2100
        self.assertFalse(b.in_time(self.control,self.arm,next_page=True,margin=100))
        self.arm[5]-=1
        self.assertTrue(b.in_time(self.control,self.arm,next_page=True,margin=100))

    def test_close_lag(self):
        r = [1,100,150,180,3,200,0]
        a = [155,160,165,2,190,True,[]]
        timing,_ = s.timing(r,a)
        self.assertTrue(timing['after_finish_before_close'])
        self.assertFalse(timing['timely'])
        a[4]=180
        self.assertFalse(s.timing(r,a)[0]['timely'])
        a[4]=179
        self.assertTrue(s.timing(r,a)[0]['timely'])
        a[5]=False
        with self.assertRaises(ValueError):
            s.timing(r,a)

    def test_ambiguity_and_exclusion(self):
        for q,mask,ok in product((0,3,5),range(1,64),(False,True)):
            row = s.decision(q,mask,ok)
            self.assertEqual(row['correct']+row['uncertain']+row['excluded'],1)
            self.assertEqual(row['excluded'],int(q not in
                {i for i in range(6) if mask & (1<<i)}))
            self.assertEqual(row['timely_correct'],int(ok and mask==1<<q))

    def test_degenerate_context(self):
        cells = projection([(1,3),(1,5),(2,0),(2,0)])
        self.assertEqual(cells,dict(n=4,cells=2,mixed=1,smallest_nonzero=1,best_single=3))

    def test_checksum(self):
        for n in (1,128):
            for x,y in product(range(2),repeat=2):
                v = sum((i+1)*(d+1)*(10000*(7*(4*i+1+(d^x))+13)+4*i+3+(d^y))
                        for i in range(n) for d in range(2))
                self.assertEqual(checksum_map(n)[v],(x,y))

    def test_reject_modified_call(self):
        jobs,calls = b.load()
        key = next(iter(calls))
        b.verify(jobs[key],calls[key])
        for column,val in [(11,1),(9,[2,3]),(10,[12,13]),(5,0)]:
            arm = deepcopy(calls[key])
            arm[2][column]=val
            with self.assertRaises(ValueError):
                b.verify(jobs[key],arm)
