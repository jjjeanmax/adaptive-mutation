"""Passive event-filter invariants, independent of study data."""
import unittest
from itertools import product
from math import fsum

from phase_request_sequence_filter import (ALL, COUNT, DEPTH, GAP, LETTERS, START, STATES,
                                           Estimator, Filter, previous)
from phase_request_two_lines import Track


COUNTS = [[6, 0, 0, 2, 0, 1, 120], [6, 3, 0, 2, 0, 2, 110],
          [0, 0, 0, 2, 0, 1, 120], [3, 3, 0, 2, 0, 1, 120],
          [0, 1, 0, 2, 1, 1, 5], [1, 2, 1, 3, 0, 2, 6]]


def base():
    return dict(phase=[[-1,900000,100000,0,0,0,0]],owner=[[-1,500000,500000]],
                threshold=50,cuts=[81]*6,lookup=[ALL]*COUNT)


class Forward(unittest.TestCase):
    def setUp(self):
        self.model = Filter(COUNTS)

    def test_normalization(self):
        for i in range(7):
            self.assertAlmostEqual(fsum(sum(self.model.emission(z)[i]) for z in LETTERS),1)
            for verb,changed in product(range(2),repeat=2):
                block = self.model.emission((verb,0,changed,0))[i]
                for j in STATES:
                    expected = fsum(self.model.emission(x)[i][j] for x in LETTERS
                                    if x[0]==verb and x[2]==changed)
                    self.assertAlmostEqual(block[j],expected)
                    self.assertGreater(block[j],0)

    def test_smoothing(self):
        v = (0,2,0,1)
        expected = (120+0.5*241/(240+len(LETTERS)))/(230+3)
        self.assertAlmostEqual(self.model.emission(v)[START][0],expected)
        self.assertAlmostEqual(self.model.emission(v)[5][5],1/(6*len(LETTERS)))

    def test_explicit_sum_over_paths(self):
        x,y,z = ((0,2,0,1),(0,0,1,2),(1,3,0,0))
        left,middle,right = map(self.model.emission,(x,y,z))
        paths = [[left[START][i]*middle[i][j]*right[j][k]
                  for i,j in product(STATES,repeat=2)] for k in STATES]
        total = fsum(map(fsum,paths))
        likelihood = fsum(left[START][i]*middle[i][j] for i,j in product(STATES,repeat=2))
        posterior,evidence = self.model.forward((x,y,z))
        self.assertAlmostEqual(evidence,total/likelihood)
        for value,path in zip(posterior,paths,strict=True):
            self.assertAlmostEqual(value,fsum(path)/total)

    def test_same_operation_earlier_status(self):
        def step(code, use=True):
            return self.model.begin(((0,code,2),),'GET',0,2,results=use)
        self.assertGreater(step(1)[0][0],step(2)[0][0])
        self.assertEqual(step(1,False),step(2,False))
        self.assertEqual(step(1,False),step(0))

    def test_invalid_training(self):
        for invalid in ([],COUNTS*2,[[6,0,0,0,0,1,2]],[[6,3,0,2,0,1,False]],
                        [[6,1,0,1,1,1,0]],[[6,1,0,1,1,1,-1]]):
            with self.assertRaises(ValueError):
                Filter(invalid)

    def test_time_and_retention(self):
        record = Track(((1,1,3),)*(DEPTH+1),100,0)
        self.assertEqual(previous(record,100+GAP),record.history[-DEPTH:])
        self.assertEqual(previous(record,101+GAP),())
        self.assertIsNone(previous(record._replace(pending=1),101))
        with self.assertRaises(ValueError):
            previous(record,100)
        with self.assertRaises(ValueError):
            self.model.begin(record.history,'GET',0,2)

    def test_missing_and_permutations(self):
        model = Estimator(COUNTS,base())
        def ask(options,op=2,site=0):
            return model.issue(options,'GET',site,op)
        x,y = ((0,1,2),), ((0,2,2),)
        for choices in (set(),{(None,None)},{()}, {(x,y),(None,None)}):
            self.assertEqual(set(ask(choices)),{ALL})
        self.assertEqual(set(ask({((),)},0)),{ALL})
        self.assertEqual(ask({(x,y)}),ask({(y,x)}))
        self.assertEqual(ask({(x,None)}),ask({(x,)}))
        self.assertEqual(ask({(x,)}),ask({(((0,1,100*COUNT+2),),)},site=100))
        against = ask({(y,),(x,)})
        self.assertEqual(against[2],1|8)
        self.assertEqual(against[3],1|8)
