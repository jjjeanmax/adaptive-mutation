import unittest
from itertools import product
from phase_coherent483b import (features,precompute,retrieve,score,phase,
                                REVIEW,ROUTINE,UNKNOWN)


class CoherentTests(unittest.TestCase):
    def test_all_substitutions_by_independent_evaluator(self):
        for (row,marks),got in precompute().items():
            self.assertEqual(got,features(row,marks))
            if len({row[i] for i,m in enumerate(marks) if m})>1:
                self.assertEqual(got,(None,)*3)
                continue
            def eval_at(index):
                a,b,c,d = [int(x) if not m else index for x,m in zip(row,marks)]
                return max(a*b,c*d)
            self.assertEqual(got[2],eval_at(0)!=eval_at(1))

    def test_redundant_support(self):
        self.assertEqual(features((1,1,1,1),(1,0,1,0)),(True,False,True))

    def test_single_flip_unreachable(self):
        self.assertEqual(features((0,0,0,0),(1,1,0,0)),(True,False,True))

    def test_redundant_with_independent_copy(self):
        self.assertEqual(features((1,1,1,1),(1,1,0,0)),(True,False,False))

    def test_missing_and_contradiction(self):
        for marks in (None,(1,1,1,1)):
            self.assertEqual(features((1,0,1,0),marks),(None,)*3)
        self.assertEqual(phase(None),UNKNOWN)
        for x,y in product((False,True),repeat=2):
            self.assertEqual(score((None,None,x),'guard',phase(y)),phase(x)|phase(y))

    def test_envelope(self):
        k = (1,3,7)
        a,b = (1,0,1,0),(0,1,0,0)
        self.assertEqual(retrieve([],k),(None,0))
        self.assertEqual(retrieve([((0,3,7),a),((1,2,7),a),((1,3,6),a),(k,b)],k),(b,3))
        self.assertEqual(retrieve([(k,a),(k,b)],k),(None,0))
        self.assertEqual(retrieve([(k,a),(k,a)],k),(a,0))
        self.assertEqual(retrieve([((True,3,7),a)],k),(None,1))

    def test_errors(self):
        with self.assertRaises(ValueError):
            features((1,0,0,2),None)
        with self.assertRaises(ValueError):
            features((1,0,0,0),(True,0,0,0))
        with self.assertRaises(ValueError):
            retrieve([],(0,-1,0))
        with self.assertRaises(ValueError):
            phase(1)

    def test_phase_not_supplied(self):
        seen = features((0,1,0,0),(1,0,0,0))
        for prior in (ROUTINE,REVIEW):
            self.assertEqual(score(seen,'joint',prior),REVIEW)
            self.assertEqual(score(seen,'prefix',prior),prior)
        with self.assertRaises(TypeError):
            features((1,1,1,1),(0,0,0,0),3)
