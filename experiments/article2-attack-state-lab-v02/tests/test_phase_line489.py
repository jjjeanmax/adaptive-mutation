"""Streaming invariants, discontinuities and underlying decision set."""
import unittest
from math import log
from phase_line489 import CUT, OPS, Evidence, learn, refine


def train():
    return learn([[('G',0),('G',0)],[('O',2),('O',2)]])


class TestProfile(unittest.TestCase):
    def test_smoothing(self):
        m = train()
        self.assertAlmostEqual(m[None,'O'],log(3))
        self.assertAlmostEqual(m[None,'G'],-log(3))
        self.assertEqual(m[None,'C'],0)
        self.assertEqual(len(m),len(OPS)*(len(OPS)+1))
        with self.assertRaises(TypeError):
            m[None,'C']=1

    def test_prefix(self):
        m = train()
        v = Evidence((m,m))
        self.assertEqual(v.observe('G'),0)
        self.assertEqual(v.observe(None),0)
        v.observe('O')
        self.assertAlmostEqual(v.scores[0],-log(3))
        v.observe('O')
        self.assertGreater(v.scores[0],-log(3))

    def test_initial_gap(self):
        m = train()
        v = Evidence((m,m))
        for op in (None,None,'O'):
            self.assertEqual(v.observe(op),0)
        self.assertEqual(v.scores,(0.,0.))

    def test_disagree(self):
        v = Evidence(({(None,'C'):CUT*2},{(None,'C'):-CUT*2}))
        self.assertEqual(v.observe('C'),0)

    def test_boundary(self):
        for x in (-1,1):
            m = {(None,'O'):CUT*x}
            v = Evidence((m,m))
            self.assertEqual(v.observe('O'),x)
            self.assertEqual(v.observe(None),0)

    def test_invalid_training(self):
        for bad in ([],[[('X',0)]],[[('X',False)]],[[('G',1)],[('Z',0)]],
                    [[('G',6)],[('H',0)]]):
            with self.assertRaises(ValueError):
                learn(bad)
        with self.assertRaises(ValueError):
            Evidence((train(),))

    def test_skip(self):
        v = Evidence((train(), train()))
        with self.assertRaises(ValueError):
            v.observe('H1')
        self.assertEqual(v.scores,(0.,0.))

    def test_singleton(self):
        for q in range(6):
            for d in (-1,0,1):
                self.assertEqual(refine(1<<q,2,2,'O',d),(1<<q,)*3)

    def test_no_decision(self):
        self.assertEqual(refine(3,2,2,'D',0),(3,2,3))
        self.assertEqual(refine(3,2,2,'D',-1),(1,2,1))
        self.assertEqual(refine(3,2,1,'X',1),(2,3,2))

    def test_multiple_active(self):
        self.assertEqual(refine(11,8,8,'C',1),(8,8,11))
        self.assertEqual(refine(11,8,2,'C',1),(11,11,11))
        self.assertEqual(refine(10,8,2,'C',-1),(10,10,10))

    def test_registry(self):
        for p in (('C',200),('O',200),('G',200),('C',None),(None,None)):
            self.assertEqual(refine(3,2,2,'G',1,p),(3,2,3))
        for p in (('D',200),('C',401),('X',401)):
            self.assertEqual(refine(3,2,2,'G',1,p),(2,2,2))

    def test_containment(self):
        for base in range(1,64):
            for vote in (-1,0,1):
                for b in (1,2,4,8,16,32):
                    for op in OPS:
                        for m in refine(base,b,b,op,vote):
                            self.assertTrue(m==base or m.bit_count()==1 and m&base)

    def test_invalid(self):
        for args in ((0,1,1,'C',1),(3,64,1,'C',0),(3,1,1,'C',True),
                     (3,1,1,'Z',1),(3,1,1,'G',1,(None,200)),
                     (3,1,1,'G',1,('D',-1)),(3,1,1,'G',1,('C',))):
            with self.assertRaises(ValueError):
                refine(*args)
