from itertools import product
import unittest

from phase_substitute471b import SOURCES, available, estimate, reachable


class Substitute(unittest.TestCase):
    def test_all_partial_views(self):
        for state in product((False, True, None), repeat=3):
            values = {a or (b and c) for a,b,c in product((False,True), repeat=3)
                      if all(x is None or x == y for x,y in zip(state,(a,b,c)))}
            expected = values.pop() if len(values) == 1 else None
            self.assertIs(available(dict(zip(SOURCES,state))),expected)

    def test_cycle(self):
        rules = [('y',('x','x')), ('x',('y',)), ('z',('y','x'))]
        self.assertEqual(reachable([],rules),set())
        self.assertEqual(reachable([],rules+[('x',())]),{'x','y','z'})

    def test_permutation(self):
        graph = [('c',('b',)), ('d',('c',)), ('c',('a',)), ('d',('b','x'))]
        self.assertIs(available({'a':True,'b':None},reversed(graph),'d'), True)
        self.assertIsNone(available({'a':None,'b':False},graph,'d'))

    def test_unavailable(self):
        self.assertIs(available({'copy':True,'adapter':False,'local':False}),False)

    def test_pair_masks(self):
        for op, risk in zip('CDXR',(2,2,2,32)):
            self.assertEqual([estimate(op,v) for v in (True,False,None)],[risk,1,risk|1])

    def test_bad_evidence(self):
        with self.assertRaises(ValueError):
            available({'local':1})
        with self.assertRaises(ValueError):
            estimate('G',True)
        with self.assertRaises(ValueError):
            estimate('X',0)
