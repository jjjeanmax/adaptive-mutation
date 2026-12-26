"""Synthetic invariance, cut and exact-oracle checks."""
from itertools import product
import unittest

import prefix171 as p


class Prefix(unittest.TestCase):
    def row(self,t,alert='a',obj='u',role='target',det='d',title='s'):
        return (t,alert,('category','technique','User',role),('User',obj),det,title)

    def test_invariant_to_clock_and_pseudonyms(self):
        a = [self.row(1),self.row(2,'b',role='source')]
        b = [self.row(999,'v','q','source','m','k'),self.row(9,'w','q','target','m','k')]
        self.assertEqual(p.canonical(a,set()),p.canonical(b,set()))
        b[-1] = self.row(9,'w','other','target','m','k')
        self.assertNotEqual(p.canonical(a,set()),p.canonical(b,set()))

    def test_links_and_filler(self):
        a = [self.row(1),self.row(1,'x','v',role='source')]
        b = [self.row(1),self.row(1,'a','v',role='source')]
        self.assertNotEqual(p.canonical(a,set()),p.canonical(b,set()))
        self.assertNotEqual(p.canonical(a,set()),p.canonical(a+[a[0]],set()))
        self.assertEqual(p.canonical(a,{('User','u'),('User','v')})[1],())

    def test_endpoints(self):
        for name,delay in p.WINDOWS[:-1]:
            values = [self.row(10),self.row(10+delay),self.row(11+delay)]
            self.assertEqual(len(p.profiles(values,set())[name][0]),2)
            self.assertEqual(len(p.profiles(values,set())['all'][0]),3)

    def test_incompatible_answers_share_a_descriptor(self):
        self.assertEqual(p.bounds([(0,1),(1,0),(1,1)]),
                         dict(same=1,distinct=2,oracle_both=1))
        self.assertEqual(p.bounds([(0,1),(0,1),(1,0),(2,3)])['oracle_both'],3)
        self.assertEqual(p.bounds([])['oracle_both'],0)

    def test_exact_oracle_by_exhaustive_enumeration(self):
        all_edges = list(product(range(3),repeat=2))
        for enabled in product((False,True),repeat=len(all_edges)):
            edges = [edge for edge,take in zip(all_edges,enabled) if take]
            reference = max(sum(v[t] and not v[b] for t,b in edges)
                            for v in product((0,1),repeat=3))
            self.assertEqual(p.bounds(edges)['oracle_both'],reference)


if __name__=='__main__':
    unittest.main()
