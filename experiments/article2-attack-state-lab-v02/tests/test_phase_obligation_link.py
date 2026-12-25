import unittest
from itertools import product

from phase_obligation_link import Obligations


class ObligationLink(unittest.TestCase):
    def setUp(self):
        self.p = Obligations('case')
        self.p.settle('case',0,('order',),complete=True)

    def test_strict_scope_and_prefix(self):
        for scope,at in [('other',1),('case',0),('case',True),('case',-2)]:
            self.assertIsNone(self.p.before(scope,at).basis)
        self.assertEqual(self.p.before('case',1).basis,'order')
        self.assertEqual(self.p.settle('case',1,uses=('use',),complete=True).basis,'order')
        self.assertIsNone(self.p.before('case',2).basis)

    def test_count_is_not_identity(self):
        self.p.settle('case',1,('other',),complete=True)
        for t in (2,3):
            self.assertIsNone(self.p.settle('case',t,uses=(str(t),),complete=True).basis)
        self.p.settle('case',4,('next',),complete=True)
        self.assertEqual(self.p.before('case',5).basis,'next')

    def test_irreversible(self):
        for args in [(1,('x',),('y',),True),(1,(),('x','y'),True),
                     (1,(),('order',),True),(1,('x','x'),(),True),(1,(),(),1),
                     (1,(),(),False),(0,(),(),True),(1,(' ',),(),True)]:
            p = Obligations('case')
            p.settle('case',0,('order',),complete=True)
            at,adds,uses,complete = args
            self.assertIsNone(p.settle('case',at,adds,uses,complete=complete).basis)
            self.assertIsNotNone(p.disabled)
            p.settle('case',2,('new',),complete=True)
            self.assertIsNone(p.before('case',3).basis)

    def test_all_prefixes_against_enumerated_histories(self):
        for sequence in product('au',repeat=9):
            p = Obligations('case')
            paths = {frozenset()}
            for i,op in enumerate(sequence):
                key = str(i)
                union = set().union(*paths)
                expected = next(iter(union)) if len(union)==1 else None
                self.assertEqual(p.before('case',i).basis,expected)
                if op=='a':
                    paths = {h|{key} for h in paths}
                    p.settle('case',i,(key,),complete=True)
                else:
                    paths = {h-{item} for h in paths for item in h}
                    out = p.settle('case',i,uses=(key,),complete=True)
                    self.assertEqual(out.basis,expected)
                self.assertEqual(bool(p.disabled),not paths)
                self.assertEqual(p.candidates,set().union(*paths))
