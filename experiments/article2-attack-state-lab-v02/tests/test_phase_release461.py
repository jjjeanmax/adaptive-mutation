import unittest
from itertools import product

from phase_release461 import A, B, AB, ALL, RULES, Gate, decide, consequence


class PolicyTests(unittest.TestCase):
    def test_exact_consequence_matches_sets(self):
        for first, wanted, held, omit in product((1,2), (1,2,3), (1,2), (0,1,2)):
            need = {1,2} if wanted==3 else {wanted}
            sent = {1,2} - {omit}
            both = need & (sent | {held}) == {1,2}
            self.assertEqual(consequence((first,wanted,held),omit),
                             (both,first not in sent,omit!=0))

    def test_dual_use(self):
        for first,old in product((A,B),repeat=2):
            act,q = decide(first,(AB,old),False,1,'effect')
            self.assertEqual(act,AB-old)
            self.assertIsNone(q)
            self.assertEqual(consequence((first,AB,old),act)[1],int(first!=old))
            self.assertEqual(decide(first,(AB,old),True,1,'binary')[0],act)
            self.assertEqual(decide(first,(AB,old),False,32,'phase')[0],act)

    def test_unseen_recipient(self):
        self.assertEqual(decide(A,None,True,32,'demand'),(0,ALL))
        self.assertEqual(decide(B,None,True,32,'effect'),(0,None))

    def test_ambiguous_intent(self):
        for rule in RULES:
            result = decide(B,(AB,A),False,33,rule)
            if rule=='phase':
                self.assertEqual(result,(0,33))
            elif rule=='demand':
                self.assertEqual(result,(B,32))

    def test_bad_values_even_after_cache_hits(self):
        decide(A,(A,B),False,1,'effect')
        for args in [(True,(A,B),False,1,'effect'), (A,(1.0,B),False,1,'effect'),
                     (A,(AB,3),False,1,'phase'), (B,None,True,0,'open'),
                     (B,None,1,1,'binary'), (A,None,True,1,'other')]:
            with self.assertRaises(ValueError):
                decide(*args)

    def test_equal_frequency_does_not_trigger(self):
        gate = Gate(None,0,[((),'R',0),((),'R',5),((),'C',5)])
        self.assertEqual(gate.issue((),A,(AB,A),'binary'),(0,None))
        self.assertEqual(gate.issue((),A,(AB,A),'effect'),(B,None))

    def test_observed_change_of_reserve(self):
        self.assertEqual(decide(A,(AB,A),True,32,'phase')[0],B)
        self.assertEqual(decide(A,(AB,B),True,32,'phase')[0],A)
        self.assertEqual(decide(A,(A,B),True,32,'phase')[0],0)
