import unittest
from fractions import Fraction
from itertools import product

from phase_case_context import BOTH, TP_ONLY, BP_ONLY
from phase_case_transfer import combine, Reference, strict, project

A = ('category', '1', 'title', 'info', 'object', 'role')
B = ('category', '2', 'other', 'info', 'object', 'role')


class CaseTransferTests(unittest.TestCase):
    def test_exact_bounds(self):
        for f, m in [(Fraction(1,20), BP_ONLY), (Fraction(19,20), TP_ONLY),
                     (Fraction(51,1000), BOTH), (Fraction(949,1000), BOTH)]:
            self.assertEqual(strict(f), m)

    def test_dominant_site(self):
        model = Reference([(0,(A,),True)]*19 + [(1,(A,),False)])
        self.assertEqual(model.evaluate((A,)), (TP_ONLY,BOTH,BOTH,TP_ONLY))
        self.assertEqual(model.estimate((A,),reduced=False).balanced, Fraction(1,2))
        self.assertEqual(model.evaluate((B,))[2:], (BOTH,BOTH))

    def test_known_loss_and_invalid(self):
        model = Reference([(1,(A,),False),(2,(A,),False),
                           (1,(B,),True),(2,(B,),True)])
        self.assertEqual(model.evaluate((A,)), (BP_ONLY,)*4)
        self.assertEqual(model.evaluate((B,)), (TP_ONLY,)*4)
        self.assertEqual(model.evaluate((A,),reduced=True), (BOTH,)*4)
        for rows in [(A,), (tuple(A[:4]),), [], None, [A,1]]:
            self.assertEqual(model.evaluate(rows,complete=False), (BOTH,)*4)
        for rows in [(tuple(A[:4]),), [], None, [A,1]]:
            self.assertEqual(model.evaluate(rows), (BOTH,)*4)

    def test_permutation_and_site_support(self):
        self.assertEqual(project((A,B,A), reduced=False), project((B,A), reduced=False))
        self.assertEqual(len(project((A,B), reduced=True)), 1)
        self.assertEqual(combine([(19,20)]).robust, BOTH)
        self.assertEqual(combine([(19,20),(1,1)]).robust, TP_ONLY)
        self.assertEqual(combine([(1,1),(9,10)]).robust, BOTH)
        self.assertEqual(combine([(1,10),(0,1)]).robust, BOTH)
        for counts in [[], [(0,0)], [(True,1)], [(-1,1)], [(1,False)], [(3,2)]]:
            with self.assertRaises(ValueError):
                combine(counts)

    def test_against_every_single_site_removal(self):
        for counts in product(((0,1),(1,20),(2,20),(19,20),(1,1),(1,2)), repeat=4):
            observed = combine(counts)
            xs = [Fraction(h,n) for h,n in counts]
            all_votes = strict(sum(xs)/4)
            for x in xs:
                all_votes |= strict((sum(xs)-x)/3)
            self.assertEqual(observed.robust, all_votes)
