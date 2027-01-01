import unittest

from phase_corroborated438 import corroborate, narrow


class Corroboration(unittest.TestCase):
    def test_conflict(self):
        for proposal in ((0,8), (1,8), (0,0), (3,0)):
            self.assertEqual(corroborate((1,8), (1,0), proposal), (1,8))
        self.assertEqual(corroborate((1,8), (1,0), (1,0)), (1,0))

    def test_pairwise_agreement_and_symmetry(self):
        for a,b in ((1,8),(2,8),(3,24),(12,4)):
            for fixed in ((a,0),(0,b),(a,b)):
                v = corroborate((a,b), fixed, fixed)
                mirror = corroborate((b,a), fixed[::-1], fixed[::-1])
                self.assertEqual(mirror, v[::-1])
                self.assertTrue(not ((a|b)&1) or (v[0]|v[1])&1)
                if not (a|b)&1:
                    self.assertEqual(v,fixed)

    def test_narrow_does_not_remove_routine(self):
        self.assertEqual(narrow((0,5),(1,4)),(0,5))
        self.assertEqual(narrow((0,5),(1,1)),(0,1))
        self.assertEqual(narrow((6,0),(4,1)),(4,0))
        self.assertEqual(narrow((6,0),(8,1)),(6,0))
        self.assertEqual(narrow((6,0),(6,1)),(6,0))
        self.assertEqual(narrow((6,8),(2,8)),(6,8))

    def test_no_singleton_can_flip(self):
        for i in range(6):
            a = 1 << i
            for b in range(1,64):
                self.assertEqual(narrow((a,0),(b,0)),(a,0))
                self.assertEqual(narrow((0,a),(0,b)),(0,a))
                self.assertEqual(corroborate((0,a),(b,0),(b,0)),(0,a))
