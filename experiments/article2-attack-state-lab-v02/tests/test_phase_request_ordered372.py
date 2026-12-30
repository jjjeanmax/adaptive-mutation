import unittest

from phase_request_ordered372 import Sequence,ordered_risk


class TestRisk(unittest.TestCase):
    def test_code_blind(self):
        s = Sequence()
        self.assertEqual([s.observe(x) for x in 'GCGDG'],[None,None,1,None,2])

    def test_missing(self):
        s = Sequence()
        self.assertEqual([s.observe(x) for x in ('G','C',None,'G','D','G')], [None]*5+[1])
        self.assertIsNone(s.observe('O'))
        self.assertEqual(s.depth,0)
        with self.assertRaises(ValueError):
            s.observe('GD')

    def test_pool_inversion(self):
        t = ordered_risk([(2,2),(0,2)]+[(0,0)]*30)
        self.assertEqual(t,(.5,)*32)

    def test_tail_and_monotonicity(self):
        t = ordered_risk([(1,5),(2,5),(1,5),(4,5)]+[(0,0)]*28)
        self.assertEqual(t,tuple(sorted(t)))
        self.assertEqual(t[1],t[2])
        self.assertEqual(len(set(t[3:])),1)
        self.assertGreater(t[3],t[2])

    def test_bad_table(self):
        for table in ([(0,0)]*32, [(0,1)]*31, [(True,1)]*32, [(2,1)]*32):
            with self.assertRaises(ValueError):
                ordered_risk(table)
