from copy import deepcopy
import unittest
import score209b as s


class OwnerAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = s.p.c.read('live209b')
        cls.sample = (s.t.unpack(doc['observed']),s.t.unpack(doc['journal']),doc['totals'])

    def test_from_ledger(self):
        verdict = s.verify(*self.sample)
        self.assertEqual(verdict['counts']['observed']['owner']['kept'],192)
        self.assertEqual(verdict['counts']['observed']['present']['stale'],192)
        self.assertEqual(verdict['counts']['blind']['owner']['lost'],48)

    def test_wrong_order_cost_or_binding(self):
        for part,i,j in [(1,0,0),(1,1,3),(1,4,4),(1,4,5),(0,0,0),(2,0,2)]:
            data = deepcopy(self.sample)
            data[part][i][j] += 1
            with self.assertRaises(ValueError):
                s.verify(*data)
