from copy import deepcopy
import unittest
import score209c as s


class OwnerControlAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = s.p.c.read('live209c')
        cls.sample = tuple(s.t.unpack(doc[k]) for k in ('observed', 'journal', 'committed'))

    def test_control(self):
        verdict = s.audit(*self.sample)
        self.assertEqual(verdict['masks']['issued'], {'16':960})
        self.assertEqual(verdict['masks']['version'], {'16':192, '63':768})
        self.assertEqual(verdict['masks']['holder'], {'17':192, '63':768})
        counts = verdict['counts']['all']
        self.assertEqual(counts['holder_q0'], 0)
        self.assertEqual(counts['holder_excludes_q0'], 0)
        self.assertEqual(counts['total'], 407040)

    def test_reject_wrong_ledger_order_buckets_and_totals(self):
        for part, i, j in [(1,0,0), (1,1,3), (1,4,4), (1,4,5), (1,4,6), (0,0,0),
                           (2,0,2), (2,0,3), (2,0,4), (2,0,5)]:
            with self.subTest(field=(part,i,j)):
                data = deepcopy(self.sample)
                data[part][i][j] += 1
                with self.assertRaises(ValueError):
                    s.audit(*data)

    def test_reject_changed_read_even_if_sum_unchanged(self):
        data = deepcopy(self.sample)
        data[0][0][13][0] += 1
        data[0][0][13][1] -= 1
        with self.assertRaises(ValueError):
            s.audit(*data)
