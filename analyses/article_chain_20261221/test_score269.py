"""Regression tests for label isolation, grouping and the strict timing audit."""
import unittest

import audit269b as timing
import score269a as pairs
import score269d as missing


class TestTiming(unittest.TestCase):
    def row(self):
        return [15,18,19,17,1,2,4,20,3,14,15,12,8,9,10,21,1,2,1024,8,1,8,1]

    def test_strict_end(self):
        row = self.row()
        self.assertEqual(timing.inspect(row, 11, 3), ('timely',None))
        self.assertEqual(timing.inspect(row, 10, 3), ('end_late',1))
        self.assertEqual(timing.inspect(row, 9, 3), ('use_late',2))
        self.assertEqual(timing.inspect(row, 8, 3), ('read_late',3))

    def test_readiness(self):
        row = self.row()
        self.assertEqual(timing.inspect(row,3,3)[0], 'issue_late')
        self.assertEqual(timing.inspect(row,2,3)[0], 'both_late')
        row[5],row[8] = row[8],row[5]
        self.assertEqual(timing.inspect(row,3,3)[0], 'work_late')

    def test_missing_and_tied_read(self):
        row = self.row()
        row[12] = row[8]
        self.assertEqual(timing.inspect(row,15,3), ('order_unverified',None))
        row[-1],row[-2],row[12] = 0,63,21
        self.assertEqual(timing.inspect(row,15,3), ('not_seen',None))
        row[-4] = 63
        self.assertEqual(timing.inspect(row,15,3), ('not_correct_singleton',None))

    def test_rounding_and_overlap(self):
        entries = [('timely', None, 1)]*10 + [('timely', None, 0),
                   ('read_late', 800, 1), ('end_late', 600, 0),
                   ('not_correct_singleton', None, 0)]
        c = dict(n=14, strict=11, correct=13, both_before=13)
        r = timing.cell(entries,c,c)
        self.assertEqual((r['needed'],r['kth_observed_gap_ns'],r['neither']), (12,600,2))
        with self.assertRaises(ValueError):
            timing.cell(entries,c,dict(c,strict=12))


class TestMissing(unittest.TestCase):
    def trial(self, full=True, odd=None, lost=None, size=6, old=True):
        return missing.inspect([[(full,1),(odd,size),(lost,18)]],[[0,0,(1,1,old)]])

    def test_wider(self):
        self.assertEqual(self.trial(odd=True)['lost',18], 1)
        self.assertEqual(self.trial(full=False,old=False)['odd',6], 1)

    def test_false_narrowing(self):
        with self.assertRaises(ValueError):
            self.trial(full=None,old=None,odd=False)
        with self.assertRaises(ValueError):
            self.trial(lost=False)

    def test_baseline_and_capacity(self):
        with self.assertRaises(ValueError):
            self.trial(full=False)
        with self.assertRaises(ValueError):
            self.trial(size=81)

    def test_distinct_pairs(self):
        pos,neg,unk = [(1,1,True)],[(0,1,False)],[(1,2,None)]
        result = pairs.paired({1:[(True,pos),(False,neg),(False,neg)],
                               2:[(True,unk),(False,neg)],3:[(False,neg)]},0)['both']
        self.assertEqual((result['head'],result['pairs'],result['forced']), (1,2,2))
        self.assertEqual(result['combinations'],3)


if __name__ == '__main__':
    unittest.main()
