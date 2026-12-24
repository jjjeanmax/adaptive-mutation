"""Hand-derived timing and denominator tests for the r06 recount."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit94 as a


def trace():
    return [[1,6,6] for _ in range(477)]


def score(log,ts=(0,),qs=(0,)):
    t = a.table()
    a.count(t,log,ts,qs)
    return [t[k] for k in a.RULES]


class IndependentCount(unittest.TestCase):
    def test_tail_unknown_and_no_late_use(self):
        log = trace()
        log[-1] = [1,5,0]
        immediate,later,survival = score(log)
        self.assertEqual(immediate[0]['wrong'],1)
        self.assertEqual(immediate[0]['unknown'],119)
        for group in (later,survival):
            self.assertEqual(group[0]['unknown'],120)
        for group in (immediate,later,survival):
            self.assertEqual(group[0]['n'],120)
            self.assertEqual(group[0]['use_n'],119)

    def test_due_inclusive_queue_all_rows(self):
        for extra in (0,1):
            log = trace()
            log[0][1] = 4
            log[2][0] = 149_999_999+extra
            log[3] = [1,0,0,99]
            immediate,later,survival = score(log)
            self.assertEqual(immediate[0]['wrong'],1)
            for group in (later,survival):
                self.assertEqual(group[0]['fixed'],1-extra)
                self.assertEqual(group[0]['hit'],1-extra)
                self.assertEqual(group[0]['use_wrong'],0)

    def test_transition_exactly_at_receipt(self):
        log = trace()
        log[0][1] = 0
        log[3] = [1,0,1]
        immediate,later,survival = score(log,[0,350_000_001],[0,1])
        self.assertEqual(immediate[0]['hit'],1)
        self.assertEqual(later[0]['hit'],0)
        self.assertEqual(later[1]['use_wrong'],1)
        self.assertEqual(survival[0]['wrong'],1)
        self.assertEqual(survival[1]['use_wrong'],0)
        for group in (later,survival):
            self.assertEqual(group[0]['lost'],1)
            self.assertEqual(group[0]['use_n'],0)
            self.assertEqual(group[1]['use_n'],119)

    def test_change_at_anchor_and_return(self):
        log = trace()
        log[0][1] = 3
        log[3] = [1,0,0]
        immediate,later,survival = score(log,[0,200_000_000,201_000_000],[0,3,0])
        self.assertEqual(immediate[0]['wrong'],1)
        self.assertEqual(immediate[3]['use_n'],1)
        self.assertEqual(immediate[3]['use_wrong'],0)
        for group in (later,survival):
            self.assertEqual(group[0]['hit'],0)
            self.assertEqual(group[0]['fixed'],0)
            self.assertEqual(group[0]['use_wrong'],0)

    def test_correction_is_not_recovery_from_unknown(self):
        log = trace()
        log[3] = [1,0,0]
        log[4][1] = 0
        log[7] = [1,6,4]
        immediate,later,survival = score(log)
        for group in (later,survival):
            self.assertEqual(group[0]['fixed'],0)
            self.assertEqual(group[0]['lost'],1)
        self.assertEqual(survival[0]['wrong'],1)
        self.assertEqual(later[0]['wrong'],0)
        self.assertEqual(immediate[0]['lost'],0)

    def test_receipt_at_record_end_excluded_from_use(self):
        log = trace()
        log[475] = [50_000_000,0,4]
        _,later,survival = score(log)
        self.assertEqual(later[0]['hit'],0)
        self.assertEqual(survival[0]['wrong'],1)
        for group in (later,survival):
            self.assertEqual(group[0]['use_n'],118)
            self.assertEqual(group[0]['use_wrong'],0)

    def test_reject_incomplete_or_corrupt_lag(self):
        for rows in (trace()[:-1],trace()[:-1]+[[0,0,0]]):
            with self.assertRaises(ValueError):
                score(rows)


if __name__=='__main__':
    unittest.main()
