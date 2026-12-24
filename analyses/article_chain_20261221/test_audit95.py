"""Hand-computed examples for the two clocks of the independent r06 count."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit95 as a


def trace():
    return [[1,6,6,6] for _ in range(477)]


def score(log, ts=(0,), qs=(0,)):
    cells = a.table()
    a.count(cells, log, ts, qs)
    return [cells[k] for k in a.RULES]


class IndependentCount(unittest.TestCase):
    def test_tail_unknown_and_no_late_use(self):
        log = trace()
        log[-1] = [1,5,0,0]
        immediate, *other = score(log)
        self.assertEqual(immediate[0]['wrong'], 1)
        self.assertEqual(immediate[0]['unknown'], 119)
        for group in other:
            self.assertEqual(group[0]['unknown'], 120)
        for group in (immediate,*other):
            self.assertEqual(group[0]['n'], 120)
            self.assertEqual(group[0]['use_n'], 119)
            self.assertEqual(group[0]['use_unknown'], 119)

    def test_strict_uses_both_calls_at_the_later_time_and_only_them(self):
        log = trace()
        log[0] = [1,4,0,4]
        log[1] = [1,0,1,0,99]
        log[5] = [1,0,0,1,99]
        log[9] = [1,5,0,5,99]
        log[13] = [1,6,0,0,99]
        log[17] = [1,3,6,6,99]
        log[3] = [1,0,0,0]
        immediate, later, joint, onset, strict = score(log)
        for group, hits, wrong in ((immediate,0,1),(later,2,2),(joint,3,1),(onset,2,2),(strict,1,1)):
            for prefix, total in (('',120),('use_',119)):
                self.assertEqual(group[0][prefix+'hit'], hits)
                self.assertEqual(group[0][prefix+'wrong'], wrong)
                self.assertEqual(group[0][prefix+'unknown'], total-hits-wrong)

    def test_due_inclusive_queue_all_rows(self):
        # The unscored row at 350 ms occupies the same queue.
        for extra in (0,1):
            log = trace()
            log[3][0] = 299_999_999+extra
            log[4] = [1,0,0,0]
            log[5] = [1,0,0,0]
            immediate, *later = score(log)
            self.assertEqual(immediate[0]['hit'], 1-extra)
            self.assertEqual(immediate[0]['use_hit'], 1-extra)
            for group in later:
                self.assertEqual(group[0]['use_hit'], 0)
            log[3][0] -= 1
            for group in score(log)[1:]:
                self.assertEqual(group[0]['hit'], 1-extra)
                self.assertEqual(group[0]['use_hit'], 1-extra)
                self.assertEqual(group[0]['wrong'], 0)
                self.assertEqual(group[0]['use_wrong'], 0)

    def test_transition_exactly_at_receipt(self):
        log = trace()
        log[0][1] = 0
        log[1] = [1,0,1,1]
        immediate, later, joint, onset, strict = score(log,[0,250_000_001],[0,1])
        self.assertEqual(immediate[0]['hit'], 1)
        self.assertEqual(later[0]['hit'], 0)
        self.assertEqual(later[1]['use_wrong'], 1)
        for group in (joint,onset):
            self.assertEqual(group[0]['wrong'], 1)
            self.assertEqual(group[1]['use_hit'], 1)
        self.assertEqual(strict[0]['unknown'], 1)
        self.assertEqual(strict[1]['use_unknown'], 119)
        for group in (later,joint,onset,strict):
            self.assertEqual(group[0]['use_n'], 0)
            self.assertEqual(group[1]['use_n'], 119)

    def test_change_at_anchor_and_return(self):
        log = trace()
        log[0][1] = 3
        log[1] = [1,0,0,0]
        immediate, *others = score(log,[0,200_000_000,201_000_000],[0,3,0])
        self.assertEqual(immediate[0]['wrong'], 1)
        self.assertEqual(immediate[3]['use_hit'], 1)
        for group in others:
            self.assertEqual(group[0]['hit'], 0)
            self.assertEqual(group[0]['use_hit'], 1)
            self.assertEqual(group[0]['wrong'], 0)

    def test_receipt_at_record_end_excluded(self):
        log = trace()
        log[473] = [150_000_000,0,4,0]
        _, later, joint, onset, strict = score(log)
        self.assertEqual(later[0]['hit'], 0)
        self.assertEqual(joint[0]['wrong'], 1)
        for group in (later,joint,onset,strict):
            self.assertEqual(group[0]['use_n'], 118)
            self.assertEqual(group[0]['use_wrong'], 0)

    def test_reject_incomplete_or_corrupt_lag_or_code(self):
        for rows in (trace()[:-1],trace()[:-1]+[[0,0,0,0]],trace()[:-1]+[[1,6,6,7]]):
            with self.assertRaises(ValueError):
                score(rows)

    def test_only_archived_validation_part_by_run_id(self):
        unknown = trace()
        certain = [[1,1,1,1,99] for _ in unknown]
        records = {i:(a.PROFILES[i%3],[0],[i%2]) for i in range(216)}
        runs = [(i, certain if i%2 else unknown) for i in reversed(records)]
        raw = dict(mode='unit',methods=list(a.METHODS),runs=[None]*36 + runs)
        with patch.object(a,'read',return_value=raw):
            tables = a.audit('unit',records)
            raw['runs'][-1] = raw['runs'][-2]
            with self.assertRaises(ValueError):
                a.audit('unit',records)
        for groups in tables.values():
            for name, cells in groups.items():
                self.assertEqual(cells[0]['unknown'], 36*120)
                self.assertEqual(cells[1]['hit'], 36*119)
                self.assertEqual(cells[1]['unknown'], 0 if name=='instant' else 36)
                self.assertEqual(cells[0]['use_unknown'], 36*119)
                self.assertEqual(cells[1]['use_hit'], 36*119)

    def test_joint_criteria_per_cell_exact_threshold_and_disjoint_failures(self):
        self.assertFalse(a.gate(a.table()['later'][0], 'use_'))
        tabs = {p:a.table() for p in a.PROFILES}
        for tab in tabs.values():
            for groups in tab.values():
                for row in groups:
                    row.update(n=1440,hit=1152,wrong=72,use_n=1420,use_hit=1136,use_wrong=71)
                groups[0]['hit'] -= 1
                groups[1]['use_wrong'] += 1
        saved = deepcopy(tabs)
        for total in a.verify('unit',tabs,{'profiles':saved}).values():
            self.assertEqual(total['pass_cut'], 15)
            self.assertEqual(total['pass_use'], 15)
            self.assertEqual(total['pass_both'], 12)
        for key in a.FIELDS:
            row = saved[a.PROFILES[-1]]['strict'][-1]
            row[key] += 1
            with self.assertRaises(ValueError):
                a.verify('unit',tabs,{'profiles':saved})
            row[key] -= 1


if __name__ == '__main__':
    unittest.main()
