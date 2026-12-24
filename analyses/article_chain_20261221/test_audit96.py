"""Hand-computed outcome checks for immediate and deferred responses."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit96 as a


def trace():
    return [[1,6,6,6,6] for _ in range(477)]


def score(log, ts=(0,), qs=(0,)):
    cells = a.table()
    a.count(cells, log, ts, qs)
    return cells


class IndependentCount(unittest.TestCase):
    def test_selective_branches_with_change_between_replies(self):
        # q0 at the request and immediately after. q2 at the follow-up.
        for r,d,o,rr,dd in product((0,2,6), repeat=5):
            log = trace()
            log[0] = [1,r,d,5,o,99]
            log[1] = [1,rr,dd,4,3,99]
            scored = score(log, [0,220_000_000], [0,2])
            old = r != 6 and o == r
            new = r != 6 and d == r
            cases = [('instant', True,r), ('duration',True,d), ('doubled',True,5),
                     ('selective95',old,r if old else rr),
                     ('selective',new,r if new else dd),
                     ('strict',new,r if new else rr if rr == dd else 6)]
            for method, direct, code in cases:
                with self.subTest(inputs=(r,d,o,rr,dd), rule=method):
                    c = scored[method][0]
                    self.assertEqual(c['n'], 1)
                    self.assertEqual(c['hit'], int(direct and code == 0))
                    self.assertEqual(c['wrong'], int(code not in (0,6)))
                    self.assertEqual(c['unknown'], int(code == 6))
                    self.assertEqual(c['use_n'], int(direct))
                    actual = 0 if direct else 2
                    received = scored[method][actual]
                    rest = 0 if direct else 118
                    self.assertEqual(received['use_n'], 1+rest)
                    self.assertEqual(received['use_hit'], int(code == actual))
                    self.assertEqual(received['use_wrong'], int(code not in (actual,6)))
                    self.assertEqual(received['use_unknown'], rest+int(code == 6))

    def test_tail_postponement_only_for_methods_still_pending(self):
        for row, wrong, unknown in [
                ([1,5,0,6,5], {'instant','selective95'}, {'doubled','selective','strict'}),
                ([1,5,5,6,0], {'instant','duration','selective','strict'}, {'doubled','selective95'})]:
            log = trace()
            log[-1] = row
            for name, cells in score(log).items():
                c = cells[0]
                self.assertEqual(c['n'], 120)
                self.assertEqual(c['use_n'], 119)
                self.assertEqual(c['use_unknown'], 119)
                self.assertEqual(c['wrong'], int(name in wrong))
                self.assertEqual(c['unknown'], 119+int(name in unknown))

    def test_due_inclusive_queue_all_rows(self):
        for extra in (0,1):
            log = trace()
            # This unscored row at 350 ms occupies the same queue.
            log[3][0] = 299_999_999+extra
            log[4] = [1,0,6,0,6]
            log[5] = [1,0,0,0,0]
            scored = score(log)
            for name in ('instant','doubled'):
                self.assertEqual(scored[name][0]['hit'], 1-extra)
                self.assertEqual(scored[name][0]['use_hit'], 1-extra)
            for name in a.RULES[3:]:
                self.assertEqual(scored[name][0]['use_hit'], 0)
            log[3][0] -= 1
            scored = score(log)
            for name in a.RULES[3:]:
                self.assertEqual(scored[name][0]['hit'], 1-extra)
                self.assertEqual(scored[name][0]['use_hit'], 1-extra)
                self.assertEqual(scored[name][0]['wrong'], 0)
                self.assertEqual(scored[name][0]['use_wrong'], 0)

    def test_transition_exactly_at_receipt(self):
        log = trace()
        log[0][1] = 0
        log[1] = [1,0,1,1,1]
        cells = score(log,[0,250_000_001],[0,1])
        self.assertEqual(cells['instant'][0]['hit'], 1)
        self.assertEqual(cells['selective95'][0]['hit'], 0)
        self.assertEqual(cells['selective95'][1]['use_wrong'], 1)
        self.assertEqual(cells['selective'][0]['wrong'], 1)
        self.assertEqual(cells['selective'][1]['use_hit'], 1)
        self.assertEqual(cells['strict'][0]['unknown'], 1)
        self.assertEqual(cells['strict'][1]['use_unknown'], 119)

    def test_change_at_anchor_and_return(self):
        log = trace()
        log[0][1] = 3
        log[1] = [1,0,0,0,0]
        cells = score(log,[0,200_000_000,201_000_000],[0,3,0])
        self.assertEqual(cells['instant'][0]['wrong'], 1)
        self.assertEqual(cells['instant'][3]['use_hit'], 1)
        for name in a.RULES[3:]:
            self.assertEqual(cells[name][0]['hit'], 0)
            self.assertEqual(cells[name][0]['use_hit'], 1)
            self.assertEqual(cells[name][0]['wrong'], 0)

    def test_receipt_at_record_end_excluded(self):
        log = trace()
        log[473] = [150_000_000,0,4,0,0]
        cells = score(log)
        self.assertEqual(cells['selective95'][0]['hit'], 0)
        self.assertEqual(cells['selective'][0]['wrong'], 1)
        for name in a.RULES[3:]:
            self.assertEqual(cells[name][0]['use_n'], 118)
            self.assertEqual(cells[name][0]['use_wrong'], 0)

    def test_reject_incomplete_or_corrupt_lag_or_code(self):
        for row in ([0,0,0,0,0],[1,6,6,6,7],[1,6,6,6],[1,6,False,6,6]):
            with self.assertRaises(ValueError):
                score(trace()[:-1]+[row])
        with self.assertRaises(ValueError):
            score(trace()[:-1])

    def test_only_archived_validation_part_by_run_id(self):
        unknown = trace()
        certain = [[1,1,1,1,1,99] for _ in unknown]
        records = {i:(a.PROFILES[i%3],[0],[i%2]) for i in range(216)}
        runs = [(i, certain if i%2 else unknown) for i in reversed(records)]
        raw = dict(mode='unit',methods=list(a.METHODS),runs=[None]*36 + runs)
        with patch.object(a,'read',return_value=raw):
            tables = a.audit('unit',records)
            raw['runs'][-1] = raw['runs'][-2]
            with self.assertRaises(ValueError):
                a.audit('unit',records)
        for groups in tables.values():
            for cells in groups.values():
                self.assertEqual(cells[0]['unknown'], 36*120)
                self.assertEqual(cells[1]['hit'], 36*119)
                self.assertEqual(cells[1]['unknown'], 0)
                self.assertEqual(cells[0]['use_unknown'], 36*119)
                self.assertEqual(cells[1]['use_hit'], 36*119)

    def test_joint_criteria_per_cell_exact_threshold_and_disjoint_failures(self):
        self.assertFalse(a.gate(a.table()['duration'][0], 'use_'))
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
