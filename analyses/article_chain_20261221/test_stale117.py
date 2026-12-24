"""Fictitious times and independently saved aggregate checks for the passive audit."""
from decimal import Decimal
import unittest

import stale117 as a


class Delivery(unittest.TestCase):
    def test_strictly_previous_answer_and_expiry(self):
        rows = [(0, 10, 0), (50, 90, 6), (100, 160, 3)]
        times = [9, 10, 89, 90, 159, 160, 100+a.DUE-1, 100+a.DUE]
        self.assertEqual(list(a.visible(rows, times)),
                         [None, rows[0], rows[0], rows[1], rows[1], rows[2], rows[2], None])

    def test_no_return_to_older_or_delayed_request(self):
        rows = [(0, 50, 0), (30, 60, 4), (40, 50, 6)]
        self.assertEqual(list(a.visible(rows, [50, 60, 90])), [rows[2]]*3)

    def test_current_uses_first_code_including_unknown(self):
        rows = [[1, 2, 6, 3, 0, -1, 0]] + [[1, 2, 0, 4, 0, 1, 1] for _ in range(476)]
        calls = [((i+4)*a.STEP, (i+4)*a.STEP+2, 0, 0, 1) for i in range(477)]
        result = a.dense(calls, rows)
        self.assertEqual((len(result['current']), len(result['confirm'])), (476, 476))
        self.assertEqual(result['current'][0][2], 6)
        self.assertEqual(result['current'][1][2], 0)
        self.assertEqual(result['confirm'][1][2], 1)
        rows[0][2] = 4
        with self.assertRaises(ValueError):
            a.dense(calls, rows)

    def test_future_suffix_does_not_change_prefix(self):
        prefix = [(0, 10, 4), (50, 90, 0)]
        self.assertEqual(list(a.visible(prefix, [10, 60, 90])),
                         list(a.visible(prefix+[(60, 91, 6), (75, 96, 3)], [10, 60, 90])))

    def test_missing_before_first_or_expired(self):
        self.assertEqual(a.classify(([0], [3]), 100, None), ('absent', 'absent', None))
        for t in (15, 10+a.DUE):
            with self.assertRaises(ValueError):
                a.classify(([0], [3]), t, (10, 20, 3))

    def test_exact_and_fractional_boundaries(self):
        for edge in (10, Decimal('10.00001'), 20):
            self.assertEqual(a.classify(([0, edge], [3, 4]), 25, (10, 20, 3)),
                             ('wrong', 'to_receipt', 'right/wrong'))
        for edge in (Decimal('20.00001'), 25):
            self.assertEqual(a.classify(([0, edge], [3, 4]), 25, (10, 20, 3)),
                             ('wrong', 'after_receipt', 'right/right'))
        for edge in (Decimal('25.00001'), 26):
            self.assertEqual(a.classify(([0, edge], [3, 4]), 25, (10, 20, 3)),
                             ('correct', 'stable', None))

    def test_wrong_despite_transition(self):
        self.assertEqual(a.classify(([0, 22], [3, 4]), 25, (10, 20, 0)),
                         ('wrong', 'after_receipt', 'wrong/wrong'))

    def test_both_intervals_and_reentry(self):
        ref = ([0, 12, 21], [4, 2, 4])
        self.assertEqual(a.classify(ref, 25, (10, 20, 2)),
                         ('wrong', 'both', 'wrong/right'))
        self.assertEqual(a.classify(ref, 25, (10, 20, 4)), ('correct', 'both', None))
        self.assertEqual(a.classify(ref, 25, (10, 20, 6)), ('uncertain', 'both', None))

    def test_missing_cut_reference_is_rejected(self):
        with self.assertRaises(ValueError):
            a.classify(([10], [0]), 25, (10, 20, 0))

    def test_unknown_and_missing_both_count_towards_gap(self):
        x = a.bucket()
        for row in (None, (10, 21, 6), (12, 24, 3), (14, 23, 0)):
            a.account(x, a.classify(([0], [0]), 25, row), row, False)
        a.check(x)
        self.assertEqual((x['n'], x['missing_correct'], x['stable_missing_correct']), (4, 3, 2))
        self.assertEqual(x['errors']['stable'], 1)

    def test_all_116_cells_and_summary_balance(self):
        for mode, data in a.read('stale117_result').items():
            old = a.read(mode+'116_result')['clocks']['recorded']['confirm']['grid']
            self.assertEqual(data['confirm']['grid']['cells'], old['cells'])
            for m in a.RULES:
                rule = data[m]
                self.assertEqual(sum(r['n'] for r in rule['phases']), 102816)
                for k in a.STATES:
                    self.assertEqual(rule['total']['states'][k],
                                     sum(r['states'][k] for r in rule['phases']))
                for cell in rule['phases']:
                    self.assertEqual(sum(cell['error_from'].values()), cell['states']['wrong'])
                    self.assertEqual(sum(cell['wrong_code'].values()), cell['states']['wrong'])
            for j in ('all', 'stable_250', 'both_stable'):
                self.assertEqual(sum(data['comparison']['total'][j].values()),
                                 sum(sum(x[j].values()) for x in data['comparison']['phases']))


if __name__ == '__main__':
    unittest.main()
