"""Synthetic regression checks for local replay 189. No native probes or data."""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from random import Random
import unittest

import score189 as s
from phase_request_history import Query
from phase_request_series import Intake


def synthetic_group():
    # Two positions with distinct service, object, operation and reference phase.
    items = ((0, Intake(Query('1'*32, 'a'*32, 0, 'GET'), 0), None),
             (1, Intake(Query('2'*32, 'b'*32, 2, 'POST'), 1), None))
    order = list(range(5))
    Random(7).shuffle(order)
    arms = [None]*5
    for ordinal, index in enumerate(order):
        active = index in (1, 3)
        head = [300, 600, 500, 0, 100, 4400, 4600, 400]
        rows = [[900, 1000, 1200, 1300, 1400, 1500, 1600, 1700, 1800, 1900, 1, 1],
                [2100, 2200, 2400, 2500, 2600, 2700, 2800, 2900, 3000, 3100, 32, 1]]
        if not active:
            head[0] = head[2] = head[7] = None
            for row in rows:
                row[1:5] = [None]*4
                row[-2:] = [0, 0]
        results = [[6+ordinal, 6+2*ordinal+j, start+1, 256*start+32896]
                   for j, start in enumerate((0, 132352))]
        arms[index] = [[head, rows], 200 if active else None,
                       [1, 32] if active else [], None, results]
    return items, order, arms


class RecordedGroup(unittest.TestCase):
    def setUp(self):
        self.items, self.order, self.arms = synthetic_group()

    def verify(self):
        issued = {k:sha256() for k in (1, 3)}
        end = s.verify_group(Random(7), self.order, self.arms, self.items, 5, 6, 256, issued)
        self.assertEqual(end, (10, 16))
        for digest in issued.values():
            self.assertEqual(digest.digest(), sha256(bytes((1, 32))).digest())

    def test_two_positions(self):
        self.assertEqual(tuple(s.LIVE), (1, 3))
        self.assertEqual(tuple(s.CONTROLS), (0, 2, 4))
        self.verify()

    def test_bad_read_in_any_branch(self):
        for k in range(5):
            for column in range(4):
                value = self.arms[k][4][1]
                value[column] += 1
                with self.subTest(k=k, column=column), self.assertRaises(ValueError):
                    self.verify()
                value[column] -= 1

    def test_control_cannot_take_another_read(self):
        self.arms[2][4] = deepcopy(self.arms[0][4])
        with self.assertRaises(ValueError):
            self.verify()

    def test_permutation_and_generation(self):
        self.order.reverse()
        with self.assertRaises(ValueError):
            self.verify()

    def test_conflicting_predictions_even_when_receipt_matches(self):
        self.arms[3][2][1] = self.arms[3][0][1][1][10] = 63
        with self.assertRaises(ValueError):
            self.verify()

    def test_control_cannot_publish(self):
        self.arms[2][2] = [1, 32]
        with self.assertRaises(ValueError):
            self.verify()

    def test_clocks_and_position_order(self):
        for k in (1, 3):
            head, rows = self.arms[k][0]
            for values, pos, replacement in ((head, 1, 400), (head, 3, 100),
                                             (head, 4, 300), (head, 7, 600),
                                             (rows[1], 0, 1800), (rows[1], 2, 2401),
                                             (rows[1], 2, 2100), (rows[1], 10, 1)):
                old, values[pos] = values[pos], replacement
                with self.subTest(k=k, pos=pos, value=replacement), self.assertRaises(ValueError):
                    self.verify()
                values[pos] = old


class Deadlines(unittest.TestCase):
    def setUp(self):
        self.rows = synthetic_group()[2][3][0][1]

    def test_pair_requires_both_correct_by_same_control(self):
        first, _ = s.readings(self.rows[0], 0, 1700, 1200, 1)
        second, _ = s.readings(self.rows[1], 5, 2400, 2900, 32)
        plain, _ = s.readings(self.rows[1], 5, 2500, 2900, 32)
        self.assertEqual(first[:4], (True, True, False, False))
        self.assertEqual(second[:4], (True, False, True, False))
        self.assertEqual(plain[:4], (True, True, True, True))
        cells = Counter()
        s.add(cells, first, second)
        self.assertEqual([cells[k] for k in ('n','live','primary','second','both')],
                         [1, 1, 0, 0, 0])
        s.add(cells, first, plain)
        self.assertEqual([cells[k] for k in ('n','live','primary','second','both')],
                         [2, 2, 1, 0, 0])

    def test_entry_tie_and_first_row_tie_are_late(self):
        for i in (1, 4):
            row = self.rows[1].copy()
            row[2] = row[i]
            row[3] = max(row[3], row[2])
            hits, counts = s.readings(row, 5, 2900, 2900, 32)
            self.assertFalse(any(hits[:4]))
            self.assertEqual(counts['issue_right'], 1)
            self.assertEqual(counts['delivered'], 0)

    def test_strict_external_and_absolute_limits(self):
        row = self.rows[1]
        hits, _ = s.readings(row, 5, 2400, 2500, 32)
        self.assertEqual(hits[:4], (True, False, True, False))
        shifted = [t+250_000_000-2400 for t in row[:10]]+[63, 0]
        hits, counts = s.readings(shifted, 5, 300_000_000, 300_000_000, 32)
        self.assertFalse(any(hits))
        self.assertEqual(counts['issue_right'], 1)
        self.assertEqual(counts['present'], 0)

    def test_uncertainty_requires_strict_margin(self):
        row = [900, 1000, 1300, 1400, 1600, 1700, 1800, 1900, 2000, 2100, 1, 1]
        hits, _ = s.readings(row, 0, 1700, 1800, 1)
        self.assertTrue(all(hits[:4]))
        self.assertEqual(hits[8:12], (True, False, True, False))

    def test_false_quiet_and_unknown(self):
        row = self.rows[0]
        for limit, delivered in ((1200, 0), (1300, 1)):
            hits, c = s.readings(row, 5, limit, 1700, 1)
            self.assertFalse(any(hits))
            self.assertEqual((c['issue_excluded'], c['issue_false_quiet']), (1, 1))
            self.assertEqual((c['timely_exclusions'], c['timely_false_quiet']),
                             (delivered, delivered))
        row[10] = 63
        hits, c = s.readings(row, 5, 1700, 1700, 63)
        self.assertFalse(any(hits))
        self.assertEqual((c['delivered'], c['issue_excluded'], c['issue_false_quiet']),
                         (1, 0, 0))


class Acceptance(unittest.TestCase):
    tag = 'single/256'

    def setUp(self):
        self.scores, self.joint, self.extra = (defaultdict(Counter) for _ in range(3))
        self.direct = self.tag+'/direct/'
        for name in ('bound', 'direct'):
            prefix = self.tag+'/'+name+'/'
            self.joint[prefix+'all']['primary'] = 250+int(name=='direct')
            for q,n in enumerate((4337, 760, 405, 352, 157, 77)):
                for suffix in ('', '/plain'):
                    self.scores[prefix+'q'+str(q)+suffix].update(
                        n=n, primary=(4*n+4)//5-int(name=='bound'), issue_excluded=n//20)

    def allowed(self):
        return s.gate(self.scores, self.joint, self.extra, self.tag)['accepted']

    def test_thresholds_in_both_controls(self):
        self.assertTrue(self.allowed())
        for suffix in ('', '/plain'):
            cell = self.scores[self.direct+'q5'+suffix]
            self.assertEqual((cell['primary'],cell['issue_excluded']), (62,3))
            cell['primary'] -= 1
            self.assertFalse(self.allowed())
            cell['primary'] += 1
            cell['issue_excluded'] += 1
            self.assertFalse(self.allowed())
            cell['issue_excluded'] -= 1

    def test_no_gain_in_one_phase_or_in_pairs(self):
        phase = self.scores[self.tag+'/bound/q5']
        phase['primary'] += 1
        self.assertFalse(self.allowed())
        phase['primary'] -= 1
        self.joint[self.direct+'all']['primary'] -= 1
        self.assertFalse(self.allowed())

    def test_each_new_harm_blocks_replacement(self):
        for field in ('timely_false_quiet', 'timely_exclusions'):
            self.scores[self.direct+'all'][field] += 1
            self.assertFalse(self.allowed())
            self.scores[self.direct+'all'][field] -= 1
        self.extra[self.tag]['gain'] = 1
        self.assertFalse(self.allowed())
