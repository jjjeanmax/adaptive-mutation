"""Passive line history controls, strict half-open cuts and evidence limits."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_line_size import ALL, BOUNDS, MAX_LINES, VIEWS, Decision, Line, LineSupport, describe


def lines(*sizes):
    return tuple(Line(i, i, v) for i, v in enumerate(sizes))


class Features(unittest.TestCase):
    def test_views_and_order(self):
        rows = lines(12, 4, 12, 6, 6)
        fields = describe(rows, 5)
        order = ((0, 0), (1, -1), (0, 1), (2, -1), (2, 0))
        self.assertEqual(VIEWS, ('count', 'coarse', 'exact', 'gaps', 'order', 'both'))
        self.assertEqual(fields, (5, (4, 3, 4, 3, 3), (12, 4, 12, 6, 6),
                                  (0,)*5, order, (order, (0,)*5)))

    def test_power_boundaries(self):
        values = (1, 2, 3, 4, 7, 8, 2**62-1, 2**62, 2**63-1)
        self.assertEqual(describe(lines(*values), 100)[1], (1, 2, 2, 3, 3, 4, 62, 63, 63))
        for value in (True, 1.0, -1, 0, 2**63):
            with self.subTest(value=value):
                self.assertIsNone(describe(lines(value), 1))

    def test_gap_and_age_at_boundaries(self):
        self.assertEqual(BOUNDS, (50_000_000, 100_000_000, 200_000_000))
        for i, boundary in enumerate(BOUNDS):
            for delta in (-1, 0, 1):
                gap = boundary + delta
                with self.subTest(gap=gap):
                    rows = (Line(0, 5, 11), Line(1, 5+gap, 11))
                    code = i + int(delta >= 0)
                    self.assertEqual(describe(rows, 5+2*gap)[3], (code, code))

    def test_receipt_not_occurrence_and_tie_order(self):
        rows = (Line(4, 6, 3), Line(0, 6, 8))
        self.assertEqual(describe(rows, 7)[3:5], ((0, 0), ((0, 0), (1, 1))))
        self.assertEqual(describe(rows[::-1], 7)[4], ((0, 0), (1, -1)))
        self.assertIsNone(describe(rows, 6))
        self.assertIsNone(describe(rows, 5))
        self.assertIsNotNone(describe((Line(0, 0, 1),), 1))

    def test_invalid_times_and_structure(self):
        for bad in ((Line(-1, 0, 1),), (Line(1, 0, 1),), (Line(0, True, 1),),
                    (Line(0., 0, 1),), (Line(0, 3, 1), Line(1, 2, 1)),
                    ((0, 0, 1),), list(lines(1)), (), None):
            with self.subTest(rows=bad):
                self.assertIsNone(describe(bad, 4))
        for cut in (None, True, 4., 0, -1):
            self.assertIsNone(describe(lines(1), cut))

    def test_exact_capacity(self):
        self.assertEqual(MAX_LINES, 64)
        self.assertIsNotNone(describe(lines(*range(1, 65)), 100))
        self.assertIsNone(describe(lines(*range(1, 66)), 100))

    def test_time_origin_and_order_preserving_transform(self):
        rows = lines(12, 4, 12, 6, 6)
        shift = 2**55 + 3
        shifted = tuple(Line(a+shift, b+shift, c) for a,b,c in rows)
        self.assertEqual(describe(rows, 100), describe(shifted, 100+shift))
        scaled = tuple(Line(a, b, 7*c*c+1) for a,b,c in rows)
        before, after = describe(rows, 100), describe(scaled, 100)
        self.assertEqual(before[3:], after[3:])
        self.assertNotEqual(before[1:3], after[1:3])


class Estimates(unittest.TestCase):
    def setUp(self):
        self.rows = lines(7, 8, 7)
        self.trust = dict(schema='service', complete=True)
        self.model = LineSupport('service', [(self.rows, 5, 3)])

    def test_unverified_history_overrides_known_example(self):
        for schema, flag in (('service', False), ('service', 1), ('service', None),
                             ('other', True), ('service ', True), (None, True)):
            with self.subTest(schema=schema, complete=flag):
                result = self.model.evaluate(self.rows, 5, schema=schema, complete=flag)
                self.assertEqual(result, (Decision(ALL, 'unverified_history'),)*len(VIEWS))

    def test_unseen_and_invalid(self):
        result = self.model.evaluate(lines(1, 2, 3, 4), 5, **self.trust)
        self.assertEqual(result, (Decision(63, 'unsupported'),)*len(VIEWS))
        for bad in ((), lines(1, 2, 3, 4, 5, 6), self.rows[::-1]):
            self.assertEqual(self.model.evaluate(bad, 5, **self.trust),
                             (Decision(63, 'invalid_history'),)*len(VIEWS))

    def test_change_in_order_and_size_equality(self):
        self.assertEqual(self.model.estimate(lines(70, 80, 70), 8, **self.trust),
                         Decision(8, 'observed'))
        for rows in (lines(8, 7, 8), lines(7, 8, 6), lines(7, 7, 7)):
            outputs = self.model.evaluate(rows, 5, **self.trust)
            self.assertEqual(outputs[0], Decision(8, 'observed'))
            self.assertEqual(outputs[4], Decision(63, 'unsupported'))
            self.assertEqual(outputs[4], self.model.estimate(rows, 5, **self.trust))

    def test_order_does_not_depend_on_intervals(self):
        later = tuple(Line(i, i*100_000_000, v) for i,v in enumerate((7, 8, 7)))
        outputs = self.model.evaluate(later, 500_000_000, **self.trust)
        self.assertEqual(outputs[4], Decision(8, 'observed'))
        self.assertEqual(outputs[3], Decision(63, 'unsupported'))
        self.assertEqual(outputs[5], Decision(63, 'unsupported'))

    def test_opposing_labels_preserved_without_majority_or_last_write(self):
        data = [(self.rows, 5, 0)] * 8 + [(self.rows, 5, 5), (lines(1, 2, 1), 4, 2)]
        for examples in (data, reversed(data)):
            model = LineSupport('service', examples)
            out = model.evaluate(self.rows, 5, **self.trust)
            self.assertEqual(out[2], Decision(33, 'observed'))
            self.assertEqual(out[4], Decision(37, 'observed'))
            self.assertEqual(model.estimate(self.rows, 5, **self.trust), out[4])

    def test_all_six_seen_distinct_from_unknown(self):
        model = LineSupport('service', [(self.rows, 5, i) for i in range(6)])
        self.assertEqual(model.estimate(self.rows, 5, **self.trust), Decision(63, 'observed'))
        self.assertEqual(model.estimate(lines(1), 5, **self.trust), Decision(63, 'unsupported'))
        with self.assertRaises(TypeError):
            model.banks[0][3] = 1

    def test_invalid_examples(self):
        for schema in (' ', '', False, None):
            with self.assertRaises(ValueError):
                LineSupport(schema, [(self.rows, 5, 0)])
        for data in ([], [(self.rows, 2, 0)], [((), 5, 1)]):
            with self.assertRaises(ValueError):
                LineSupport('service', data)
        for q in (-1, 6, False, 2.0):
            with self.assertRaises(ValueError):
                LineSupport('service', [(self.rows, 5, q)])


if __name__ == '__main__':
    unittest.main()
