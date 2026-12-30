import itertools
import unittest

import phase_projection_check as m


class TestProjection(unittest.TestCase):
    def setUp(self):
        self.b = m.Binding(1, 2, 3, 4, 5, 6)
        self.o = m.Order(self.b, (4, 3, 6, 8, 7), (4, 8, 6, 3, 7))
        self.r = m.Receipt(self.o, 0, 1, 300000001, (False,)*7)

    def test_only_allowed_differences(self):
        base, *other = m.design(self.o)
        self.assertEqual(len(other), 7)
        for rows in other:
            self.assertEqual(sum(y for x, y in rows), sum(y for x, y in base))
            for i in [1, 3]:
                self.assertEqual(rows[i][1], base[i][1])

    def test_every_integer_linear_form_on_free_counts(self):
        base, *other = m.design(self.o)
        for a, b, c in itertools.product(range(-3, 4), repeat=3):
            def f(rows):
                return a*rows[0][1] + b*rows[2][1] + c*rows[4][1] - rows[3][1]
            r = self.r._replace(effects=tuple(f(x) != f(base) for x in other))
            self.assertEqual(m.evidence(r, self.o, 1), (False, not a == b == c))

    def test_one_coordinate_is_insufficient(self):
        for i in [3, 6]:
            r = self.r._replace(effects=tuple(k == i for k in range(7)))
            self.assertEqual(m.evidence(r, self.o, 1, True), (False, False))
            self.assertEqual(m.evidence(r, self.o, 1), (i == 3, i == 6))

    def test_audit_and_degenerate(self):
        self.assertEqual(len(m.design(self.o._replace(audit_codes=True))), 3)
        self.assertEqual(len(m.design(self.o._replace(audit_stock=True))), 6)
        o = self.o._replace(audit_codes=True, cache_totals=(0, 0, 6, 0, 0))
        self.assertEqual(len(m.design(o)), 1)
        self.assertEqual(m.evidence(m.Receipt(o, 1, 2, 4, ()), o, 3), (False, False))

    def test_different_binding(self):
        for k in m.Binding._fields:
            other = self.o._replace(binding=self.b._replace(**{k: 8}))
            self.assertIsNone(m.evidence(self.r, other, 2))

    def test_changed_obligation(self):
        for other in [self.o._replace(audit_codes=True),
                      self.o._replace(cache_totals=self.o.event_totals)]:
            self.assertIsNone(m.evidence(self.r, other, 2))

    def test_time_bounds(self):
        self.assertIsNotNone(m.evidence(self.r, self.o, m.LIMIT_NS))
        for t in (-1, 0, False, 2.0, m.LIMIT_NS+1):
            self.assertIsNone(m.evidence(self.r, self.o, t))
        self.assertIsNone(m.evidence(self.r._replace(expires=2), self.o, 2))
        self.assertIsNone(m.evidence(self.r._replace(started=2), self.o, 2))

    def test_malformed(self):
        for o in (None, (), self.o._replace(audit_stock=0),
                  self.o._replace(binding=self.b._replace(revision=True)),
                  self.o._replace(cache_totals=(4, 2)), self.o._replace(event_totals=(0,)*65)):
            with self.assertRaises(ValueError):
                m.design(o)
            self.assertIsNone(m.evidence(self.r, o, 2))
        for effects in (None, [False]*7, (False,)*6, (0,)*7, (False,)*8):
            self.assertIsNone(m.evidence(self.r._replace(effects=effects), self.o, 1))

    def test_restricted_only(self):
        for flags, result in [(None, 63), ((False, True), 63), (m.Evidence(0, 1), 63),
                              (m.Evidence(False, True), 32), (m.Evidence(True, False), 8),
                              (m.Evidence(False, False), 1), (m.Evidence(True, True), 63)]:
            self.assertEqual(m.hypothesis(flags), 63)
            self.assertEqual(m.hypothesis(flags, restricted=True), result)
