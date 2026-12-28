import unittest

from phase_request_decision_counter import ALL, LIMIT, DecisionCounter


class TestDecisionCounter(unittest.TestCase):
    def test_order_and_binding(self):
        counter = DecisionCounter(7, iter((20, 25, 30, 36)).__next__)
        self.assertEqual(counter.record(8, 1, 0, 49, 18), (49, 20, 25))
        for bad in ((8, 1, 25, 1, 26), (10, 2, 25, 1, 26), (9, 3, 25, 1, 26),
                    (9, 2, 24, 1, 26), (9, 2, 25, 1, 24)):
            with self.assertRaises(ValueError):
                counter.record(*bad)
        self.assertEqual(counter.record(9, 2, 25, 8, 26), (8, 30, 36))
        self.assertEqual((counter.totals[49], counter.totals[8], sum(counter.totals)), (1, 1, 2))

    def test_expired_at_boundary(self):
        counter = DecisionCounter(clock=iter((LIMIT, LIMIT + 1)).__next__)
        self.assertEqual(counter.record(1, 1, 0, 1, 0), (ALL, LIMIT, LIMIT + 1))
        self.assertEqual(counter.totals[ALL], 1)

    def test_crossed_during_increment(self):
        counter = DecisionCounter(clock=iter((LIMIT - 1, LIMIT)).__next__)
        self.assertEqual(counter.record(1, 1, 0, 1, 0), (1, LIMIT - 1, LIMIT))

    def test_bad_values_cannot_consume_slot(self):
        counter = DecisionCounter(clock=lambda: 10)
        for mask in (False, 0, 64, 2.0, -4):
            with self.assertRaises(ValueError):
                counter.record(1, 1, 0, mask, 1)
        with self.assertRaises(ValueError):
            counter.record(1, 1, 0, 4, 11)
        self.assertEqual(counter.record(1, 1, 0, 4, 10), (4, 10, 10))
        self.assertEqual(sum(counter.totals), 1)
