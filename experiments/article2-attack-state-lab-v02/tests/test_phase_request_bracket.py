"""Causal inputs and per-trial support for position-based phase refinement."""
import unittest

from phase_request_bracket import ARMS, Bracket, Cohort, context, position
from phase_request_handler_history import COUNT
from phase_request_return_rank import History


def key(n):
    return (0, 0, 1, 0, n)


def table(*steps):
    return {key(n): (3, 8, 8) for n in steps}


class ContextTests(unittest.TestCase):
    def test_tail_flags_and_last_result_on_this_service(self):
        events = ((0, 1, 0), (1, 2, COUNT-1), (0, 0, 0), (0, 2, COUNT))
        self.assertEqual(context(events, 'GET', 0), (0, 1, 0, 1, 3))
        self.assertEqual(context(events, 'POST', 1), (1, 1, 2, 1, 1))
        self.assertEqual(context(events, 'GET', 2), (0, 1, -1, 1, 3))
        self.assertEqual(context(events[:1], 'GET', 0), (0, 0, 1, 0, 2))
        self.assertEqual(context((), 'POST', 5), (1, 0, -1, 0, 1))

    def test_context_limit(self):
        row = ((1, 0, 0),)
        self.assertEqual(context(row*48, 'POST', 0), (1, 0, 0, 0, 49))
        with self.assertRaises(ValueError):
            context(row*49, 'POST', 0)

    def test_invalid_inputs(self):
        for verb, site in [('UNKNOWN', 0), ('GET', -1), ('POST', '1')]:
            with self.assertRaises(ValueError):
                context((), verb, site)
        for row in ((2, 1, 0), (1, 3, 0), (1, 1, -1)):
            with self.assertRaises(ValueError):
                context((row,), 'POST', 0)

    def test_equal_but_invalid_boolean_or_float_cannot_reuse_cache(self):
        context(((1, 1, 1),), 'GET', 1)
        for row, service in (((True, 1, 1), 1), ((1, True, 1), 1), ((1, 1, True), 1),
                             ((1, 1, 1), True), ((1.0, 1, 1), 1), ((1, 1, 1), 1.0)):
            with self.assertRaises(ValueError):
                context((row,), 'GET', service)

    def test_clock_cut_and_pending(self):
        h = History(((0, 1, 0),), 40)
        for t in (39, 40, 250000041):
            self.assertEqual(position(h, t, 'GET', 0), (0, 0, -1, 0, 1))
        self.assertEqual(position(h, 250000040, 'GET', 0), key(2))
        for pending in (-1, 200):
            self.assertIsNone(position(h._replace(pending=pending), 41, 'GET', 0))


class CohortTests(unittest.TestCase):
    def test_repeated_loss_modes_contribute_one_trial_per_position(self):
        cohort = Cohort()
        for _ in range(5):
            cohort.add(0, key(4), 3, 8)
        cohort.add(0, key(4), 0, 3)
        cohort.add(0, key(5), 3, 8)
        cohort.add(7, key(4), 3, 24)
        self.assertEqual(dict(cohort.summary()), {key(4): (2, 9, 27), key(5): (1, 8, 8)})

    def test_no_trial_borrowing_across_partitions(self):
        exact = table(1, 2, 3)
        for n in range(3):
            sparse = dict(exact)
            sparse[key(2)] = (n, 8, 8)
            for train, validation in ((exact, sparse), (sparse, exact)):
                self.assertEqual(Bracket(train, validation, {}).evidence(key(2)), (0, 0, 0))
        self.assertEqual(Bracket(exact, exact, {}).evidence(key(2)), (8, 8, 8))

    def test_invalid_training_targets(self):
        for t, q, mask in ((-1, 3, 8), (True, 3, 8), (0, -1, 8), (0, 6, 8),
                           (0, 3, 2), (0, 3, 0), (0, 3, 72), (0, 0, True)):
            with self.assertRaises(ValueError):
                Cohort().add(t, key(2), q, mask)


class DecisionTests(unittest.TestCase):
    def test_endpoints_require_only_valid_neighbors(self):
        t = table(1, 2, 48, 49)
        model = Bracket(t, t, {})
        for n in (1, 49):
            self.assertEqual(model.evidence(key(n)), (8, 8, 8))
        for n in (2, 48):
            self.assertEqual(model.evidence(key(n)), (8, 8, 0))

    def test_wrong_flag_or_missing_either_neighbor(self):
        for n in (3, 5):
            t = table(3, 4, 5)
            del t[key(n)]
            t[(0, 1, 1, 0, n)] = (30, 8, 8)
            self.assertEqual(Bracket(t, t, {}).evidence(key(4)), (8, 8, 0))

    def test_progressive_checks(self):
        self.assertEqual(ARMS, ('base', 'branch', 'own', 'position', 'horizon', 'bracket'))
        for n, value, expected in (
                (4, (3, 8, 8), (9, 8, 8, 8, 8, 8)),
                (4, (3, 1, 1), (9, 8, 8, 9, 9, 9)),
                (4, (3, 8, 9), (9, 8, 8, 8, 9, 9)),
                (3, (3, 8, 9), (9, 8, 8, 8, 8, 9)),
                (5, (3, 1, 1), (9, 8, 8, 8, 8, 9))):
            train, val = table(3, 4, 5), table(3, 4, 5)
            val[key(n)] = value
            for x, y in ((train, val), (val, train)):
                b = Bracket(x, y, {('s',): 8})
                self.assertEqual(b.answers(9, (1, 8), 1, [(('s',), key(4))]), expected)

    def test_all_possible_histories_must_agree(self):
        t = table(3, 4, 5)
        b = Bracket(t, t, {'s': 8, 'ambiguous': 9})
        for samples in ([], [('unknown', key(4))], [('s', key(4)), ('ambiguous', key(4))]):
            self.assertEqual(b.answers(9, (8, 1), 0, iter(samples)), (9, 8, 9, 9, 9, 9))
        for pos in (None, key(7)):
            self.assertEqual(b.answers(9, (8, 1), 0, [('s', key(4)), ('s', pos)]),
                             (9, 8, 8, 9, 9, 9))

    def test_ineligible_decision_does_not_consume_history(self):
        b = Bracket({}, {}, {})
        for base, linked, pair in ((9, None, (8, 1)), (1, 0, (8, 1)), (63, 0, (8, 1)),
                                   (9, 0, (0, 1)), (9, 0, (4, 1)), (9, 0, (9, 1))):
            self.assertEqual(b.answers(base, pair, linked, None), (base,)*6)

    def test_copy_and_freeze_learning_results(self):
        t, own = table(3, 4, 5), {'s': 8}
        b = Bracket(t, t, own)
        t.clear()
        own.clear()
        self.assertEqual(b.answers(9, (8, 1), 0, [('s', key(4))]), (9, 8, 8, 8, 8, 8))
        for mapping in (b.own, b.support):
            with self.assertRaises(TypeError):
                mapping[key(4)] = 9


if __name__ == '__main__':
    unittest.main()
