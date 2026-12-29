import unittest

from phase_response_context import (
    AFTER, DUE, UNKNOWN, WAIT, Counts, ResponseLane, ResponseModel, keys, symbol,
)


class ContextTest(unittest.TestCase):
    def test_unknown_method_is_distinct_from_get_and_post(self):
        codes = [symbol(m, s) for m in (-1, 0, 1) for s in (200, 401, 404, 0)]
        self.assertEqual(codes, list(range(12)))
        self.assertEqual(symbol(1, 401), symbol(1, 403))
        self.assertEqual(symbol(0, 500), symbol(0, 0))
        for pair in ((True, 200), (2, 200), (0, 99), (1, 600), (0, False)):
            self.assertRaises(ValueError, symbol, *pair)

    def test_suffix_keys_do_not_mix_modes(self):
        history = bytes(range(8)) * 2
        expected = [bytes([AFTER]), *[bytes([AFTER]) + history[-n:]
                                       for n in (1, 2, 4, 8, 16)]]
        self.assertEqual(list(keys(history, AFTER)), expected)
        self.assertTrue(set(expected).isdisjoint(keys(history, 0)))

    def test_counts_are_snapshots_and_smoothing_starts_uniform(self):
        counts = Counts()
        counts.update([4, 5], 0, 3)
        counts.update([8, 5], 0, 4)
        table = counts.export()
        counts.update([4, 5], 0, 1)
        model = ResponseModel(table)
        self.assertEqual(table['00'], [0, 0, 0, 1, 1, 0])
        table['00'][3] = 10000
        probs = [1 / 6] * 6
        for labels in ((3, 4), (3, 4), (3,)):
            probs = [(8 * p + (q in labels)) / (8 + len(labels))
                     for q, p in enumerate(probs)]
            self.assertAlmostEqual(sum(probs), 1)
        self.assertEqual(model.predict([4, 5], 0), (UNKNOWN, round(probs[3] * 10000)))
        self.assertEqual(model.predict([4, 5], AFTER), (UNKNOWN, 1667))

    def test_decision_precedes_confidence_rounding(self):
        for votes, expected in ((95002, UNKNOWN), (95007, 2)):
            model = ResponseModel({'01': [100000 - votes, 0, votes, 0, 0, 0]})
            self.assertEqual(model.predict([4, 8], 1), (expected, 9500))

    def test_reject_malformed_bins(self):
        good = [1, 0, 0, 0, 0, 0]
        for raw in ('', '03', '000c', '00040404'):
            self.assertRaises(ValueError, ResponseModel, {raw: good})
        for row in ([0] * 6, good[:-1], [True] * 6, [-1] + good[1:]):
            self.assertRaises(ValueError, ResponseModel, {'00': row})


class LaneTest(unittest.TestCase):
    def setUp(self):
        self.model = ResponseModel({'00': [0, 0, 0, 1000, 0, 0],
                                    '01': [0, 1000, 0, 0, 0, 0],
                                    '02': [0, 0, 0, 0, 0, 1000]})
        self.lane = ResponseLane(self.model)

    def submit(self):
        self.lane.enter(1, 0)
        return self.lane.returned(2, 1, 200)

    def test_two_completed_calls_required_even_with_high_confidence(self):
        self.assertEqual(self.lane.enter(1, 0)[0], UNKNOWN)
        self.lane.returned(2, 1, 200)
        self.assertEqual(self.lane.enter(3, 1)[0], UNKNOWN)
        ticket = self.lane.returned(4, 3, 404)
        self.assertEqual(self.lane.alarm(4 + WAIT, ticket)[0], 5)
        self.assertEqual(self.lane.enter(5 + WAIT, 0)[0], 3)

    def test_only_completed_pairs_reach_model_and_history_is_bounded(self):
        seen = []

        class Capture:
            def predict(self, history, mode):
                seen.append((tuple(history), mode))
                return UNKNOWN, 1667

        lane = ResponseLane(Capture())
        history = []
        for i in range(20):
            lane.enter(2 * i, i % 2)
            self.assertEqual(seen[-1], (tuple(history[-16:]), i % 2))
            code = (200, 401, 404)[i % 3]
            ticket = lane.returned(2 * i + 1, 2 * i, code)
            history.append(symbol(i % 2, code))
        lane.alarm(39 + WAIT, ticket)
        self.assertEqual(seen[-1], (tuple(history[-16:]), AFTER))

    def test_alarm_window_is_half_open_and_single_use(self):
        self.assertEqual((WAIT, DUE), (20_000_000, 250_000_000))
        ticket = self.submit()
        self.assertIsNone(self.lane.alarm(2 + WAIT - 1, ticket))
        self.assertEqual(self.lane.alarm(2 + WAIT, ticket)[0], UNKNOWN)
        self.assertIsNone(self.lane.alarm(2 + WAIT, ticket))
        for offset, expired in ((DUE - 1, False), (DUE, True), (DUE + 1, True)):
            self.lane = ResponseLane(self.model)
            ticket = self.submit()
            self.assertEqual(self.lane.alarm(2 + offset, ticket) is None, expired)

    def test_foreign_ticket_does_not_consume_current_ticket(self):
        ticket = self.submit()
        other = ResponseLane(self.model)
        other.enter(1, 0)
        foreign = other.returned(2, 1, 200)
        for bad in (None, foreign):
            self.assertIsNone(self.lane.alarm(2 + WAIT, bad))
        self.assertIsNotNone(self.lane.alarm(2 + WAIT, ticket))

    def test_new_call_invalidates_prior_alarm(self):
        old = self.submit()
        self.lane.enter(3, 1)
        self.assertIsNone(self.lane.alarm(2 + WAIT, old))
        new = self.lane.returned(3 + WAIT, 3, 200)
        self.assertIsNone(self.lane.alarm(3 + 2 * WAIT, old))
        self.assertEqual(self.lane.alarm(3 + 2 * WAIT, new)[0], 5)

    def test_cancel_is_terminal(self):
        ticket = self.submit()
        self.lane.cancel()
        self.assertRaises(ValueError, self.lane.alarm, 2 + WAIT, ticket)
        self.assertRaises(ValueError, self.lane.enter, 3 + WAIT, 0)

    def test_bad_return_permanently_invalidates_lane(self):
        for row in ((5, 2, 200), (1, 1, 200), (5, True, 200), (5, 1, 600)):
            lane = ResponseLane(self.model)
            lane.enter(1, 0)
            self.assertRaises(ValueError, lane.returned, *row)
            self.assertRaises(ValueError, lane.returned, 6, 1, 200)
            self.assertRaises(ValueError, lane.enter, 7, 0)

    def test_return_without_admission_or_overlapping_admissions(self):
        self.assertRaises(ValueError, self.lane.returned, 2, 1, 200)
        lane = ResponseLane(self.model)
        lane.enter(1, 1)
        self.assertRaises(ValueError, lane.enter, 2, 0)
        self.assertRaises(ValueError, lane.returned, 3, 1, 200)

    def test_clock_rollback_invalidates_even_a_matching_ticket(self):
        ticket = self.submit()
        self.assertRaises(ValueError, self.lane.alarm, 1, ticket)
        self.assertRaises(ValueError, self.lane.alarm, 2 + WAIT, ticket)
