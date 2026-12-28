import unittest

import phase_request_return_rank as r


def leaf(weights):
    return [[-1, *weights]]


class ReturnTest(unittest.TestCase):
    def test_order_and_relative_ties(self):
        h = r.History((), 5, 0, 7, (2, 4, 4, 6))
        other = r.History((), 4, 0, 5)
        self.assertEqual(r.rank(h, other, 11, 1), (4, 1, 2, 2))
        self.assertEqual(r.rank(h, other, 11, 10), (4, 0, 4, 1))
        self.assertEqual(r.rank(h, other, 7, 1), r.PAD)
        self.assertEqual(r.rank(h, other, 6+r.GAP, 1), r.PAD)
        self.assertEqual(r.rank(h._replace(received=4), other, 11, 1), r.PAD)

    def test_same_tick_group_preserved_only_for_the_next_decision(self):
        h = r.History()
        first = r.advance(h, 6, (1, 1, 3), 0)
        second = r.advance(first, 6, (0, 1, 2), 0)
        self.assertEqual(r.previous(second, 6), ())
        self.assertEqual(r.previous(second, 7), ((1, 1, 3), (0, 1, 2)))
        self.assertEqual(second.pauses, ())

    def test_past_only(self):
        t = r.Histories()
        self.assertEqual(t.issue(5, 'GET', 1, 2), ((r.History(), r.History()),))
        self.assertTrue(t.close(200))
        self.assertTrue(t.returned(7, 1, 200))
        state, = t.issue(10, 'GET', 2, 1)
        self.assertEqual(r.rank(state[1], state[0], 10, 1), (0, 0, 0, -1))
        self.assertTrue(t.close(None))
        self.assertTrue(t.returned(11, 1, 404))
        state, = t.issue(13, 'POST', 0, 3)
        self.assertEqual(state[1].pauses, (3,))
        self.assertEqual(state[1].history[-1][1], 0)
        self.assertEqual(state[1].received, 11)
        self.assertFalse(t.issue(14, 'GET', 2, 1))
        self.assertTrue(t.reason)

    def test_ambiguous_feedback(self):
        t = r.Histories()
        for i in (0, 1):
            t.issue(i, 'GET', i, 1)
            t.close(200)
        self.assertTrue(t.returned(2, 1, 200))
        self.assertEqual(len(t.states), 2)
        self.assertFalse(t.returned(2, 0, 200))
        self.assertFalse(t.issue(3, 'GET', 1, 1))
        t = r.Histories(capacity=1)
        t.issue(0, 'GET', 0, 1)
        self.assertFalse(t.close(200))
        self.assertEqual(t.reason, 'capacity')

    def test_coverage_and_ties(self):
        self.assertEqual(r.quantile([]), r.SCALE)
        self.assertEqual(r.quantile(list(range(20))), 18)
        self.assertEqual(r.quantile(list(range(19))), 18)
        scores = ((50, 50, 0, 0, 0, 0), (0, 0, 60, 35, 3, 2))
        self.assertEqual(r.region(scores, [0]*6), 7)
        self.assertEqual(r.region(scores, [0, 0, 0, 25, 0, 0]), 15)
        self.assertEqual(r.region((), [0]*6), r.ALL)
        self.assertEqual(r.region(scores, [0]*5), r.ALL)

    def test_symmetric_estimate_and_loss(self):
        phase = [[0, 1, 1, 2], [-1, r.SCALE, 0, 0, 0, 0, 0],
                 [-1, 0, 0, 0, r.SCALE, 0, 0]]
        model = dict(phase=phase, owner=leaf([500000, 500000]),
                     threshold=50, cuts=[50]*6, lookup=[63]*7)
        estimator = r.Phase(model, [[r.WIDTH, 1, 1, 2], [-1, r.SCALE, 0],
                                    [-1, 0, r.SCALE]])
        x = r.signature((), 'GET', 0, 2)+r.PAD
        y = r.signature((), 'POST', 0, 3)+(2, 0, 0, 1)
        for opts in ({(x, y)}, {(y, x)}):
            self.assertEqual(estimator.estimate(opts, 2), 8)
            self.assertEqual(estimator.estimate(opts, 2, use_rank=False), r.ALL)
            self.assertEqual(estimator.estimate(opts, 0), r.ALL)
        self.assertEqual(estimator.estimate(set(), 2), r.ALL)
        self.assertEqual(estimator.estimate({(None, y)}, 3), 8)
        self.assertEqual(estimator.estimate({(x, None), (None, y)}, 2), 9)
