"""Synthetic boundary cases for the independent r05 TEST audit."""
from math import log
from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit121 as a
import phase_dual as d

M = a.MS


def head(temp):
    leaf = [[-1, 0., 0, 0, 0.]]
    branch = [[0, 1., 1, 2, 0.], [-1, 0., 0, 0, 2.*log(5.)], *leaf]
    return dict(columns=1, base=[0.]*6, temperature=temp, threshold=.8,
                trees=[leaf, branch] + [leaf]*478)


class Audit(unittest.TestCase):
    def test_strict_snapshot_and_last_four(self):
        lanes = [[[i*M, 200] for i in range(184, 192)], []]
        tails = a.prefix(lanes, 4, [False, False])
        self.assertEqual(tails, [lanes[0][2:6], []])
        self.assertIsNone(a.rebuild([(180*M, 0)], a.prefix(lanes, 4, [False, True]), 200*M))
        self.assertEqual(len(a.rebuild([(180*M, 0)], tails, 200*M)), 142)

    def test_one_sided_coincidences_with_status_and_method(self):
        hist = [(20*M-1, 0), (20*M, 0), (30*M, 4), (30*M, 1),
                (30*M, 8), (30*M+1, 0), (51*M, 5)]
        tail = [[30*M, 201], [51*M, 403]]
        lane = a.client(tail, hist, 100*M)
        self.assertEqual(lane[:15], [2, 1, 1, 0, 0, 49, 1, -1, 0, 1, 70, 0, 21, 1, 1])
        self.assertEqual(tuple(lane), d.lane(tail, hist, 100*M))

    def test_ages_bounds_and_groups(self):
        hist = [(0, 4), (1, 3), (1100*M, 0), (1103*M, 1), (1123*M, 2),
                (1143*M+1, 10)]
        result = a.rebuild(hist, [[], []], 1200*M+1)
        self.assertEqual(result[3:5], [1200, -1])
        self.assertEqual(result[12+16+12:12+16+16], [3, 2, 1, 0])
        self.assertEqual(result[12+32+12:12+32+16], [4, 2, 2, 1])
        self.assertIsNotNone(a.rebuild([(0, 0)], [[], []], 200*M))
        self.assertIsNone(a.rebuild([(0, 0)], [[], []], 200*M+1))

    def test_post_receipt_only_and_lane_order(self):
        lanes = [[[165*M, 201]], [[189*M, 401]]]
        records = [dict(source='http', status=200, method='GET', occurred_s=.16, received_s=.18),
                   dict(source='http', status=403, method='POST', occurred_s=.188, received_s=.2)]
        model = d.Evidence()
        for i in range(2):
            tick = i+4
            packet = a.f.snapshot(lanes, tick*50*M, [False]*2)
            actual = model.cut(('s','t'), tick, records[i:i+1], packet, i == 1)
            history = [(round(e['occurred_s']*1e9), a.symbol(e)) for e in records[:i+1]]
            rebuilt = a.rebuild(history, lanes[::-1], tick*50*M)
            self.assertEqual(actual, rebuilt)
            self.assertEqual(rebuilt[5], -1 if i == 0 else 62)
        self.assertFalse(model.state)

    def test_both_target_edges(self):
        record = dict(truth=[dict(time_s=t, state=q) for t, q in
                             [(0., 0), (.2, 1), (.225, 2), (.226, 3)]])
        self.assertEqual(a.labels([record], [(0, 1., 4)]).tolist(), [[0, 2]])

    def test_temperature_and_left_tie(self):
        x = np.array([[1], [2]])
        p = a.predict(head(2.), x)
        self.assertAlmostEqual(p[0, 1], .5)
        self.assertTrue(np.allclose(p[1], np.ones(6)/6))
        self.assertAlmostEqual(a.predict(head(1.), x)[0, 1], 5./6)
        with self.assertRaises(ValueError):
            a.predict(head(0.), x)

    def test_threshold_and_drift(self):
        p = np.array([[.8, .2, 0, 0, 0, 0], [.21, .79, 0, 0, 0, 0]])
        result = a.summarize(p, np.array([[0, 1], [1, 0]]))
        self.assertEqual(result['unresolved_eligible'], 1)
        self.assertEqual(result['request']['right80'], 1)
        self.assertEqual(result['use']['wrong80'], 1)
        with self.assertRaises(ValueError):
            a.compare(result, dict(result, unresolved_eligible=2))


if __name__ == '__main__':
    unittest.main()
