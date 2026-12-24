"""No label or later records may enter the passive interval observer."""
from pathlib import Path
import sys
import unittest

import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_replay.survival_fit import target, metrics, original, BASE, SOURCES
from phase_survival import PairStream, LAG, ALL, Survival, WIDTH


def event(t):
    return dict(source='http', method='GET', status=200, bytes=120, occurred_s=t,
                received_s=t+.001, local_ref=(1, 2))


def model(best):
    return dict(columns=2*WIDTH+1, base=[12.*(i==best) for i in range(7)],
                temperature=1., threshold=.8, trees=[[[-1, 0., 0, 0, 0.]] for j in range(560)])


class Timing(unittest.TestCase):
    def test_change_at_both_boundaries_and_return(self):
        for ts in ([0., .2], [0., .35], [0., .25, .30]):
            self.assertEqual(target(ts, [1, 4, 1][:len(ts)], .2, .35), (1, 6))
        self.assertEqual(target([0., .199, .351], [1, 2, 1], .2, .35), (2, 2))

    def test_change_is_never_an_attack_label(self):
        for j in range(7):
            h = Survival(model(j))
            possible, p = h.score([0]*h.columns)
            self.assertEqual(possible, (j,) if j<6 else ALL)
            self.assertAlmostEqual(sum(p), 1.)
            self.assertEqual(h.score(None), (ALL, ()))

    def test_reject_bad_model(self):
        v = model(0)
        v['trees'][6][0][0] = 0
        with self.assertRaises(ValueError):
            Survival(v)

    def test_calibration_counts(self):
        true = np.arange(6)
        for calls in (true, np.full(6, 6)):
            worst, hit, f1 = metrics(true, np.array([0, 1, 2, 6, 4, 5]), calls, true == 0)
            self.assertEqual(worst, 0.)
            self.assertEqual(hit, 0.)
        self.assertEqual(metrics(true, true, true, true == 0), (0., 1., 1.))


class Paired(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = original(BASE)[:3]

    def test_three_ticks_and_isolation(self):
        pair = PairStream(*self.params)
        a, b = ('s','a'), ('s','b')
        for k in range(4, 8):
            t = k*.05
            _, _, z, item = pair.cut(a, t, [event(t-.01)], SOURCES)
            other = pair.cut(b, t, [], SOURCES)
            self.assertIsNone(other[-1])
            if k == 4:
                initial = z
            if k < 4 + LAG:
                self.assertIsNone(item)
        self.assertEqual(item, z+[1]+initial)
        pair.close(a)
        self.assertEqual(set(pair.past), {b})

    def test_interruption_forgets_prior(self):
        pair = PairStream(*self.params)
        a = ('s','a')
        pair.cut(a, .2, [event(.1)], SOURCES)
        self.assertIsNone(pair.cut(a, .25, [], dict(SOURCES, auth=False))[-1])
        self.assertNotIn(a, pair.past)
        self.assertEqual(pair.cut(a, .30, [event(.29)], SOURCES)[0], 'recovering')

    def test_future_not_read(self):
        with self.assertRaises(ValueError):
            PairStream(*self.params).cut(('s','a'), .2, [event(.199)], SOURCES)

    def test_no_current_data_means_no_joint_claim(self):
        pair = PairStream(*self.params)
        for k in range(4, 8):
            v = pair.cut(('s','a'), k*.05, [event(.01)] if k == 4 else [], SOURCES)
        self.assertIsNone(v[-1])


if __name__ == '__main__':
    unittest.main()
