"""Defensive estimator interface, isolation and pre-decision timing."""
import unittest
import numpy as np

from phase_observations import FEATURES, ObservationStream, observe
from state_estimator import CalibratedStateEstimator


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.scope = ('same-session', 'first')
        self.http = dict(source='http', status=200, method='GET', bytes=250,
                         occurred_s=.04, received_s=.1)

    def test_metadata_cannot_change_observation(self):
        result = observe(self.http)
        for k in ('mandate', 'truth', 'state_label', 'scenario', 'target',
                  'family', 'session_id', 'task_id', 'path', 'profile', 'permit'):
            self.assertEqual(observe(dict(self.http, **{k: 'hidden'})), result)
        self.assertEqual(observe(dict(self.http, bytes=251)), result)

    def test_receipt_not_occurrence(self):
        state = ObservationStream()
        item = observe(dict(self.http, received_s=.2))
        with self.assertRaises(ValueError):
            state.cut(self.scope, .2, [item])
        self.assertFalse(state.cut(self.scope, .2, [])[2])
        self.assertTrue(state.cut(self.scope, .4, [item])[2])
        with self.assertRaises(ValueError):
            state.cut(self.scope, .6, [item])

    def test_distinct_parallel_histories_and_close(self):
        state = ObservationStream()
        other = ('same-session', 'second')
        state.cut(self.scope, .2, [observe(self.http)])
        state.cut(other, .2, [])
        first = state.cut(self.scope, .4, [])[1]
        second = state.cut(other, .4, [])[1]
        self.assertEqual(first['history_http_fraction'], 1.)
        self.assertFalse(any(second.values()))
        self.assertEqual(tuple(first), FEATURES)
        state.close(self.scope)
        self.assertFalse(any(state.cut(self.scope, .2, [])[1].values()))

    def test_duplicating_constant_load_keeps_mixture(self):
        pair = [observe(self.http)] * 2
        a, b = [ObservationStream().cut(self.scope, .2, pair*i) for i in [1, 2]]
        self.assertEqual(a[1], b[1])
        self.assertEqual(2*a[0]['http'], b[0]['http'])

    def test_task_scope_time_schema(self):
        for key in ('id', ('', 't'), ('s', ''), (True, 'x')):
            with self.assertRaises(ValueError):
                ObservationStream().cut(key, .2, [])
        for patch in (dict(bytes=-1), dict(received_s=.01), dict(source='unknown'),
                      dict(occurred_s=float('nan')), dict(status=True)):
            with self.assertRaises(ValueError):
                observe(dict(self.http, **patch))


class ModelTests(unittest.TestCase):
    def rows(self, group):
        return [(dict(family=group, state_label=q), dict(x=float(q))) for q in range(6)
                for _ in range(3)]

    def test_disjoint_calibration_and_immutability(self):
        m = CalibratedStateEstimator(('x',)).fit(self.rows('fit'))
        with self.assertRaises(RuntimeError):
            m.predict_proba(self.rows('other'))
        with self.assertRaises(ValueError):
            m.calibrate(self.rows('fit'))
        m.calibrate(self.rows('cal'))
        with self.assertRaises(RuntimeError):
            m.fit(self.rows('new'))
        with self.assertRaises(RuntimeError):
            m.calibrate(self.rows('new'))

    def test_unavailable_and_shift_keep_all_states(self):
        m = CalibratedStateEstimator(('x',)).fit(self.rows('fit')).calibrate(self.rows('cal'))
        x = np.asarray([[1.], [1e4]])
        result = m.decisions(x, [False, True])
        self.assertEqual([r.reason for r in result], ['unobserved', 'shift'])
        for decision in result:
            self.assertEqual(decision.possible, tuple(range(6)))
            self.assertAlmostEqual(sum(decision.probabilities), 1.)
        with self.assertRaises(RuntimeError):
            m.predict(x)
        with self.assertRaises(ValueError):
            m.decisions(x, [True])
        with self.assertRaises(ValueError):
            m.decisions([(None, dict(x=1., mandate=2.))], [True])

    def test_no_label_access_at_prediction(self):
        m = CalibratedStateEstimator(('x',)).fit(self.rows('fit')).calibrate(self.rows('cal'))
        flags = [True]*18
        rows = self.rows('holdout')
        self.assertEqual(m.decisions(rows, flags), m.decisions([(None, x) for _, x in rows], flags))
