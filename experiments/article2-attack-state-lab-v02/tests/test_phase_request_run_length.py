"""Causal request lengths with simultaneous intake and changing keys."""
import unittest

from phase_request_series import Intake, Query, Link, Model as Base
from phase_request_series_boundary import Model as Parent
from phase_request_recurrence import Model
from phase_request_run_length import Observer, Observation


def reader():
    parent = Parent([{}]*3, [500000]*3)
    return Observer(Base([{}]*3, [500000]*3), Model(parent, {}, 500000))


def call(n, key='a', method='GET'):
    return Intake(Query(str(n), key, n, method), n % 3)


def step(obs, tick, *items, after=None):
    out = obs.begin(tick, items, complete=True)
    links = tuple(Link(x.query.request, (after or {}).get(x.query.request, x.query.before))
                  for x in items)
    if not obs.finish(links[::-1]):
        raise AssertionError('unexpected rejection')
    return tuple(x.longest for x in out)


class TestRunLength(unittest.TestCase):
    def test_exact_threshold_and_no_successor_for_q5(self):
        limits = (1, 2, 3, 4, 5)
        for q, expected in enumerate((7, 13, 25, 49, 33), 1):
            self.assertEqual(Observation(1 << q, q-1).widened(limits), 1 << q)
            for n in (q, q+1, 100):
                self.assertEqual(Observation(1 << q, n).widened(limits), expected)
        for original in range(1, 64):
            if original == 1 or original.bit_count() > 1:
                self.assertEqual(Observation(original, 100).widened(limits), original)

    def test_invalid_limits(self):
        for bad in ((), (1,)*4, (1,)*6, (0,)*5, (True,)*5, (0.5,)*5):
            with self.assertRaises(ValueError):
                Observation(2, 1).widened(bad)

    def test_count_is_per_lineage_and_not_capped_at_history_depth(self):
        obs = reader()
        for i in range(12):
            self.assertEqual(step(obs, i**4, call(i), call(i+20, 'b', 'POST')), (i+1, i+1))
        self.assertEqual(step(obs, 10**8, call(41, method='POST'), call(42, 'b', 'POST')), (1, 13))

    def test_tied_calls_do_not_inform_each_other_and_both_orders_survive(self):
        for reverse in (False, True):
            obs = reader()
            step(obs, 1, call(1))
            group = (call(2), call(3, method='POST'))
            got = step(obs, 2, *(group[::-1] if reverse else group))
            self.assertEqual(got[::-1] if reverse else got, (2, 1))
            self.assertEqual(step(obs, 3, call(4), call(5, method='POST')), (2, 2))

    def test_simultaneous_rotation_only_extends_next_group(self):
        obs = reader()
        step(obs, 0, call(1))
        got = step(obs, 1, call(2, 'b'), call(3), after={'3':'b', '2':'c'})
        self.assertEqual(got, (1, 2))
        self.assertEqual(step(obs, 2, call(4, 'c')), (4,))
        self.assertEqual(obs.begin(3, (call(5),), complete=True), (Observation(),))
        self.assertFalse(obs.valid)
        self.assertFalse(obs.runs)

    def test_transition_retires_old_key_last(self):
        obs = reader()
        step(obs, 0, call(1), call(2, method='POST'), after={'2':'b'})
        self.assertEqual(step(obs, 1, call(3, 'b'), call(4, 'b', 'POST')), (1, 2))

    def test_incomplete_group_clears_length(self):
        obs = reader()
        step(obs, 0, call(1))
        self.assertEqual(obs.begin(1, (call(2),), complete=False), (Observation(),))
        self.assertFalse(obs.valid)
        self.assertFalse(obs.runs)


if __name__ == '__main__':
    unittest.main()
