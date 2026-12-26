"""Restricted decisions cannot be overwritten by the added forecast."""
import unittest

from phase_request_gap_policy import ALL, Observer, fill
from phase_request_resilient import Hint
from phase_request_series import Link
from test_phase_request_projected import create, item


class Fill(unittest.TestCase):
    def test_only_active_singleton_from_a_full_set(self):
        for old in range(1, ALL+1):
            for value in range(1, ALL+1):
                expected = value if old == ALL and value in (2,4,8,16,32) else old
                self.assertEqual(fill(old, value), expected)

    def test_preserve_old_pair(self):
        self.assertEqual(fill(3, 2), 3)
        self.assertEqual(fill(ALL, 2), 2)
        self.assertEqual(fill(ALL, 1), ALL)

    def test_passive_group(self):
        obs = create(Observer)
        a, = obs.begin(0, (Hint('0', 'a', 'GET', 1),), complete=True)
        self.assertEqual(a, (ALL,) * 7)
        self.assertTrue(obs.finish((Link('0','a'),)))
        b, = obs.begin(1, (item(1, 2, method='POST'),), complete=True)
        self.assertEqual(b[6], 2)
        self.assertEqual(b[2], ALL)
        self.assertTrue(obs.finish((Link('1','a'),)))

    def test_incomplete_stream_never_fills_an_answer(self):
        obs = create(Observer)
        for t in (0,1):
            self.assertEqual(obs.begin(t, (item(t),), complete=bool(t)), ((ALL,)*7,))
            self.assertFalse(obs.valid)
