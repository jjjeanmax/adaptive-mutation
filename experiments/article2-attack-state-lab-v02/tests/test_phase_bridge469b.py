import unittest

from phase_bridge469b import Bridge
from phase_pending467b import build
from phase_handoff469 import Machine


class HandoffTest(unittest.TestCase):
    def setUp(self):
        m = Machine(build([[('G', 200, 0), ('R', 200, 0)]])[0])
        self.b = Bridge(m, (1, 2), (0,))
        self.k = self.b.key

    def test_reverse(self):
        self.assertFalse(self.b.observe(self.k, 4, 'cancelled'))
        self.assertFalse(self.b.freeze(self.k, (4, 5)))
        self.assertFalse(self.b.observe(self.k, 4, 'cancelled'))
        self.assertTrue(self.b.observe(self.k, 5, 'complete'))
        self.assertFalse(self.b.freeze(self.k, (5, 4)))
        with self.assertRaises(ValueError):
            self.b.begin(self.k, 4, 'R')

    def test_wrong_job(self):
        self.b.freeze(self.k, (4,))
        for key in ((1, 3), (2, 2), None, (True, 2)):
            self.assertFalse(self.b.observe(key, 4, 'complete'))
            self.assertFalse(self.b.freeze(key, ()))
            with self.assertRaises(ValueError):
                self.b.begin(key, 4, 'R')
        self.assertFalse(self.b.observe(self.k, 8, 'complete'))
        self.assertFalse(self.b.lane.closed)

    def test_request_in_flight(self):
        self.assertFalse(self.b.freeze(self.k, (4,)))
        self.assertTrue(self.b.begin(self.k, 4, 'R'))
        self.assertFalse(self.b.observe(self.k, 4, 'complete'))
        self.assertFalse(self.b.lane.closed)
        self.assertTrue(self.b.finish(None))
        self.assertTrue(self.b.lane.closed)

    def test_no_work(self):
        self.assertTrue(self.b.freeze(self.k, ()))
        self.assertFalse(self.b.freeze(self.k, ()))

    def test_manifest(self):
        for tickets in ((4, 4), (True,), (-1,), [1], None):
            with self.assertRaises(ValueError):
                self.b.freeze(self.k, tickets)
        self.b.freeze(self.k, (1, 2))
        with self.assertRaises(ValueError):
            self.b.freeze(self.k, (1,))
        with self.assertRaises(ValueError):
            self.b.begin(self.k, 3, 'R')

    def test_no_evidence(self):
        for state in (None, 'pending', 'refused', 'active', 'unknown'):
            self.assertFalse(self.b.observe(self.k, 4, state))
        self.assertFalse(self.b.freeze(self.k, (4,)))
        self.assertFalse(self.b.lane.closed)
        self.assertTrue(self.b.observe(self.k, 4, 'cancelled'))


if __name__ == '__main__':
    unittest.main()
