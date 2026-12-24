from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect124
from phase_invocation import Invocation, DUE_NS
from phase_use import Observation, Views, estimate, current
from test_verify_use124 import examples


class UseChecks(unittest.TestCase):
    def setUp(self):
        self.owner = Invocation('s', 'a', 1, 'u')
        self.event = Observation(self.owner, (2,)*4 + (0,)*12, 11, True)

    def test_domain(self):
        for row in examples():
            key = Invocation(*row['id'])
            obs = Observation(key, tuple(row['reads']), 11, True)
            v = estimate(key, row['w'], row['r'], obs, 12)
            self.assertEqual(list(v.phases), row['phases'])
            self.assertEqual(list(v.union), row['union'])

    def test_scope_and_order(self):
        for field, value in (('session', 'z'), ('task', 'b'), ('call', 'v'),
                             ('serial', 2), ('serial', True)):
            bad = self.event._replace(key=self.owner._replace(**{field: value}))
            self.assertEqual(estimate(self.owner, 4, 1, bad, 12), Views())
        for at in (0, 10, 11 + DUE_NS, False, None):
            self.assertEqual(estimate(self.owner, 4, 1, self.event, at), Views())
        v = estimate(self.owner, 4, 1, self.event, 11)
        self.assertEqual(v, Views((3,), (0, 3)))
        self.assertEqual(current(v, 11, 10 + DUE_NS), v)
        self.assertEqual(current(v, 11, 11 + DUE_NS), Views())

    def test_incomplete(self):
        for obs in (None, self.event._replace(complete=False), self.event._replace(cut=True),
                    self.event._replace(reads=(1,)*15), self.event._replace(reads=(True,)*16),
                    self.event._replace(reads=(0,)*16), self.event._replace(reads=(2,)*16)):
            self.assertEqual(estimate(self.owner, 4, 1, obs, 11), Views())
        for w, r in ((None, 1), (False, 1), (1, 0), (1, True), (2, 1)):
            self.assertEqual(estimate(self.owner, w, r, self.event, 11), Views())

    def test_indistinguishable(self):
        self.assertEqual(estimate(self.owner, 4, 2, self.event, 11).phases, (0, 3))
        obs = self.event._replace(reads=(2,)*16)
        self.assertEqual(estimate(self.owner, 16, 2, obs, 11).phases, (0, 3, 5))
        self.assertEqual(estimate(self.owner, 16, 1, obs, 11).phases, (5,))
