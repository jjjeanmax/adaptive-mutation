"""Ensure the observation boundary is enforced on incomplete and misbound calls."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_invocation import Invocation, DUE_NS
from phase_use import Observation, Views, current, estimate, with_one_loss


class TestPhaseUse(unittest.TestCase):
    def test_controlled_loss(self):
        key = Invocation('s', 'a', 1, 'a1')
        packet = Observation(key, (2,)*16, 5, True)
        view = estimate(key, 16, 1, packet, 7)
        self.assertEqual(view, Views((5,), (0,3,5)))
        self.assertEqual(current(view, 5, 5 + DUE_NS), Views())
        for other in (None, packet._replace(key=key._replace(task='b')),
                      packet._replace(complete=False), packet._replace(reads=(2,)*15)):
            self.assertEqual(estimate(key, 16, 1, other, 7), Views())

    def test_silent_undercount_is_not_detectable(self):
        key = Invocation('s', 'a', 1, 'a1')
        packet = Observation(key, (1,)*4 + (0,)*11 + (1,), 5, True)
        self.assertEqual(estimate(key, 1, 1, packet, 8).phases, (3,))
        # A silently lost extra projection looks exactly like routine work.
        wrong = packet._replace(reads=(0,)*15+(1,))
        self.assertEqual(estimate(key, 1, 1, wrong, 8).phases, (0,))
        self.assertEqual(estimate(key, 1, 1, wrong._replace(complete=False), 8), Views())
        self.assertEqual(with_one_loss(key, 1, 1, wrong, 8), (0, 3, 5))
        self.assertEqual(with_one_loss(key, 1, 1, packet, 8), (3,))
        self.assertEqual(with_one_loss(key, 1, 1, wrong._replace(complete=False), 8),
                         tuple(range(6)))
