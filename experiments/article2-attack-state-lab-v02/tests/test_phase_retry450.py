from dataclasses import replace
from itertools import product
from unittest import TestCase

from phase_retry450 import (Scope, Witness, project, protect_routine,
                            MATCH, DIFFERENT, UNKNOWN)


class Retry(TestCase):
    def setUp(self):
        self.scope = Scope(1, 2, 3, 4, 5)
        self.w = Witness(self.scope, 0, ((9, 0),), (), 9)

    def test_scoped(self):
        self.assertEqual(project(self.scope, self.w), MATCH)
        for key in vars(self.scope):
            other = replace(self.scope, **{key: 100})
            self.assertEqual(project(other, self.w), UNKNOWN)
        self.assertEqual(project(self.scope, None), UNKNOWN)

    def test_first_wins(self):
        for actions, expected in [(((9, 0), (9, 1)), MATCH),
                                  (((9, 1), (9, 0)), DIFFERENT),
                                  (((9, 0), (8, 0)), DIFFERENT), ((), DIFFERENT)]:
            self.assertEqual(project(self.scope, replace(self.w, actions=actions)), expected)

    def test_ack_loss(self):
        self.assertEqual(project(self.scope, replace(self.w, prior=None)), UNKNOWN)
        self.assertEqual(project(self.scope, replace(self.w, prior=None,
                         actions=((7, 0), (8, 0)))), DIFFERENT)
        self.assertEqual(project(self.scope, replace(self.w, prior=((9, 0),),
                         actions=((9, 1),))), MATCH)

    def test_full_space(self):
        for b in (0, 1):
            for size in range(4):
                for actions in product(tuple(product((8, 9), (0, 1))), repeat=size):
                    w = replace(self.w, requested=b, actions=actions)
                    possible = 0
                    for state in ((), ((9, 0),), ((9, 1),)):
                        seen = []
                        bins = []
                        for key, target in state + actions:
                            if key not in seen:
                                bins.append(target)
                                seen.append(key)
                        expected = MATCH if bins == [b] else DIFFERENT
                        self.assertEqual(project(self.scope, replace(w, prior=state)), expected)
                        possible |= expected
                    self.assertEqual(project(self.scope, replace(w, prior=None)), possible)

    def test_invalid_records(self):
        for bad in (dict(prior=((2, 0),)), dict(prior=((9, 0), (9, 0))),
                    dict(requested=True), dict(actions=((True, 1),)),
                    dict(actions=((0, 2),)), dict(actions=None), dict(initial_key=-1)):
            self.assertEqual(project(self.scope, replace(self.w, **bad)), UNKNOWN)

    def test_does_not_infer_phase(self):
        for mask in range(1, 64):
            self.assertEqual(protect_routine(mask, DIFFERENT), mask)
            for effect in (MATCH, UNKNOWN):
                self.assertEqual(protect_routine(mask, effect), mask | 1)
        for args in ((0, 1), (64, 2), (1, 0), (1, True)):
            with self.assertRaises(ValueError):
                protect_routine(*args)

    def test_silence(self):
        from phase_retry450 import stopped
        yes, no = (self.scope, 1), (self.scope, 0)
        self.assertIs(stopped(self.scope, yes, no), True)
        self.assertIs(stopped(self.scope, yes, yes), False)
        self.assertIs(stopped(self.scope, no, no), False)
        for missing in (None, (self.scope, True), (replace(self.scope, job=7), 0)):
            self.assertIsNone(stopped(self.scope, yes, missing))
            self.assertIsNone(stopped(self.scope, missing, no))
