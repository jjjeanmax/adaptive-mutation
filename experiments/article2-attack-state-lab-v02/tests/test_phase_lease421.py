from itertools import product
import unittest

from phase_attempt_window405 import AttemptWindow, Limit
from phase_lease421 import Lease


A = (3, 'A')
B = (4, 'B')
NEXT = (5, 'A')


class TestLease(unittest.TestCase):
    def setUp(self):
        self.epoch = object()
        self.bound = Limit(self.epoch, 2000)

    def start(self, first=A, status=200):
        self.s = Lease(self.epoch)
        self.assertIsNone(self.s.pause(1, self.bound, self.epoch, None))
        self.s.resume(2)
        self.s.completed(0, 'G', status, 3, 4, 'registry', first, first, True)
        self.rank, self.t = 1, 5

    def group(self, status=None, *, op='D', site='A', before=A, after=A, delivered=True,
              repeat=True, registry=A, reg_code=200, current=A, step=5000, epoch=None):
        self.s.completed(self.rank, op, status, self.t, self.t+1, site, before, after, delivered)
        self.rank += 1
        self.t += 2
        if repeat:
            self.s.completed(self.rank, 'G', reg_code, self.t, self.t+1,
                             'registry', registry, registry, reg_code != 0)
            self.rank += 1
            self.t += 2
        result = self.s.pause(self.t, self.bound, epoch or self.epoch, current)
        self.s.resume(self.t+step)
        self.t += step+1
        return result

    def test_hidden_read_with_independent_delivery_and_stable_owner(self):
        for op, registry_code in product(('D', 'C', 'X'), (None, 200, 0)):
            self.start(status=None)
            self.assertIsNone(self.group(200, repeat=False))
            self.assertEqual(self.group(op=op, registry=None, reg_code=registry_code), 4)
            self.assertIsNone(self.group(200))

    def test_surviving_lower_bound_can_be_used_later(self):
        self.start()
        self.assertIsNone(self.group(step=5000))
        self.assertEqual(self.group(404), 4)
        self.assertIsNone(self.group(200))

    def test_previous_registry_version_is_not_used_as_a_lease(self):
        self.start(first=(0, 'B'), status=None)
        self.group(200, repeat=False, before=None, after=None, current=None)
        self.assertEqual(self.group(), 4)

    def test_incomplete_or_conflicting_proof_keeps_hidden_restart_possible(self):
        for changes in (dict(before=None), dict(after=None), dict(current=None), dict(site='B'),
                        dict(delivered=False), dict(delivered=None), dict(delivered=1),
                        dict(registry=B, current=B), dict(after=B, registry=B, current=B),
                        dict(current=NEXT), dict(before=(True, 'A')), dict(current=(3.0, 'A')),
                        dict(registry=B, current=A), dict(registry=(3, 'B')),
                        dict(before=(2, 'A'), after=(2, 'A'), registry=None, current=(2, 'A'))):
            with self.subTest(changes=changes):
                self.start()
                self.group(200, repeat=False)
                self.assertIsNone(self.group(**changes))
                self.assertIsNone(self.group(200, before=NEXT, after=NEXT, registry=NEXT, current=NEXT))

    def test_unknown_restart_resets_only_the_bound(self):
        self.start()
        self.group(404, repeat=False)
        self.assertIsNone(self.group(delivered=None))
        self.assertIsNone(self.group(200, repeat=False))
        self.assertEqual(self.group(), 4)

    def test_clock_and_limit_are_not_replaced_by_a_lease(self):
        for wake_delta in (2999, 3000):
            self.start()
            self.group(200, repeat=False, step=wake_delta-2)
            self.assertEqual(self.group(), 4 if wake_delta == 3000 else None)
        self.start()
        with self.assertRaises(ValueError):
            self.s.completed(1, 'D', None, 5, 5, 'A', A, A, True)
        self.assertIsNone(self.group())

    def test_explicit_error_and_reset_take_precedence_over_extra_observations(self):
        for status in (0, 409):
            self.start()
            self.group(200, repeat=False)
            self.assertIsNone(self.group(status))
            self.assertEqual(self.group(200), 4 if status == 0 else None)

    def test_revocation_discontinuity_and_epoch_change_are_terminal(self):
        for why in ('revoke', 'rank', 'epoch', 'unexpected op'):
            self.start()
            self.group(200, repeat=False)
            if why == 'revoke':
                self.s.revoke()
            if why == 'rank':
                self.rank += 1
            self.assertIsNone(self.group(epoch=object() if why == 'epoch' else self.epoch,
                                         op='O' if why == 'unexpected op' else 'D'))
            self.assertIsNone(self.group(200))
            self.assertIsNone(self.group())

    def test_no_proof_matches_405_including_lone_hidden_reads(self):
        choices = tuple(product((None, 0, 200, 404, 409), (False, True)))
        for sequence in product(choices, repeat=3):
            self.start()
            old = AttemptWindow(self.epoch)
            old.pause(1, self.bound, self.epoch)
            old.resume(2)
            old.completed(0, 'G', 200, 3, 4)
            for code, repeated in sequence:
                rank, t = self.rank, self.t
                old.completed(rank, 'D', code, t, t+1)
                if repeated:
                    old.completed(rank+1, 'G', 200, t+2, t+3)
                actual = self.group(code, repeat=repeated, delivered=None)
                expected = old.pause(self.t-5001, self.bound, self.epoch)
                old.resume(self.t-1)
                self.assertEqual(actual, expected, sequence)

    def test_stable_witness_recovers_full_405_decision_without_code_substitution(self):
        self.start()
        self.group(200, repeat=False)
        full = AttemptWindow(self.epoch)
        hidden = AttemptWindow(self.epoch)
        for old in (full, hidden):
            old.pause(1, self.bound, self.epoch)
            old.resume(2)
            old.completed(0, 'G', 200, 3, 4)
            old.completed(1, 'D', 200, 5, 6)
            old.pause(7, self.bound, self.epoch)
            old.resume(5007)
            old.completed(2, 'D', 401 if old is full else None, 5008, 5009)
            old.completed(3, 'G', 200, 5010, 5011)
        self.assertIsNone(hidden.pause(5012, self.bound, self.epoch))
        observed = self.group()
        self.assertEqual(observed, 4)
        self.assertEqual(observed, full.pause(5012, self.bound, self.epoch))
