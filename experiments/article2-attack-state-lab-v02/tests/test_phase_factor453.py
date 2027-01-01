from itertools import permutations, product
from unittest import TestCase

from phase_continuation451 import Rule
from phase_explicit_gap447 import ReturnVotes
from phase_factor453 import Factor
from phase_restore453 import Restore


def model():
    data = [((('C', 401), ('C', 401)), 'O', 2)]
    for kind, q in (('C', 3), ('D', 4), ('O', 5)):
        for status in (200, 401):
            data.append((((kind, status),), 'G', q if status == 200 else 1))
    return Rule(ReturnVotes(data, lambda h, op: (1,) * 4))


def register(stream, t, op, status):
    answer = stream.issue(t, op)
    if not stream.observe(t + 1, status):
        raise AssertionError("unexpected rejection")
    return answer


class FactorTests(TestCase):
    def compare(self, streams, name, *args):
        exact, projected = streams
        expected = getattr(exact, name)(*args)
        actual = getattr(projected, name)(*args)
        self.assertEqual(expected, actual, (name, args))
        self.assertEqual(exact.idle, projected.idle)
        self.assertEqual(bool(exact.size), bool(projected.size))
        self.assertEqual(exact.overflow, 0)
        self.assertEqual(projected.overflow, 0)
        self.assertEqual(exact.lost, projected.lost)

    def test_short_prefixes_against_joint_paths(self):
        # The third registration can arrive while a choice between different
        # remaining calls is unresolved. The last callback may rule one out.
        rule = model()
        cases = tuple(product('CD', (200, 401)))
        for (op0, z0), (op1, z1) in product(cases, repeat=2):
            for first, second in permutations((0, 1)):
                for missing in range(8):
                    streams = Restore(rule, recover=True), Factor(rule, recover=True)
                    for t, op, code in ((0, op0, z0), (2, op1, z1)):
                        self.compare(streams, 'issue', t, op)
                        self.compare(streams, 'observe', t + 1, code)
                    if not missing & 1:
                        self.compare(streams, 'finish', 4, first, z0)
                    self.compare(streams, 'issue', 5, 'G')
                    self.compare(streams, 'observe', 6, 401)
                    if not missing & 2:
                        self.compare(streams, 'finish', 7, second, z1)
                    if not missing & 4:
                        self.compare(streams, 'finish', 8, first, 401)
                    self.compare(streams, 'issue', 9, 'O')
                    self.compare(streams, 'observe', 10, 200)
                    self.compare(streams, 'finish', 11, first, 200)
                    self.assertTrue(streams[1].idle)
                    self.compare(streams, 'issue', 12, 'G')

    def test_no_cross_product_for_same_pending_group(self):
        # Four missed callbacks, histories retain at most three completions.
        # Five joint possibilities remain, only four histories on each side.
        rule = model()
        exact, projected = Restore(rule, recover=True), Factor(rule, recover=True, limit=4)
        for t in (0, 3, 6, 9):
            self.assertEqual(register(exact, t, 'C', 401),
                             register(projected, t, 'C', 401))
        self.assertEqual(exact.issue(12, 'O'), (5, 5))
        self.assertEqual(projected.issue(12, 'O'), (5, 5))
        self.assertEqual(exact.size, 5)
        self.assertEqual((projected.size, projected.peak, projected.lost), (4, 4, 4))

    def test_limit_counts_separate_pending_groups(self):
        # Missing one of two returns with distinct codes gives four choices.
        for limit in (3, 4):
            stream = Factor(model(), recover=True, limit=limit)
            register(stream, 0, 'D', 200)
            register(stream, 2, 'C', 401)
            answer = stream.issue(5, 'G')
            if limit == 3:
                self.assertEqual((stream.size, stream.overflow, answer), (0, 1, (63, 63)))
                self.assertFalse(stream.observe(6, 200))
                self.assertFalse(stream.finish(7, 0, 200))
            else:
                self.assertEqual((stream.size, stream.overflow), (4, 0))
                self.assertEqual(answer, (18, 18))

    def test_missing_source_and_conflicting_callbacks(self):
        rule = model()
        stream = Factor(rule)
        register(stream, 0, 'O', 200)
        self.assertEqual(stream.issue(3, 'G'), (63, 63))
        self.assertEqual(stream.size, 0)
        for lane, code in ((0, 403), (True, 401), (1, None)):
            streams = Restore(rule, recover=True), Factor(rule, recover=True)
            for s in streams:
                register(s, 0, 'D', 200)
                register(s, 2, 'C', 401)
            self.compare(streams, 'finish', 5, lane, code)
            self.compare(streams, 'issue', 6, 'G')
            self.assertEqual(streams[1].size, 0)
            self.assertFalse(streams[1].idle)

    def test_overflow_waits_for_confirmed_new_cycle(self):
        stream = Factor(model(), recover=True, limit=1)
        register(stream, 0, 'O', 200)
        self.assertEqual(stream.issue(3, 'D'), (63, 63))
        self.assertEqual(stream.overflow, 1)
        with self.assertRaises(ValueError):
            stream.reset(4, confirmed_idle=False)
        self.assertEqual(stream.issue(4, 'C'), (63, 63))
        stream.reset(5, confirmed_idle=True)
        self.assertTrue(stream.idle)
        self.assertEqual((stream.size, stream.peak, stream.overflow, stream.lost),
                         (1, 1, 0, 0))
        register(stream, 5, 'C', 401)
        self.assertTrue(stream.finish(7, 0, 401))
        self.assertTrue(stream.idle)

    def test_invalid_gaps_and_configuration(self):
        rule = model()
        for limit in (0, True, 1.0, 4097):
            with self.assertRaises(ValueError):
                Factor(rule, limit=limit)
        with self.assertRaises(ValueError):
            Factor(rule, recover=1)
        for n in (False, 1, 2, 3, 99):
            s = Factor(rule, recover=True, limit=4096)
            self.assertEqual(s.issue(n, 'O'), (63, 63))
            self.assertFalse(s.size)
        s = Factor(rule, recover=True)
        s.issue(0, 'G')
        self.assertFalse(s.observe(2, 200))
        self.assertFalse(s.size)
