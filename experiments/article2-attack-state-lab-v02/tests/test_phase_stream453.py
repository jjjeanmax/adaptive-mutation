from itertools import permutations, product
from unittest import TestCase

from phase_continuation451 import MASKS, History, PATTERN, Pending, Rule
from phase_explicit_gap447 import ReturnVotes
from phase_stream453 import Stream, UNAVAILABLE, UNRESOLVED


def model(data=()):
    return Rule(ReturnVotes(data, lambda h, op: (1,) * 4))


def register(stream, op, code):
    result = stream.issue(stream.next_serial, op)
    if not stream.observe(stream.next_serial, code):
        raise AssertionError("registration rejected")
    return result


def callback(stream, lane, code):
    if not stream.finish(stream.next_serial, lane, code):
        raise AssertionError("callback rejected")


class StreamTests(TestCase):
    def test_equal_kind_counterexample(self):
        trained = model([((('O', 401), ('O', 401), ('D', 200)), 'O', 2)])
        def run(collapse, parallel):
            stream = Stream(trained, collapse=collapse)
            for op, status in PATTERN:
                register(stream, op, status)
                callback(stream, 0, status)
            register(stream, 'D', 200)
            if parallel:
                register(stream, 'D', 200)
            callback(stream, 0, 200)
            if parallel:
                callback(stream, 1, 200)
            self.assertTrue(stream.idle)
            self.assertEqual((stream.ambiguous, stream.singletons),
                             (2, 2) if parallel else (0, 0))
            return stream.issue(stream.next_serial, 'O')[0]

        before = run(False, True)
        after = run(True, True)
        self.assertEqual(before[-2:], (1, 1))
        self.assertEqual(after[-2:], (4, 5))
        self.assertEqual(after, run(False, False))
        self.assertEqual(after, run(True, False))

    def test_per_lane_and_unbound(self):
        trained = model()
        stream = Stream(trained)
        for _ in range(2):
            register(stream, 'C', 401)
            callback(stream, 0, 401)
        a, b, union = stream.issue(6, 'O')
        self.assertEqual((a[-2], b[-2], union[-2]), (4, 1, 5))
        self.assertEqual(union, tuple(x | y for x, y in zip(a, b, strict=True)))
        self.assertFalse(stream.idle)
        self.assertTrue(stream.observe(7, 200))
        # One outstanding request, two possible assignments.
        self.assertEqual(stream.issue(8, 'O'), (a, b, union))
        self.assertTrue(stream.observe(9, 401))
        callback(stream, 1, 401)
        # The remaining request must be on lane 0.
        blocked, allowed, combined = stream.issue(11, 'O')
        self.assertEqual(blocked, UNAVAILABLE)
        self.assertEqual(combined, allowed)
        self.assertNotEqual(allowed, UNAVAILABLE)
        self.assertEqual((a[-2], b[-2], union[-2]), (4, 1, 5))

    def test_prefix_equal_to_history451(self):
        trained = model([(((k, 200),), 'O', q) for k, q in
                         [('D', 2), ('G', 0), ('C', 4)]])
        for ops, codes, order in product(product('CD', repeat=2),
                                         product((200, 401), repeat=2),
                                         permutations((0, 1))):
            for collapse in (False, True):
                stream = Stream(trained, collapse=collapse)
                queue = Pending()
                histories = (History(trained), History(trained))
                for op, code in zip(ops, codes, strict=True):
                    expected = tuple(h.issue(op) for h in histories)
                    self.assertEqual(register(stream, op, code)[:2], expected)
                    queue.append(op, code)
                for lane in order:
                    ambiguous, kinds = queue.finish(lane, codes[lane])
                    histories[lane].finish((len(kinds)>1 if collapse else ambiguous, kinds),
                                           codes[lane])
                    callback(stream, lane, codes[lane])
                self.assertTrue(stream.idle)
                self.assertEqual(stream.ambiguous, 2 * int(codes[0] == codes[1]))
                self.assertEqual(stream.singletons, stream.ambiguous * int(ops[0] == ops[1]))
                self.assertEqual(stream.issue(6, 'O')[:2],
                                 tuple(h.issue('O') for h in histories))

    def test_gap_cannot_resume_on_matching_status(self):
        # A lost registration and callback could be invisible in status codes.
        stream = Stream(model())
        register(stream, 'G', 200)
        self.assertFalse(stream.finish(4, 1, 200))
        self.assertFalse(stream.finish(2, 1, 200))
        self.assertFalse(stream.idle)
        self.assertEqual(stream.issue(5, 'G'), UNRESOLVED)
        self.assertFalse(stream.observe(6, 200))
        with self.assertRaises(ValueError):
            stream.reset(7, confirmed_idle=False)
        self.assertEqual(stream.issue(7, 'G'), UNRESOLVED)
        stream.reset(8, confirmed_idle=True)
        self.assertTrue(stream.idle)
        self.assertEqual(stream.issue(8, 'O'), Stream(model()).issue(0, 'O'))

    def test_contradictions_invalidate_the_cycle(self):
        trained = model()
        for bad in (lambda s: s.issue(2, 'Z'), lambda s: s.issue(1, 'G'),
                    lambda s: s.issue(2.0, 'G'), lambda s: s.observe(2, 200),
                    lambda s: s.finish(2, False, 200), lambda s: s.finish(2, 1, 401),
                    lambda s: s.finish(2, 1, None)):
            stream = Stream(trained)
            register(stream, 'D', 200)
            bad(stream)
            self.assertFalse(stream.valid)
            self.assertEqual(stream.issue(stream.next_serial, 'O'), UNRESOLVED)
        stream = Stream(trained)
        register(stream, 'D', 200)
        register(stream, 'C', 401)
        self.assertEqual(stream.issue(4, 'C'), UNRESOLVED)
        self.assertFalse(stream.valid)

    def test_registration_is_atomic_in_the_underlying_log(self):
        trained = model()
        for bad in (lambda s: s.observe(2, 200), lambda s: s.observe(1, None),
                    lambda s: s.issue(1, 'C'), lambda s: s.finish(1, 1, 200)):
            stream = Stream(trained)
            stream.issue(0, 'C')
            bad(stream)
            self.assertFalse(stream.valid)
            self.assertFalse(stream.observe(1, 200))
            self.assertEqual(stream.issue(2, 'D'), ((63,) * len(MASKS),) * 3)

    def test_new_cycle_clears_all_evidence(self):
        trained = model()
        stream = Stream(trained, collapse=True)
        for _ in range(2):
            register(stream, 'C', 401)
        callback(stream, 0, 401)
        callback(stream, 1, 401)
        self.assertEqual(stream.singletons, 2)
        stream.reset(20, confirmed_idle=True)
        self.assertEqual((stream.ambiguous, stream.singletons), (0, 0))
        self.assertEqual(stream.issue(20, 'O'), Stream(trained).issue(0, 'O'))
        for serial, flag in ((False, True), (1, 1), (-1, True)):
            with self.assertRaises(ValueError):
                stream.reset(serial, confirmed_idle=flag)
            self.assertFalse(stream.valid)
        with self.assertRaises(ValueError):
            Stream(trained, collapse=1)
