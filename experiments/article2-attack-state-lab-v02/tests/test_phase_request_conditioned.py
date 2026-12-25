"""Passive two-caller routing tests using a four-symbol frequency table."""
from itertools import product
import unittest

from phase_request_conditioned import Options, Route, ServerHistory, begin_options
from phase_request_history import ALL, HISTORY, Completion, Query
from phase_request_prefixes import Prefixes


# For a GET, select the phase numbered by the preceding (verb, failure) symbol.
# Exercises the real estimator with a hand-checkable oracle on short histories.
TABLE = [{}, {(0, (i,)): tuple(20 * int(i == q) for q in range(6))
              for i in range(4)}]
TABLE[1].update({(0, (j, i)): TABLE[1][0, (i,)] for i, j in product(range(4), repeat=2)})
MODEL = (TABLE + [{} for _ in range(4)], 600000)


def request(i, alias, verb='GET'):
    return Query(str(i), alias, i, verb)


class Conditional(unittest.TestCase):
    def test_missing_and_contradictory_owner(self):
        for a, b in product((0, 1, 3, 32, ALL), repeat=2):
            options = Options(a, b)
            self.assertEqual(options.choose(), (a | b) or ALL)
            self.assertEqual(options.choose(0), a or ALL)
            self.assertEqual(options.choose(1), b or ALL)
            for bad in (True, False, 0.0, -1, 2, '0', []):
                self.assertEqual(options.choose(bad), ALL)
            self.assertEqual(Route(options, None).mask(), ALL)

    def test_equal_or_missing_codes_preserve_every_compatible_assignment(self):
        # Both callers are busy at tick 1. GET and POST can belong to
        # either caller if both return codes agree or both are hidden.
        for first, second, hide_a, hide_b, flip in product(
                (200, 400), (200, 400), (False, True), (False, True), (0, 1)):
            tracker = Prefixes(MODEL, {})
            old = Prefixes(MODEL, {})
            before = []
            for t, (verb, code, hidden) in enumerate(
                    [('GET', first, hide_a), ('POST', second, hide_b)]):
                args = t, verb, t, 0
                masks = begin_options(tracker, *args)
                self.assertEqual(masks.choose(), old.begin(*args).mask)
                before.append(masks)
                for state in (tracker, old):
                    self.assertTrue(state.finish(None if hidden else code))
            for state in (tracker, old):
                self.assertTrue(state.returned(2, flip, first))
                self.assertTrue(state.returned(3, 1 - flip, second))
            expected = [ALL if hide_a else 1 << (first == 400),
                        ALL if hide_b else 1 << (2 + (second == 400))]
            if first == second or (hide_a and hide_b):
                expected = [expected[0] | expected[1]] * 2
            result = begin_options(tracker, 4, 'GET', 8, 0)
            self.assertEqual((result[flip], result[1 - flip]), tuple(expected))
            self.assertEqual(result.choose(), old.begin(4, 'GET', 8, 0).mask)
            self.assertEqual(before, [Options(ALL, ALL)] * 2)
            # Reading an intentionally wrong hint must leave all paths intact.
            result.choose(1 - flip)
            self.assertTrue(tracker.finish(200))
            self.assertTrue(old.finish(200))
            self.assertEqual(tracker.states, old.states)

    def test_busy_or_absent_caller(self):
        tracker = Prefixes(MODEL, {})
        for tick, code in enumerate((200, 400)):
            begin_options(tracker, tick, 'GET', 0, 0)
            self.assertTrue(tracker.finish(code))
        self.assertTrue(tracker.returned(2, 1, 200))
        answer = begin_options(tracker, 3, 'GET', 0, 0)
        self.assertEqual(answer, Options(0, 1))
        self.assertEqual(answer.choose(0), ALL)
        self.assertEqual(answer.choose(), 1)
        self.assertTrue(tracker.finish(200))
        self.assertEqual(begin_options(tracker, 4, 'GET', 0, 0), Options())
        self.assertEqual(tracker.reason, 'conflict')


class Server(unittest.TestCase):
    def setUp(self):
        self.state = ServerHistory(MODEL, {})

    def group(self, tick, *items, state=None):
        state = self.state if state is None else state
        answers = state.begin(tick, tuple((c.query, 0) for c in items))
        self.assertTrue(state.finish(items, complete=True))
        return answers

    def retired(self):
        self.assertIsNotNone(self.state.reason)
        self.assertFalse(self.state.links)
        self.assertIsNone(self.state.pending)
        q = request(999, 'a')
        self.assertEqual(self.state.begin(10000, ((q, 0),)), (Route(),))
        self.assertFalse(self.state.finish((Completion(q, 'a', 200),), complete=True))

    def test_key_appearing_within_batch_not_visible_until_next_tick(self):
        for first, second in [('a', 'b'), ('b', 'a')]:
            s = ServerHistory(MODEL, {})
            a, b = request(1, first), request(2, second)
            self.group(0, Completion(a, first, 200), state=s)
            calls = ((request(3, first), 0), (b, 0), (request(4, second), 0))
            answers = s.begin(1, calls)
            self.assertEqual([x.mask() for x in answers], [1, ALL, ALL])
            self.assertEqual([x.options.choose() for x in answers], [ALL] * 3)
            self.assertTrue(s.finish(tuple(Completion(q, second, code) for (q, _), code
                                           in zip(calls, (400, 200, 400))), complete=True))
            self.assertEqual(s.begin(2, ((request(5, second), 0),))[0].mask(), 2)

    def test_alias_renaming_and_batch_permutation(self):
        for x, y, reverse in product(('a', 'other'), ('b', 'second'), (False, True)):
            s = ServerHistory(MODEL, {})
            initial = (Completion(request(1, x), x, 200), Completion(request(2, y), y, 400))
            self.group(0, *(initial[::-1] if reverse else initial), state=s)
            probes = ((request(3, x), 0), (request(4, x), 0), (request(5, y), 0))
            out = s.begin(1, probes[::-1] if reverse else probes)
            if reverse:
                out = out[::-1]
            self.assertEqual([a.mask() for a in out], [1, 1, 2])
            self.assertEqual([a.options.choose() for a in out], [3, 3, 3])
            self.assertEqual([a.options.choose(1 - a.index) for a in out], [2, 2, 1])
            self.assertEqual(s.begin(2, probes), (Route(),) * len(probes))

    def test_unknown_key_does_not_inherit_singleton_even_if_callers_agree(self):
        self.group(0, *(Completion(request(i, key), key, 200)
                        for i, key in enumerate(('a', 'b'))))
        q = request(5, 'c')
        answer, = self.state.begin(1, ((q, 0),))
        self.assertEqual(answer.options.choose(), 1)
        self.assertEqual(answer.mask(), ALL)
        self.assertFalse(self.state.finish((Completion(q, 'c', 200),), complete=True))
        self.retired()

    def test_hidden_placeholder_and_bounded_history(self):
        for placeholder in (200, 404):
            s = ServerHistory(MODEL, {})
            for i in range(HISTORY + 4):
                self.group(i, Completion(request(i, 'a'), 'a', placeholder, i < HISTORY), state=s)
            self.assertEqual(len(s.lanes[0].history), HISTORY)
            self.assertEqual(s.lanes[0].history[0][1], 4)
            self.assertIsNone(s.lanes[0].history[-1][2])
            self.assertEqual(s.begin(100, ((request(100, 'a'), 0),))[0].mask(), ALL)

    def test_alias_limit_inclusive(self):
        for bad in (0, -1, 65537, 1.0, True):
            with self.assertRaises(ValueError):
                ServerHistory(MODEL, {}, capacity=bad)
        self.state = ServerHistory(MODEL, {}, capacity=2)
        self.group(0, Completion(request(0, 'a'), 'b', 200))
        q = request(1, 'b')
        self.assertEqual(self.state.begin(1, ((q, 0),))[0].mask(), 1)
        self.assertFalse(self.state.finish((Completion(q, 'c', 200),), complete=True))
        self.retired()

    def test_conflicting_rotation_discards_the_entire_batch(self):
        for before, after in [('a', 'd'), ('c', 'a'), ('c', 'b')]:
            self.state = ServerHistory(MODEL, {})
            self.group(0, Completion(request(0, 'a'), 'a', 200),
                       Completion(request(1, 'b'), 'b', 200))
            items = (Completion(request(2, 'a'), 'c', 200),
                     Completion(request(3, before), after, 200))
            self.state.begin(1, tuple((c.query, 0) for c in items))
            self.assertFalse(self.state.finish(items, complete=True))
            self.assertEqual(self.state.reason, 'conflict')
            self.retired()

    def test_reused_or_invalid_registration_retires_namespace(self):
        q = request(0, 'a')
        cases = ((1, ((request(0, 'b'), 0),)), (0, ((request(1, 'b'), 0),)),
                 (1, ((request(2, 'a'), 0),)),
                 (True, ((request(1, 'b'), 0),)), (1, ((request(1, 'b'), True),)),
                 (1, ((request(1, 'b'), 0),) * 2), (1, (None,)), (1, ((None, 0),)),
                 (1, ((request(1, 'b', 'X'), 0),)), (1, ((request(1, ' '), 0),)),
                 (1, tuple((request(i+1, 'b'), 0) for i in range(4097))))
        for tick, calls in cases:
            self.state = ServerHistory(MODEL, {})
            self.group(0, Completion(q, 'b', 200))
            self.assertEqual(self.state.begin(tick, calls), (Route(),) * len(calls))
            self.retired()

    def test_incomplete_or_malformed_completion(self):
        q = request(0, 'a')
        ok = Completion(q, 'a', 200)
        for items, complete in (
                ((), True), ((ok,), 1), ((ok,), False), ((None,), True),
                ((ok._replace(query=request(1, 'a')),), True),
                ((ok._replace(after=' '),), True), ((ok._replace(observed=0),), True),
                ((ok._replace(status=99),), True),
                ((ok._replace(status=600, observed=False),), True)):
            self.state = ServerHistory(MODEL, {})
            self.state.begin(1, ((q, 0),))
            self.assertFalse(self.state.finish(items, complete=complete))
            self.retired()


if __name__ == '__main__':
    unittest.main()
