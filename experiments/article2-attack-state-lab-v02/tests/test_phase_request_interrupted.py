import unittest

from phase_request_handler_history import CATALOG, FORWARD
from phase_request_interrupted import Interrupted
from phase_request_prior_transfer import AMBIGUOUS, CROSS
from phase_request_relative_span import FIRST
from phase_request_task_intake import UNKNOWN
from phase_request_two_lines import GAP
from phase_request_worker_history import Call, Receiver, Result, Seen


def call(token, alias, verb='POST'):
    return Call(token, alias, verb, 0, FORWARD if verb == 'POST' else CATALOG)


def step(h, at, verb='POST', aliases='a', *, notice=None, receipts=(), status=200):
    calls = tuple(call(alias + str(at), alias, verb) for alias in aliases)
    work = h.issue(at, calls, receipts, notice=notice)
    h.close(tuple(Result(c.token, c.before, status, True) for c in calls))
    return work


def primed(mode):
    h = Interrupted(mode)
    step(h, 0, 'GET', 'ab')
    proof = (Seen('a0', 'a', 1), Seen('b0', 'b', 1))
    step(h, 10, 'GET', 'ab', receipts=proof)
    for t in (20, 30, 40, 50, 60, 70):
        step(h, t, 'GET' if t < 40 else 'POST', 'ab')
    return h


def prediction(item, bit=2):
    class Fixed:
        def infer(self, *args):
            return bit, 8

    worker = Receiver(item.claimed, Fixed())
    worker.post(item)
    return worker.choose(item.call.token, item)


class InterruptedTests(unittest.TestCase):
    def test_notice_preserves_both_histories_and_transfer_but_retires_scale(self):
        h = primed('notice')
        previous = tuple(h.past)
        a, = step(h, 80, notice=(77, 79))
        b, = step(h, 90, aliases='b')
        for lane, item, at in ((0, a, 80), (1, b, 90)):
            self.assertEqual(item.context[lane], (previous[lane], ('POST', 40, at, 5, 0), True))
            self.assertEqual(prediction(item, AMBIGUOUS), (CROSS, 8))
            self.assertEqual(prediction(item), (2, 8))

    def test_scale_returns_after_one_complete_uninterrupted_run(self):
        h = primed('notice')
        # A change of verb on the very first call after the notice must not
        # reintroduce the previous span either at issue or at close.
        for count, t in enumerate((80, 100, 120, 140), 1):
            item, = step(h, t, 'GET', notice=(79, 79) if t == 80 else None)
            self.assertEqual(item.context[0][1], ('GET', 80, t, count, 0))
            self.assertEqual(h.series[0], item.context[0][1])
        first, = step(h, 150)
        self.assertEqual(first.context[0][1], ('POST', 150, 150, 1, 60))
        self.assertEqual(prediction(step(h, 203)[0]), (2, 8))
        self.assertEqual(prediction(step(h, 204)[0]), (7, 8))

    def test_fallback_counts_from_original_start_and_includes_exact_threshold(self):
        h = primed('notice')
        step(h, 80, notice=(71, 79))
        for t in range(80 + GAP, 40 + FIRST - 1, GAP):
            step(h, t)
        self.assertEqual(prediction(step(h, 40 + FIRST - 1)[0]), (2, 8))
        self.assertEqual(prediction(step(h, 40 + FIRST)[0]), (7, 8))

    def test_gap_resets_even_when_the_verb_does_not_change(self):
        for delta in (GAP, GAP + 1):
            with self.subTest(delta=delta):
                h = primed('notice')
                step(h, 80, notice=(75, 76))
                at = 80 + delta
                item, = step(h, at)
                past, span, transfer = item.context[0]
                self.assertEqual(bool(past), delta == GAP)
                self.assertEqual(transfer, delta == GAP)
                self.assertEqual(span, ('POST', 40, at, 6, 0) if delta == GAP
                                 else ('POST', at, at, 1, 0))
                for t in (at + 10, at + 20, at + 30):
                    step(h, t)
                next_run, = step(h, at + 40, 'GET')
                self.assertEqual(next_run.context[0][1][4], 0 if delta == GAP else 30)

    def test_clear_keeps_confirmed_aliases_only(self):
        h = primed('clear')
        for k, item in enumerate(step(h, 80, aliases='ab', notice=(72, 76))):
            self.assertEqual((item.claimed, item.confirmed), (k, k))
            self.assertEqual(item.context, (None, None))
            self.assertEqual(prediction(item), UNKNOWN)
        for k, item in enumerate(step(h, 90, aliases='ab')):
            past, span, _ = item.context[k]
            self.assertEqual(len(past), 1)
            self.assertEqual(span, ('POST', 80, 90, 2, 0))

    def test_409_is_visible_only_after_close_and_follows_two_alias_changes(self):
        h = primed('response')
        group = (call('first', 'a'), call('other', 'b'), call('again', 'next'))
        a, b, new = h.issue(80, group, ())
        # The alias created inside the group is not known at prediction time.
        self.assertEqual((new.claimed, new.confirmed), (-1, -1))
        self.assertEqual(prediction(new), UNKNOWN)
        self.assertIsNone(a.context[0][1])
        self.assertIsNone(b.context[1][1])
        h.close((Result('first', 'next', 409, False),
                 Result('other', 'b', 200, True), Result('again', 'last', 200, True)))
        self.assertIsNone(a.context[0][1])
        self.assertIsNone(b.context[1][1])
        receipt = (Seen('again', 'last', 89),)
        x, y = step(h, 90, aliases=('last', 'b'), receipts=receipt)
        self.assertEqual((x.confirmed, y.confirmed), (0, 1))
        self.assertEqual(x.context[0][1], ('POST', 40, 90, 6, 0))
        self.assertEqual(y.context[1][1], ('POST', 40, 90, 6, 30))
        self.assertEqual((prediction(x), prediction(y)), ((2, 8), (7, 8)))

    def test_only_response_mode_uses_a_closed_409(self):
        for mode, status, after in (('response', 409, 2), ('response', 408, 7),
                                    ('response', None, 7), ('original', 409, 7),
                                    ('notice', 409, 7), ('clear', 409, 7)):
            with self.subTest(mode=mode, status=status):
                h = primed(mode)
                first, = h.issue(80, (call('active', 'a'),), ())
                self.assertEqual(prediction(first), (7, 8))
                h.close((Result('active', 'a', status, False),))
                self.assertEqual(prediction(step(h, 90)[0]), (after, 8))
                self.assertEqual(first.context[0][1][4], 30)

    def test_notice_is_not_a_response(self):
        for mode in ('original', 'response'):
            h = primed(mode)
            self.assertEqual(prediction(step(h, 80, notice=(71, 79))[0]), (7, 8))

    def test_mixed_group_ends_interruption_without_disturbing_other_line(self):
        h = primed('notice')
        items = h.issue(80, (call('one', 'a', 'GET'), call('two', 'a')), (),
                        notice=(75, 79))
        for item in items:
            self.assertIsNone(item.context[0][1])
        h.close((Result('one', 'a', 200, False), Result('two', 'a', 200, False)))
        for t in (90, 100, 110, 120):
            step(h, t)
        a, b = step(h, 130, 'GET', 'ab')
        self.assertEqual(a.context[0][1], ('GET', 130, 130, 1, 30))
        self.assertEqual(b.context[1][1], ('GET', 130, 130, 1, 0))

    def test_invalid_notice_is_terminal(self):
        for notice in ((80, 80), (70, 80), (80, 79), (78, 81), (-1, 70),
                       (True, 78), (0, False), (70, 77.0), [70, 76], (72,), (1, 2, 3)):
            with self.subTest(notice=notice):
                h = primed('notice')
                with self.assertRaises(ValueError):
                    h.issue(80, (call('x', 'a'),), (), notice=notice)
                with self.assertRaises(ValueError):
                    h.issue(90, (call('y', 'a'),), ())

    def test_cannot_replay_or_insert_a_notice_into_an_open_group(self):
        for late in ((71, 77), (72, 77), (72, 76)):
            h = primed('notice')
            step(h, 80, notice=(71, 77))
            with self.assertRaises(ValueError):
                h.issue(90, (call('late', 'a'),), (), notice=late)
        h = primed('notice')
        h.issue(80, (call('active', 'a'),), ())
        with self.assertRaises(ValueError):
            h.issue(90, (call('late', 'b'),), (), notice=(81, 89))
        with self.assertRaises(ValueError):
            Interrupted('not-a-mode')
