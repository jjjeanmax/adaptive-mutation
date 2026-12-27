import unittest

from phase_request_context_boundary import Delimited, Lane, ReturnAware, WithAlias
from phase_request_handler_history import CATALOG, COUNT, FORWARD
from phase_request_order_bands import LENGTH, OrderHistory
from phase_request_two_lines import ALL, DEPTH, GAP, SCALE
from phase_request_worker_history import Call, Result, Seen


def row(service, mark=1):
    return 0, mark, service * COUNT + CATALOG


class ReturnTests(unittest.TestCase):
    def observe(self, h, at, service, status, lane, reply=None):
        self.assertTrue(h.begin(at, 'GET', service, CATALOG))
        self.assertTrue(h.closed(status))
        self.assertTrue(h.returned(at + 1, lane, status if reply is None else reply))

    def test_notice_keeps_both_assignments_and_pending_returns(self):
        for owner in (0, 1):
            with self.subTest(owner=owner):
                h = Delimited()
                self.observe(h, 1, 1, 200, 0)
                self.observe(h, 3, 2, 200, 1)
                h.begin(10, 'GET', 3, CATALOG)
                h.closed(409)
                h.begin(11, 'GET', 4, CATALOG)
                h.closed(201)
                self.assertTrue(h.notice(13, 10, 12))
                self.assertEqual(len(h.states), 2)
                for state in h.states:
                    self.assertEqual({line.pending for line in state}, {409, 201})
                    self.assertIn(Lane((), 10, 409), state)
                self.assertTrue(h.returned(13, owner, 409))
                state, = h.states
                self.assertEqual(state[owner], Lane((), 10))
                other = 1 - owner
                self.assertEqual(state[other], Lane((row(other + 1), row(4)), 11, 201))
                self.assertTrue(h.begin(14, 'GET', 5, CATALOG))
                self.assertEqual([(k, past) for _, k, past in h.open[2]], [(owner, ())])
                self.assertTrue(h.closed(200))
                self.assertTrue(h.returned(15, other, 201))
                self.assertTrue(h.returned(16, owner, 200))

    def test_last_matching_conflict_only_and_old_conflict_ignored(self):
        for ended, kept in ((9, (row(5),)), (14, (row(5),)),
                            (15, (row(1), row(2, 2), row(3), row(4, 2), row(5)))):
            h = Delimited()
            for n, status in enumerate((200, 409, 200, 409, 200), 1):
                self.observe(h, 6 + 2*n, n, status, 1)
            self.assertTrue(h.notice(20, ended, 19))
            state, = h.states
            self.assertEqual(state[1].history, kept)
            self.assertEqual(state[0], Lane())

    def test_250ms_late_receipt_cannot_affect_the_equal_timestamp(self):
        h = Delimited()
        self.observe(h, 1, 0, 200, 0)
        self.observe(h, 4, 1, 409, 0)
        received = 4 + GAP
        h.begin(received, 'GET', 2, CATALOG)
        before = {k: past for _, k, past in h.open[2]}
        self.assertEqual(before, {0: (row(0), row(1, 2)), 1: ()})
        self.assertTrue(h.closed(None))
        self.assertTrue(h.notice(received + 1, 4, received))
        self.assertTrue(h.returned(received + 1, 0, 200))
        state, = h.states
        self.assertEqual(state, (Lane((row(2, 0),), received), Lane()))

    def test_receipt_does_not_restore_missing_service_status(self):
        for alone in (False, True):
            h = Delimited(status_only=alone)
            if not alone:
                self.assertTrue(h.notice(4, 1, 3))
            self.observe(h, 4, 1, 200, 0)
            self.observe(h, 6, 2, None, 0, reply=409)
            state, = h.states
            self.assertEqual(state[0], Lane((row(1), row(2, 0)), 6))
            h.begin(8, 'GET', 3, CATALOG)
            h.closed(409)
            self.assertTrue(all(Lane((), 8, 409) in s for s in h.states))
            self.assertFalse(h.returned(9, 0, 200))
            self.assertEqual(h.reason, 'conflict')

    def test_tail_expiry_and_history_limit(self):
        for gap, count in ((GAP, DEPTH - 1), (GAP, DEPTH), (GAP + 1, 2)):
            h = Delimited()
            self.observe(h, 1, 0, 409, 1)
            for n in range(1, count + 1):
                self.observe(h, gap + 2*n - 1, n, 200, 1)
            state, = h.states
            self.assertEqual(state[1].conflict, 1 if gap == GAP and count < DEPTH else -1)
            self.assertTrue(h.notice(gap + 2*count + 1, 0, GAP))
            state, = h.states
            self.assertEqual(state[1].history, tuple(row(n) for n in range(1, count + 1)))

    def test_without_409_preserves_the_original_candidates(self):
        baseline, bounded = OrderHistory(), Delimited()
        for at, lane, status in ((1, 1, 200), (3, 0, None), (6, 1, 404), (8, 0, 201)):
            if at == 6:
                self.assertTrue(bounded.notice(at, 2, 5))
            args = at, 'GET', at, CATALOG
            self.assertEqual(baseline.begin(*args), bounded.begin(*args))
            for h in (baseline, bounded):
                self.assertTrue(h.closed(status))
                self.assertTrue(h.returned(at + 1, lane, status or 409))

    def test_notice_rejected_out_of_order_or_inside_open_call(self):
        for args in ((4, -1, 0), (4, 3, 2), (4, 2, 4), (4, 2, 5),
                     (4, False, 2), (4, 1, 2.0), (True, 0, 0), (2, 0, 1)):
            h = Delimited()
            self.observe(h, 1, 1, 200, 0)
            self.assertFalse(h.notice(*args))
            self.assertFalse(h.begin(6, 'GET', 0, CATALOG))
        h = Delimited()
        h.begin(1, 'GET', 0, CATALOG)
        self.assertFalse(h.notice(3, 1, 2))
        h = Delimited()
        self.assertTrue(h.notice(2, 1, 1))
        self.assertFalse(h.notice(4, 2, 3))
        self.assertFalse(Delimited(status_only=True).notice(2, 0, 1))

    def test_only_a_prior_closed_conflict_changes_the_tree_input(self):
        # Tiny local models distinguish a continued run of GETs from an empty past.
        tree = dict(phase=[[1, 1, 1, 2], [-1, SCALE, 0, 0, 0, 0, 0],
                           [-1, 0, SCALE, 0, 0, 0, 0]],
                    owner=[[-1, SCALE//2, SCALE//2]], threshold=81)
        short = dict(tree, cuts=[81]*6, lookup=[ALL]*COUNT)
        long = {m: dict(tree, mode=m, length=LENGTH) for m in ('bag', 'ordered')}
        for status, expected in ((409, 1), (404, 2), (None, 2)):
            h = ReturnAware((short, long, (), ()))
            self.observe(h, 1, 0, 200, 0)
            self.observe(h, 3, 1, 200, 1)
            self.assertTrue(h.tracker.notice(6, 4, 5))
            self.assertEqual(h.begin(6, 'GET', 2, CATALOG), (2, 2))
            self.assertTrue(h.closed(status))
            self.assertEqual(h.begin(7, 'GET', 3, CATALOG), (2, 2))
            self.assertTrue(h.closed(201))
            self.assertTrue(h.returned(8, 0, status or 409))
            self.assertEqual(h.begin(9, 'GET', 4, CATALOG), (expected, expected))


def get(token, alias, service):
    return Call(token, alias, 'GET', service, CATALOG)


def seeded(aliases='ab'):
    h = WithAlias()
    h.issue(1, tuple(get(k, k, i) for i, k in enumerate(aliases)), ())
    h.close(tuple(Result(k, k, 200, False) for k in aliases))
    return h


class AliasTests(unittest.TestCase):
    def test_delayed_notice_keeps_rows_after_last_409_in_service_order(self):
        for aliases in ('az', 'za'):
            h = seeded(aliases)
            a, b = aliases
            proof = (Seen(a, a, 2), Seen(b, b, 2))
            calls = (get('p', a, 2), get('r', b, 3), get('s', 'first', 4),
                     get('t', 'second', 5), get('u', 'third', 6))
            work = h.issue(10, calls, proof)
            self.assertEqual([x.claimed for x in work], [0, 1, -1, -1, -1])
            h.close((Result('p', 'first', 409, False), Result('r', b, 200, False),
                     Result('s', 'second', 200, False), Result('t', 'third', 409, False),
                     Result('u', 'final', None, False)))
            previous, = h.issue(12, (get('v', 'final', 7),), (Seen('u', 'final', 11),))
            self.assertEqual(previous.context[0][0],
                             (row(0), row(2, 2), row(4), row(5, 2), row(6, 0)))
            h.close((Result('v', 'final', 200, False),))
            y, x = h.issue(14, (get('w', b, 8), get('x', 'final', 9)), (), notice=(10, 13))
            self.assertEqual((x.confirmed, y.confirmed), (0, 1))
            self.assertEqual(x.context[0], ((row(6, 0), row(7)), ('GET', 14, 14, 1, 0), False))
            self.assertEqual(y.context[1][0], (row(1), row(3)))

    def test_same_time_snapshot_and_independent_transfer_state(self):
        for reverse in (False, True):
            h = seeded()
            calls = tuple(Call('c'+a, a, 'POST', 0, FORWARD) for a in 'ab')
            h.issue(3, calls, (Seen('a', 'a', 2), Seen('b', 'b', 2)))
            h.close(tuple(Result(c.token, c.before, 200, True) for c in calls))
            group = (get('n', 'a', 2), get('m', 'a', 3))
            issued = h.issue(6, group, (), notice=(4, 5))
            self.assertEqual(issued[0].context, issued[1].context)
            # Two simultaneous calls on the same lane cannot claim a transfer.
            self.assertFalse(issued[0].context[0][2])
            h.close((Result('n', 'a', 200 if reverse else 409, False),
                     Result('m', 'a', 409 if reverse else 200, False)))
            self.assertEqual(len(issued[0].context[0][0]), 2)
            x, y = h.issue(7, tuple(c._replace(token='f'+c.token) for c in calls), ())
            self.assertEqual(x.context[0], (() if reverse else (row(3),),
                                            ('POST', 7, 7, 1, 0), False))
            self.assertTrue(y.context[1][2])

    def test_notice_while_pending_cannot_change_already_issued_context(self):
        h = seeded()
        item, = h.issue(3, (get('x', 'a', 2),), (Seen('a', 'a', 2),))
        with self.assertRaises(ValueError):
            h.issue(5, (get('y', 'b', 3),), (), notice=(3, 4))
        self.assertTrue(h.broken)
        self.assertEqual(item.context[0][0], (row(0),))

    def test_notice_applies_once_and_uses_completion_not_receipt(self):
        for ended, status, kept in ((3, 409, ()), (4, 409, (row(0), row(2, 2))),
                                    (3, None, (row(0), row(2, 0)))):
            h = seeded()
            h.issue(3, (get('x', 'a', 2),), (Seen('a', 'a', 2),))
            h.close((Result('x', 'a', status, False),))
            y, = h.issue(8, (get('y', 'a', 3),), (), notice=(ended, 7))
            self.assertEqual(y.context[0][0], kept)
            self.assertEqual(y.confirmed, 0)
            h.close((Result('y', 'a', 200, False),))
            with self.assertRaises(ValueError):
                h.issue(10, (get('z', 'a', 4),), (), notice=(ended, 9))

    def test_bad_notice_breaks_stream(self):
        for notice in ((3, 4), (4, 5), (-1, 3), (3, 2), (0, True), (2,), [1, 2]):
            h = seeded()
            with self.assertRaises(ValueError):
                h.issue(4, (get('n', 'a', 2),), (), notice=notice)
            self.assertTrue(h.broken)


class NoticeOrderTest(unittest.TestCase):
    def test_next_event_cannot_predate_notice_application(self):
        for at in (80, 99, 100, 101):
            tracker = Delimited()
            self.assertTrue(tracker.notice(100, 50, 90))
            self.assertEqual(bool(tracker.begin(at, 'GET', 1, 1)), at >= 100)
            if at < 100:
                self.assertEqual(tracker.reason, 'order')
