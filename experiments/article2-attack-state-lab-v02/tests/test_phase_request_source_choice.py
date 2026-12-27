"""Choice and subsequent history for two independent numerical contexts."""
import unittest
from unittest.mock import patch

from phase_request_origin import TTL_NS
from phase_request_source_choice import BranchHistory, SourceChoice, resolve
from phase_request_task_intake import Task, UNKNOWN
from phase_request_worker_history import Call, Result, Seen, FORWARD, GAP


JOBS = Task('run', 'one', 1), Task('run', 'two', 2)
PROOF = Seen('first', 'a', 11), Seen('second', 'b', 12)
LEFT, RIGHT, BOTH = (8, 1), (32, 16), (40, 17)


def call(token='ask', alias='a'):
    return Call(token, alias, 'GET', 1, 1)


class ByLastStatus:
    def infer(self, past, method, service, kind):
        if not past:
            return UNKNOWN
        return LEFT if past[-1][1] == 1 else RIGHT


def seeded(model=None):
    history = BranchHistory(model or ByLastStatus())
    starts = call('first', 'old1'), call('second', 'old2')
    history.evaluate(10, starts, ())
    history.reconcile(starts, (Result('first', 'a', 200, False),
                               Result('second', 'b', 503, False)))
    return history


class SourceChoiceTest(unittest.TestCase):
    def test_orders_do_not_encode_slot(self):
        for jobs in (JOBS, JOBS[::-1]):
            for order in ((0, 1), (1, 0)):
                source = SourceChoice(jobs, order)
                requests = object(), object()
                marks = [source.callers[i].issue(requests[i]) for i in order]
                for i, marker in reversed(list(zip(order, marks))):
                    self.assertEqual(source.read(requests[i], marker), i)
                    self.assertEqual(source.read(requests[i], marker), -1)

    def test_invalid_slots_and_markers_do_not_select(self):
        for invalid in (None, False, True, 0.0, '1', -1, 2):
            self.assertEqual(resolve(LEFT, RIGHT, invalid, 0), UNKNOWN)
            self.assertEqual(resolve(LEFT, RIGHT, 0, invalid), BOTH)
            self.assertEqual(resolve(RIGHT, LEFT, 1, invalid), BOTH)
        self.assertEqual(resolve(LEFT, RIGHT, 0, 0), LEFT)
        self.assertEqual(resolve(LEFT, RIGHT, 0, 1), RIGHT)
        self.assertEqual(resolve(RIGHT, LEFT, 1, 0), LEFT)
        self.assertEqual(resolve(RIGHT, LEFT, 1, 1), RIGHT)

    def test_invalid_jobs_or_order(self):
        a, b = JOBS
        for jobs in ((), (a,), [a, b], (a, a), (a, a._replace(generation=2)),
                     (a, b._replace(session='elsewhere')), (a, b._replace(generation=0))):
            with self.assertRaises(ValueError):
                SourceChoice(jobs)
        for order in ((1, 1), (False, 1), (0,), (0, 2), [1, 0]):
            with self.assertRaises(ValueError):
                SourceChoice(JOBS, order)

    def test_mismatch_and_loss_cannot_be_retried(self):
        source = SourceChoice(JOBS)
        left, right = source.callers
        x, y = object(), object()
        a, b = left.issue(x), right.issue(y)
        self.assertEqual(source.read(x, b), -1)
        self.assertEqual(source.read(x, a), -1)
        self.assertEqual(source.read(y, b), -1)
        req = object()
        lost = left.issue(req)
        self.assertEqual(source.read(req, None), -1)
        self.assertEqual(source.read(req, lost), -1)
        for i in (0, 1):
            req = object()
            self.assertEqual(source.read(req, source.callers[i].issue(req)), i)

    def test_expiry_and_retirement(self):
        source = SourceChoice(JOBS)
        req = object()
        with patch('phase_request_origin.now', side_effect=(1, 1 + TTL_NS)):
            self.assertEqual(source.read(req, source.callers[0].issue(req)), -1)
        req = object()
        mark = source.callers[0].issue(req)
        self.assertTrue(source.registry.retire(JOBS[0]))
        self.assertEqual(source.read(req, mark), -1)


class BranchHistoryTest(unittest.TestCase):
    def test_two_confirmed_recent_histories_required(self):
        for at, proof, expected in ((10 + GAP, PROOF, RIGHT),
                                    (11 + GAP, PROOF, None),
                                    (20, PROOF[:1], None)):
            slot, _, other = seeded().evaluate(at, (call(),), proof)[0]
            self.assertEqual((slot, other), (0, expected))
        self.assertEqual(seeded().evaluate(20, (call(),), PROOF[1:]),
                         [(-1, UNKNOWN, None)])
        history = seeded()
        history.evaluate(20, (call(),), PROOF)
        history.reconcile((call(),), (Result('ask', 'a', 200, False),))
        self.assertEqual(history.evaluate(11 + GAP, (call('next'),), ()),
                         [(0, LEFT, None)])

    def test_simultaneous_group_has_no_alternative(self):
        calls = call(), call('other', 'b')
        self.assertEqual(seeded().evaluate(20, calls, PROOF),
                         [(0, LEFT, None), (1, RIGHT, None)])

    def test_marker_error_changes_only_the_current_choice(self):
        for mark, expected in (('present', LEFT), ('missing', BOTH), ('foreign', BOTH)):
            source = SourceChoice(JOBS)
            request, neighbor = object(), object()
            own, other = source.callers[0].issue(request), source.callers[1].issue(neighbor)
            evidence = source.read(request, dict(present=own, missing=None, foreign=other)[mark])
            history = seeded()
            slot, base, alt = history.evaluate(20, (call(alias='b'),), PROOF)[0]
            self.assertEqual((slot, base, alt), (1, RIGHT, LEFT))
            self.assertEqual(resolve(base, alt, slot, evidence), expected)
            history.reconcile((call(),), (Result('ask', 'a', 503, False),))
            self.assertEqual((len(history.past[0]), len(history.past[1])), (2, 1))
            self.assertEqual(history.evaluate(30, (call('next'),), ()),
                             [(0, RIGHT, RIGHT)])

    def test_rotation_requires_new_earlier_receipt(self):
        def rotated():
            history = seeded()
            history.evaluate(20, (call(alias='b'),), PROOF)
            history.reconcile((call(),), (Result('ask', 'fresh', 200, False),))
            return history
        query = (call('next', 'fresh'),)
        self.assertEqual(rotated().evaluate(30, query, PROOF), [(-1, UNKNOWN, None)])
        self.assertEqual(rotated().evaluate(30, query, (Seen('ask', 'fresh', 29),)),
                         [(0, LEFT, RIGHT)])
        with self.assertRaises(ValueError):
            rotated().evaluate(30, query, (Seen('ask', 'fresh', 30),))
        with self.assertRaises(ValueError):
            rotated().evaluate(30, (call('next'),), ())

    def test_transfer_only_follows_its_own_completed_call(self):
        class Ambiguous:
            def infer(self, *args):
                return 49, 63
        history = seeded(Ambiguous())
        first = Call('move', 'a', 'POST', 4, FORWARD)
        history.evaluate(20, (first,), PROOF)
        history.reconcile((first,), (Result('move', 'a', 200, True),))
        shown = first._replace(token='again', before='b')
        self.assertEqual(history.evaluate(30, (shown,), ()), [(1, (49, 63), (16, 63))])

    def test_unrelated_edits_in_close_stop_stream(self):
        for corrected in ((), (call('other'),), (call(alias='unseen'),),
                          (call()._replace(service=3),), (None,)):
            history = seeded()
            history.evaluate(20, (call(),), PROOF)
            with self.assertRaises(ValueError):
                history.reconcile(corrected, (Result('ask', 'a', 200, False),))
            self.assertTrue(history.broken)
            with self.assertRaises(ValueError):
                history.evaluate(30, (call('next'),), ())

    def test_group_reassignment_is_not_supported(self):
        history = seeded()
        group = call(), call('neighbor', 'b')
        history.evaluate(20, group, PROOF)
        with self.assertRaises(ValueError):
            history.reconcile((call(alias='b'), call('neighbor', 'a')),
                              (Result('ask', 'b', 200, False),
                               Result('neighbor', 'a', 200, False)))
        self.assertTrue(history.broken)

    def test_strict_call_types_on_reconcile(self):
        for q in (call()._replace(kind=1.0), call()._replace(service=True),
                  call()._replace(before=[])):
            history = seeded()
            history.evaluate(20, (call(),), PROOF)
            with self.assertRaises(ValueError):
                history.reconcile((q,), (Result('ask', 'a', 200, False),))
            self.assertTrue(history.broken)
