"""Attribution and time invariants for the passive per-worker observer."""
from concurrent.futures import ThreadPoolExecutor
import unittest

from phase_request_worker_history import (
    AMBIGUOUS, COUNT, CROSS, DEPTH, FORWARD, GAP, UNKNOWN,
    Call, GroupHistory, Receiver, Result, Seen, Work,
)


def call(token='a1', alias='a', method='GET', service=2, kind=1):
    return Call(token, alias, method, service, kind)


def post(token, alias='a'):
    return call(token, alias, 'POST', 4, FORWARD)


class Recorder:
    def __init__(self, answer=(8, 8)):
        self.answer = answer
        self.observed = []

    def infer(self, *args):
        self.observed.append(args)
        return self.answer


def consume(item, model, lane=0, guarded=True):
    worker = Receiver(lane, model)
    worker.post(item)
    return worker.choose(item.call.token, item, guarded=guarded)


def seeded():
    history = GroupHistory()
    history.issue(10, (call('x', 'old'), call('y', 'other')), ())
    history.close((Result('x', 'a', 200, False), Result('y', 'b', 503, False)))
    return history


PROOF = Seen('x', 'a', 11), Seen('y', 'b', 12)


class DeliveryTest(unittest.TestCase):
    def setUp(self):
        self.model = Recorder()
        self.item, self.other = seeded().issue(20, (call(), call('b1', 'b')), PROOF)

    def test_foreign_thread_cannot_use_or_erase_owner_work(self):
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(Receiver, 0, self.model).result(timeout=5)
            worker.post(self.item)
            self.assertEqual(worker.choose('a1', self.item), UNKNOWN)
            self.assertEqual(self.model.observed, [])
            self.assertEqual(pool.submit(worker.choose, 'a1', self.item).result(timeout=5), (8, 8))
            self.assertEqual(pool.submit(worker.choose, 'a1', self.item).result(timeout=5), UNKNOWN)
        self.assertEqual(len(self.model.observed), 1)

    def test_wrong_lane_and_two_consistent_but_wrong_reports(self):
        self.assertEqual(consume(self.item, self.model, 1), UNKNOWN)
        wrong = self.item._replace(claimed=1, confirmed=1, context=self.other.context)
        self.assertEqual(consume(wrong, self.model, 0), UNKNOWN)
        self.assertEqual(consume(wrong, self.model, -1), UNKNOWN)
        self.assertEqual(consume(self.item._replace(confirmed=True), self.model), UNKNOWN)
        self.assertEqual(self.model.observed, [])

    def test_no_repost_after_consumption_or_mismatch(self):
        for delivered in (self.item, Work(*self.item)):
            worker = Receiver(0, self.model)
            worker.post(self.item)
            worker.choose('a1', delivered)
            for x in (self.item, self.item._replace(claimed=1),
                      self.item._replace(call=None), self.item._replace(call=call(''))):
                with self.assertRaises(ValueError):
                    worker.post(x)

    def test_wrong_ticket_copy_and_drop(self):
        worker = Receiver(0, self.model)
        worker.post(self.item)
        with self.assertRaises(ValueError):
            worker.post(self.item)
        self.assertEqual(worker.choose('unseen', self.item), UNKNOWN)
        copy = Work(*self.item)
        self.assertEqual(copy, self.item)
        self.assertIsNot(copy, self.item)
        self.assertEqual(worker.choose('a1', copy), UNKNOWN)
        self.assertEqual(worker.choose('a1', self.item), UNKNOWN)
        self.assertEqual(self.model.observed, [])

    def test_swap_is_visible_to_guard_only(self):
        item, = seeded().issue(20, (call(),), PROOF, frozenset({'a1'}))
        self.assertEqual((item.claimed, item.confirmed), (1, 0))
        self.assertIsNone(item.context[0])
        for lane in (0, 1):
            self.assertEqual(consume(item, self.model, lane), UNKNOWN)
        self.assertEqual(self.model.observed, [])
        self.assertEqual(consume(item, self.model, 0, guarded=False), (8, 8))
        self.assertEqual(self.model.observed[0][0], ((0, 2, 2*COUNT+1),))

    def test_missing_source_and_missing_context(self):
        first, = GroupHistory().issue(0, (call(),), ())
        self.assertEqual((first.claimed, first.confirmed), (-1, -1))
        self.assertEqual(consume(first, self.model, -1), UNKNOWN)
        self.assertEqual(consume(first, self.model, -1, guarded=False), UNKNOWN)
        self.assertEqual(consume(self.item._replace(context=(None, None)), self.model), UNKNOWN)
        self.assertEqual(consume(self.item, self.model, guarded=1), UNKNOWN)
        self.assertEqual(self.model.observed, [])


class HistoryTest(unittest.TestCase):
    def test_creation_witness_required_and_replaced_on_rotation(self):
        h = seeded()
        for proof in (Seen('x', 'b', 15), Seen('wrong', 'a', 15), Seen('x', 'a', 9)):
            item, = seeded().issue(20, (call(),), (proof,))
            self.assertEqual(item.confirmed, -1)
            self.assertEqual(consume(item, Recorder()), UNKNOWN)
        first, = h.issue(20, (call(),), PROOF)
        self.assertEqual(first.confirmed, 0)
        h.close((Result('a1', 'a', None, False),))
        same, = h.issue(30, (call('a2'),), ())
        self.assertEqual(same.confirmed, 0)
        self.assertEqual(same.context[0][0][-1], (0, 0, 2*COUNT+1))
        h.close((Result('a2', 'new', 201, False),))
        next_item, = h.issue(40, (call('a3', 'new'),), PROOF)
        self.assertEqual((next_item.claimed, next_item.confirmed), (0, -1))
        h.close((Result('a3', 'new', 404, False),))
        last, = h.issue(50, (call('a4', 'new'),), (Seen('a2', 'new', 31),))
        self.assertEqual(last.confirmed, 0)
        h.close((Result('a4', 'new', 200, False),))
        with self.assertRaises(ValueError):
            h.issue(60, (call('a5', 'a'),), ())

    def test_no_equal_or_future_receipt_and_no_clock_rollback(self):
        for stamp in (-1, True, 20, 21):
            h = seeded()
            with self.assertRaises(ValueError):
                h.issue(20, (call(),), (Seen('x', 'a', stamp),))
            with self.assertRaises(ValueError):
                h.issue(30, (call(),), PROOF)
        for t in (10, 9, True, 10.1):
            with self.assertRaises(ValueError):
                seeded().issue(t, (call(),), ())

    def test_one_snapshot_per_group_committed_in_service_order(self):
        h = seeded()
        a, b, c = h.issue(20, (post('u'), call('v'), call('w', 'b')), PROOF)
        self.assertEqual(a.context[0], b.context[0])
        self.assertEqual(a.context[0], (((0, 1, 2*COUNT+1),), None, False))
        self.assertEqual(c.context[1][0], ((0, 2, 2*COUNT+1),))
        self.assertIsNone(c.context[0])
        h.close((Result('u', 'a', None, True), Result('v', 'a', 401, False),
                 Result('w', 'b', 204, False)))
        after, = h.issue(30, (post('next'),), ())
        self.assertEqual(after.context[0][0][-2:], ((1, 0, 4*COUNT+FORWARD), (0, 2, 2*COUNT+1)))
        self.assertFalse(after.context[0][2])
        self.assertEqual(len(a.context[0][0]), 1)

    def test_prior_transfer_requires_success_and_separate_earlier_witness(self):
        model = Recorder((AMBIGUOUS, 32))
        for status, joined, gap, expected in (
                (200, True, GAP, CROSS), (200, True, GAP+1, AMBIGUOUS),
                (None, True, 1, AMBIGUOUS), (400, True, 1, AMBIGUOUS),
                (201, False, 1, AMBIGUOUS)):
            h = seeded()
            first, = h.issue(20, (post('u'),), PROOF)
            self.assertEqual(consume(first, model), (AMBIGUOUS, 32))
            h.close((Result('u', 'a', status, joined),))
            second, = h.issue(20 + gap, (post('v'),), ())
            self.assertEqual(consume(second, model), (expected, 32))
            self.assertEqual(len(second.context[0][0]), 2 if gap <= GAP else 0)

    def test_concurrent_requests_cannot_claim_transfer(self):
        for group in ((post('v'), post('w')), (post('v'), call('w', 'unbound'))):
            h = seeded()
            h.issue(20, (post('u'),), PROOF)
            h.close((Result('u', 'a', 200, True),))
            items = h.issue(21, group, ())
            self.assertFalse(items[0].context[0][2])
            self.assertEqual(consume(items[0], Recorder((AMBIGUOUS, 8))), (AMBIGUOUS, 8))

    def test_depth_and_distinct_timestamp_count(self):
        h = seeded()
        for t in range(20, 20 + DEPTH):
            pair = call(str(t)), call('r'+str(t))
            a, b = h.issue(t, pair, PROOF if t == 20 else ())
            self.assertEqual(a.context[0], b.context[0])
            self.assertEqual(a.context[0][1][3], t - 18)
            h.close(tuple(Result(x.token, 'a', 200, False) for x in pair))
        self.assertEqual(len(h.past[0]), DEPTH)
        self.assertEqual(len(h.past[1]), 1)

    def test_malformed_stream_is_terminal(self):
        for bad in ((Result('wrong', 'a', 200, False),), (Result('a1', 'b', 200, False),),
                    (Result('a1', 'old', 200, False),), (Result('a1', 'a', True, False),),
                    (Result('a1', 'a', 600, False),), (Result('a1', 'a', 200, 1),), ()):
            h = seeded()
            h.issue(20, (call(),), PROOF)
            with self.assertRaises(ValueError):
                h.close(bad)
            self.assertTrue(h.broken)
        for group in ((call(), call()), (call('x'),), (call('z', 'old'),), ()):
            with self.assertRaises(ValueError):
                seeded().issue(20, group, PROOF)
        h = seeded()
        h.issue(20, (call(),), PROOF)
        with self.assertRaises(ValueError):
            h.issue(21, (call('b2'),), PROOF)
