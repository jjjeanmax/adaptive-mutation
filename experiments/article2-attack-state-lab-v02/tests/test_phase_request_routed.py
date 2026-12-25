"""Passive current-call replay against the grouped reference, on local fixtures."""
from itertools import product
import unittest

from phase_request_conditioned import ServerHistory
from phase_request_history import ALL, HISTORY, Completion, Query
from phase_request_routed import Receiver


def counts(n):
    return tuple(16 * int(i == n) for i in range(6))


# Encode distinct outcomes for the two verbs and for fresh/repeated GETs.
# Force the POST-after-long-read case to use the extra table.
TABLE = [{(0,): counts(0), (1,): counts(2)}, {}, {}, {}, {}, {}]
for run, failures, repeat in product(range(1, 5), range(3), (False, True)):
    phase = 1 if failures else (3 if repeat else 5)
    TABLE[4][0, run, failures, (), repeat] = counts(phase)
MODEL = (TABLE, 600000)
EXTRA = {(False, False, False): counts(4)}


def call(n, before='a', resource=0, verb='GET', service=0):
    return Query(str(n), before, resource, verb), service


def row(n, before='a', resource=0, verb='GET', service=0, *, after=None, code=200):
    query, service = call(n, before, resource, verb, service)
    done = Completion(query, before if after is None else after,
                      200 if code is None else code, code is not None)
    return (query, service), done


class Compare(unittest.TestCase):
    def replay(self, batches):
        reference = ServerHistory(MODEL, EXTRA)
        receivers = [Receiver(MODEL, EXTRA, prepared=p) for p in (False, True)]
        results = []
        for tick, batch in enumerate(batches):
            calls, outcomes = zip(*batch)
            masks = [answer.mask() for answer in reference.begin(tick, calls)]
            self.assertIsNone(reference.reason)
            for tracker in receivers:
                version = tracker.register(tick, calls)
                self.assertIsNotNone(version)
                # Take in reverse, commit in registered order. Every answer
                # is based on the same closed prefix of complete groups.
                got = [tracker.take(version, q, svc, live=True)
                       for q, svc in reversed(calls)]
                self.assertEqual(got[::-1], masks)
                self.assertTrue(tracker.finish(version, outcomes, complete=True))
            self.assertTrue(reference.finish(outcomes, complete=True))
            results.append(masks)
        return results

    def test_service_switch_window_and_three_way_lookup(self):
        batches = [[row(0)]] + [[row(i, resource=1, service=1)] for i in range(1, 7)]
        batches.append([row(7, service=1, resource=1), row(8, service=1, resource=2),
                        row(9, verb='POST', service=1, resource=1)])
        self.assertEqual(self.replay(batches),
                         [[ALL], [35], [11], [11], [11], [8], [8], [8, 32, 16]])

    def test_service_change_on_post_and_unknown_alias_in_same_batch(self):
        result = self.replay([
            [row(0), row(1, 'b', code=400)],
            [row(2, after='c'), row(3, 'b'), row(4, 'c', after='d')],
            [row(5, 'd', verb='POST', service=2), row(6, 'b')],
            [row(7, 'b'), row(8, 'd', service=2)]])
        self.assertEqual(result, [[ALL, ALL], [8, 2, ALL], [4, 2], [2, 1]])

    def test_partial_and_absent_codes(self):
        for first, second in product((200, 409, None), repeat=2):
            answers = self.replay([[row(0, code=first), row(1, 'b', code=second)],
                                   [row(2, code=None), row(3, 'b', code=None)]]
                                  + [[row(i, code=None)] for i in range(4, 8)])
            by_code = {200: 8, 409: 2, None: ALL}
            self.assertEqual(answers[1], [by_code[first], by_code[second]])
            if first == 200:
                self.assertEqual(answers[2], [10])
            self.assertEqual(answers[-1], [ALL])

    def test_repeat_key_eviction(self):
        batches = [[row(0)]] + [[row(i, resource=1)] for i in range(1, HISTORY + 1)]
        batches.append([row(HISTORY + 1), row(HISTORY + 2, resource=1)])
        self.assertEqual(self.replay(batches)[-1], [32, 8])


class Lifetime(unittest.TestCase):
    def ready(self, prepared):
        tracker = Receiver(MODEL, EXTRA, prepared=prepared)
        first, done = row(0)
        old = tracker.register(0, (first,))
        self.assertEqual(tracker.take(old, *first, live=True), ALL)
        self.assertTrue(tracker.finish(old, (done,), complete=True))
        fresh = tracker.register(1, (call(1),))
        self.assertIsNotNone(fresh)
        self.assertIsNot(fresh, old)
        return tracker, old, fresh

    def closed(self, tracker, version):
        self.assertEqual(tracker.take(version, *call(1), live=True), ALL)
        self.assertFalse(tracker.finish(version, (row(1)[1],), complete=True))
        self.assertIsNone(tracker.register(2, (call(2),)))

    def test_stale_foreign_and_spent_versions(self):
        for prepared in (False, True):
            foreign, _, token = self.ready(prepared)
            for invalid in (None, token, object()):
                tracker, _, current = self.ready(prepared)
                self.assertEqual(tracker.take(invalid, *call(1), live=True), ALL)
                self.closed(tracker, current)
            self.assertEqual(foreign.take(token, *call(1), live=True), 8)
            self.closed(foreign, token)
            tracker, old, current = self.ready(prepared)
            self.assertEqual(tracker.take(old, *call(1), live=True), ALL)
            self.closed(tracker, current)

    def test_mismatch_and_unconfirmed_liveness(self):
        for prepared in (False, True):
            for args, live in ((call(1), False), (call(1), 1), (call(1, 'b'), True),
                               (call(2), True), (call(1, verb='POST'), True),
                               (call(1, resource=2), True), (call(1, service=1), True),
                               (call(1, service=False), True), ((None, 0), True)):
                tracker, _, current = self.ready(prepared)
                self.assertEqual(tracker.take(current, *args, live=live), ALL)
                self.closed(tracker, current)

    def test_incomplete_or_reused_group(self):
        for prepared in (False, True):
            for take, complete, use_old in ((False, True, False), (True, False, False),
                                             (True, True, True)):
                tracker, old, current = self.ready(prepared)
                if take:
                    self.assertEqual(tracker.take(current, *call(1), live=True), 8)
                self.assertFalse(tracker.finish(old if use_old else current,
                                                (row(1)[1],), complete=complete))
                self.closed(tracker, current)
            tracker, _, current = self.ready(prepared)
            self.assertEqual(tracker.take(current, *call(1), live=True), 8)
            self.assertTrue(tracker.finish(current, (row(1)[1],), complete=True))
            self.assertFalse(tracker.finish(current, (row(1)[1],), complete=True))
            self.closed(tracker, current)

    def test_nested_register_close_and_mismatched_completions(self):
        for prepared in (False, True):
            tracker, _, current = self.ready(prepared)
            self.assertIsNone(tracker.register(2, (call(2),)))
            self.closed(tracker, current)
            tracker, _, current = self.ready(prepared)
            tracker.close()
            self.closed(tracker, current)
            for wrong in ((), (row(2)[1],), (row(1, code=99)[1],)):
                tracker, _, current = self.ready(prepared)
                self.assertEqual(tracker.take(current, *call(1), live=True), 8)
                self.assertFalse(tracker.finish(current, wrong, complete=True))
                self.closed(tracker, current)

    def test_bad_registration_and_closed_alias(self):
        for bad in (None, 0, 'True'):
            with self.assertRaises(ValueError):
                Receiver(MODEL, EXTRA, prepared=bad)
        for prepared in (False, True):
            for tick, group in ((0, (call(1, 'b'),)), (1, (call(0, 'b'),)),
                                (1, (call(1),)), (1, (call(1, 'b'),) * 2),
                                (1, (call(1, 'b', service=True),)), (1, ()),
                                (1, [call(1, 'b')]), (1, (None,))):
                tracker = Receiver(MODEL, EXTRA, prepared=prepared)
                first, done = row(0, after='b')
                token = tracker.register(0, (first,))
                tracker.take(token, *first, live=True)
                self.assertTrue(tracker.finish(token, (done,), complete=True))
                self.assertIsNone(tracker.register(tick, group))
                self.assertIsNone(tracker.register(2, (call(2, 'b'),)))


if __name__ == '__main__':
    unittest.main()
