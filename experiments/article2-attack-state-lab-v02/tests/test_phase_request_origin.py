"""Exercise identity and timing through local numerical caller contexts."""
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations
from threading import Barrier
import unittest
from unittest.mock import patch
import zlib

from phase_request_origin import Origins, Task, TTL_NS


A = Task('run', 'one', 1)
B = Task('run', 'two', 1)


def generate(caller, blocks):
    # The issuing context does not know the key which will route the block.
    for block in blocks:
        request = object()
        yield request, caller.issue(request), block


class TestOrigins(unittest.TestCase):
    def setUp(self):
        self.registry = Origins()
        self.a = self.registry.enroll(A)
        self.b = self.registry.enroll(B)

    def test_numeric_generators_before_alias_translation(self):
        raw = bytes(range(256)) * 16
        sources = [generate(c, (raw, raw)) for c in (self.a, self.b)]
        observed = []
        for routes in (('left', 'right'), ('right', 'left')):
            incoming = [next(g) for g in sources]
            queue = sorted(zip(routes, incoming))
            observed.append([(route, self.registry.consume(key, tag), zlib.compress(data))
                             for route, (key, tag, data) in queue])
        self.assertEqual([[job for route, job, data in row] for row in observed],
                         [[A, B], [B, A]])
        self.assertTrue(all(zlib.decompress(data) == raw for row in observed
                            for route, job, data in row))

    def test_three_in_flight_any_order(self):
        for order in permutations(range(3)):
            batch = [(q, self.a.issue(q)) for q in (object(), object(), object())]
            for i in order:
                self.assertEqual(self.registry.consume(*batch[i]), A)
                self.assertIsNone(self.registry.consume(*batch[i]))

    def test_lost_and_repeated_receipt_then_recovery(self):
        r1, r2 = object(), object()
        m1, m2 = self.a.issue(r1), self.a.issue(r2)
        self.assertIsNone(self.registry.consume(r1, None))
        self.assertIsNone(self.registry.consume(r1, m1))
        self.assertEqual(self.registry.consume(r2, m2), A)
        r3 = object()
        self.assertEqual(self.registry.consume(r3, self.a.issue(r3)), A)
        self.assertIsNone(self.registry.consume(r2, m2))

    def test_neighbor_substitution_burns_both_pairs(self):
        for other in (self.a, self.b):
            r1, r2, r3 = object(), object(), object()
            m1, m2, m3 = self.a.issue(r1), other.issue(r2), self.b.issue(r3)
            self.assertIsNone(self.registry.consume(r1, m2))
            self.assertIsNone(self.registry.consume(r2, m1))
            self.assertIsNone(self.registry.consume(r1, m1))
            self.assertIsNone(self.registry.consume(r2, m2))
            self.assertEqual(self.registry.consume(r3, m3), B)

    def test_retirement_revokes_every_unconsumed_marker(self):
        batch = [(q, self.a.issue(q)) for q in (object(), object(), object())]
        sibling = object()
        marker = self.b.issue(sibling)
        next_a = A._replace(generation=2)
        with self.assertRaises(ValueError):
            self.registry.enroll(next_a)
        self.assertTrue(self.registry.retire(A))
        self.assertFalse(self.registry.retire(A))
        caller = self.registry.enroll(next_a)
        self.assertIsNone(self.a.issue(object()))
        self.assertFalse(self.registry.retire(A))
        for request, old in batch:
            self.assertIsNone(self.registry.consume(request, old))
        self.assertEqual(self.registry.consume(sibling, marker), B)
        request = object()
        self.assertEqual(self.registry.consume(request, caller.issue(request)), next_a)
        self.assertTrue(self.registry.retire(next_a))
        with self.assertRaises(ValueError):
            self.registry.enroll(A)

    def test_old_marker_cannot_vouch_for_new_generation(self):
        request = object()
        old = self.a.issue(request)
        self.registry.retire(A)
        new = self.registry.enroll(A._replace(generation=3))
        fresh = object()
        correct = new.issue(fresh)
        self.assertIsNone(self.registry.consume(fresh, old))
        self.assertIsNone(self.registry.consume(fresh, correct))
        self.assertIsNone(self.registry.consume(request, old))

    def test_exact_time_and_order(self):
        for age, expected in ((0, A), (TTL_NS-1, A), (TTL_NS, None), (TTL_NS+1, None), (-1, None)):
            registry = Origins()
            caller = registry.enroll(A)
            request = object()
            with patch('phase_request_origin.now', side_effect=[10, 10+age]):
                marker = caller.issue(request)
                self.assertEqual(registry.consume(request, marker), expected)
                self.assertIsNone(registry.consume(request, marker))

    def test_clock_rollback_invalidates_live_bindings(self):
        r1, r2, r3 = object(), object(), object()
        with patch('phase_request_origin.now', side_effect=[100, 105, 103, 106, 107]):
            m1, m2 = self.a.issue(r1), self.b.issue(r2)
            self.assertIsNone(self.registry.consume(r1, m1))
            self.assertIsNone(self.registry.consume(r2, m2))
            self.assertEqual(self.registry.consume(r3, self.b.issue(r3)), B)

    def test_exact_types_and_no_identity_recycling(self):
        for bad in (A, A._replace(session='else'), A._replace(generation=True),
                    B._replace(task=''), None):
            with self.assertRaises(ValueError):
                self.registry.enroll(bad)
        for key in ('r', None, [], 0, A):
            with self.assertRaises(ValueError):
                self.a.issue(key)
            self.assertIsNone(self.registry.consume(key, key))
        request = object()
        tag = self.a.issue(request)
        self.assertEqual(self.registry.consume(request, tag), A)
        for key in (request, tag):
            with self.assertRaises(ValueError):
                self.b.issue(key)

    def test_swap_same_or_unknown_side_cannot_replay(self):
        for build in (lambda r, m: (m, r), lambda r, m: (None, m), lambda r, m: (r, r),
                      lambda r, m: ([], m), lambda r, m: (r, object())):
            request = object()
            marker = self.a.issue(request)
            self.assertIsNone(self.registry.consume(*build(request, marker)))
            self.assertIsNone(self.registry.consume(request, marker))

    def test_racing_consumers_observe_at_most_once(self):
        barrier = Barrier(4, timeout=5)

        def consume():
            barrier.wait()
            return self.registry.consume(request, marker)

        with patch('phase_request_origin.now', return_value=100):
            request = object()
            marker = self.a.issue(request)
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = [pool.submit(consume) for _ in range(4)]
            self.assertCountEqual([future.result() for future in results], [A, None, None, None])

    def test_coherent_replacement_still_refers_to_presented_call(self):
        # The registry cannot infer an unrelated request that was intended.
        ra, rb = object(), object()
        ma, mb = self.a.issue(ra), self.b.issue(rb)
        self.assertEqual(self.registry.consume(rb, mb), B)
        self.assertEqual(self.registry.consume(ra, ma), A)
