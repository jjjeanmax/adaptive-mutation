"""One-use receipts and attribution boundaries for portable local tasks."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Barrier, current_thread
import unittest
import zlib

from phase_request_dispatch_tree import DispatchModel
from phase_request_portable_history import Call, Entries, PortableHistory, UNKNOWN
from phase_request_worker_history import Result, Seen


MODEL = json.loads((Path(__file__).resolve().parents[3] /
                    'analyses/article_chain_20261221/model222.json').read_bytes())
A = Call('next-A', 'a', 'GET', 0, 2)
B = Call('next-B', 'b', 'GET', 0, 2)
SEEN = (Seen('initial-A', 'a', 11), Seen('initial-B', 'b', 12))
END = (Result(A.token, 'a', 200, False), Result(B.token, 'b', 200, False))


def seeded():
    history = PortableHistory(DispatchModel(MODEL))
    seed = (Call('initial-A', 'old-A', 'GET', 0, 1),
            Call('initial-B', 'old-B', 'POST', 0, 3))
    history.issue(10, seed, ())
    for call in seed:
        if history.entries.consume(call.token, call) != UNKNOWN:
            raise AssertionError('unbound first requests')
    history.close(tuple(Result(c.token, key, 200, False)
                        for c, key in zip(seed, ('a', 'b'), strict=True)))
    return history


class RegistryTest(unittest.TestCase):
    def test_consumed_token_never_reenters(self):
        registry = Entries()
        registry.register(A, (4, 8))
        with self.assertRaises(ValueError):
            registry.register(A, (16, 16))
        self.assertEqual(registry.consume('missing', A), UNKNOWN)
        self.assertEqual(registry.consume(False, A), UNKNOWN)
        self.assertFalse(registry.empty())
        self.assertEqual(registry.consume(A.token, A), (4, 8))
        self.assertTrue(registry.empty())
        self.assertEqual(registry.consume(A.token, A), UNKNOWN)
        with self.assertRaises(ValueError):
            registry.register(A._replace(before='b'), (4, 8))

    def test_identity_failures_consume_only_the_presented_token(self):
        for replacement in (Call(*A), B, None, A._replace(before='b')):
            registry = Entries()
            registry.register(A, (4, 8))
            registry.register(B, (16, 16))
            self.assertEqual(registry.consume(A.token, replacement), UNKNOWN)
            self.assertEqual(registry.consume(A.token, A), UNKNOWN)
            self.assertEqual(registry.consume(B.token, B), (16, 16))
            self.assertTrue(registry.empty())

    def test_invalid_registration(self):
        for record, pair in [(None, (1, 1)), (A._replace(token=''), (1, 1)),
                             (A, (True, 1)), (A, (1, 0)), (A, (1, 64)),
                             (A, (1,)), (A, [1, 2]), (A, None)]:
            registry = Entries()
            with self.assertRaises(ValueError):
                registry.register(record, pair)
            self.assertTrue(registry.empty())

    def test_only_one_consumer_wins(self):
        registry = Entries()
        registry.register(A, (4, 8))
        gate = Barrier(8, timeout=10)

        def consume():
            gate.wait()
            return registry.consume(A.token, A)

        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs = [pool.submit(consume) for _ in range(8)]
            results = [f.result(timeout=15) for f in jobs]
        self.assertCountEqual(results, [(4, 8)] + [UNKNOWN] * 7)
        self.assertTrue(registry.empty())

    def test_duplicate_registration_race_keeps_winning_pair(self):
        registry = Entries()
        gate = Barrier(2, timeout=10)

        def register(value):
            gate.wait()
            try:
                registry.register(A, value)
            except ValueError:
                return None
            return value

        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(register, pair) for pair in ((8, 8), (16, 32))]
            winners = [v for job in jobs if (v := job.result(timeout=15)) is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(registry.consume(A.token, A), winners[0])


class PortableTest(unittest.TestCase):
    def test_group_barrier_and_out_of_order_consumption(self):
        history = seeded()
        history.issue(20, (A, B), SEEN)
        self.assertEqual(history.entries.consume(B.token, B), (1, 1))
        with self.assertRaises(ValueError):
            history.close(END)
        self.assertEqual(history.entries.consume(A.token, A), (2, 2))
        history.close(END)
        self.assertEqual(history.history.tick, 20)

    def test_strictly_prior_and_matching(self):
        for receipt in (None, Seen('other', 'a', 11), Seen('initial-A', 'b', 11),
                        Seen('initial-A', 'a', 9)):
            history = seeded()
            history.issue(20, (A, B), (SEEN[1],) if receipt is None else (receipt, SEEN[1]))
            self.assertEqual(history.entries.consume(A.token, A), UNKNOWN)
            self.assertEqual(history.entries.consume(B.token, B), (1, 1))
            history.close(END)
        for stamp in (20, 21, False, -1):
            history = seeded()
            with self.assertRaises(ValueError):
                history.issue(20, (A,), (Seen('initial-A', 'a', stamp),))
            self.assertTrue(history.entries.empty())

    def test_late_receipt_can_only_help_a_later_request(self):
        history = seeded()
        history.issue(20, (A,), ())
        self.assertEqual(history.entries.consume(A.token, A), UNKNOWN)
        history.close(END[:1])
        later = A._replace(token='later')
        item, = history.issue(40, (later,), (Seen('initial-A', 'a', 30),))
        self.assertEqual(item.confirmed, 0)
        self.assertEqual(history.entries.consume(A.token, A), UNKNOWN)
        self.assertNotEqual(history.entries.consume(later.token, later), UNKNOWN)

    def test_migration_and_pre_registration_substitution(self):
        """Migration preserves a binding. Wrong aliases before intake do not.

        Two equal numerical jobs, two separately acknowledged prior keys.
        The model outputs here compare branch identity, not phase accuracy.
        """
        raw = bytes(range(256)) * 16
        registrar = current_thread()

        def run(aliases, migrate):
            history = seeded()
            calls = tuple(c._replace(before=k) for c, k in zip((A, B), aliases, strict=True))
            items = history.issue(20, calls, SEEN)
            gate = Barrier(2, timeout=10)

            def work(item):
                gate.wait()
                pair = history.entries.consume(item.call.token, item.call)
                return current_thread(), pair, zlib.compress(raw)

            with ThreadPoolExecutor(max_workers=2) as pool:
                sent = [pool.submit(work, item._replace(claimed=1-item.claimed)
                                    if migrate else item) for item in items]
                results = [job.result(timeout=15) for job in sent]
            self.assertIsNot(results[0][0], results[1][0])
            self.assertTrue(all(thread is not registrar and zlib.decompress(b) == raw
                                for thread, _, b in results))
            self.assertEqual(results[0][2], results[1][2])
            self.assertTrue(history.entries.empty())
            return tuple(pair for _, pair, _ in results)

        self.assertEqual(run(('a', 'b'), False), ((2, 2), (1, 1)))
        self.assertEqual(run(('a', 'b'), True), ((2, 2), (1, 1)))
        self.assertEqual(run(('b', 'a'), True), ((1, 1), (2, 2)))
