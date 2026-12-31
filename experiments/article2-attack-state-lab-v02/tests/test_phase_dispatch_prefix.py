from itertools import permutations, product
import unittest

from phase_dispatch_prefix import Call, Dispatch, Answer, Retirement, Closed


def cohort(n=2, **kw):
    d = Dispatch(3, n, complete=True, contained=True, **kw)
    calls = [Call(3, i, 1, 1) for i in range(n)]
    for i, call in enumerate(calls):
        d.start(i + 1, i, 1)
    for i, call in enumerate(calls):
        d.ready(10 + i, call, 0, 1 << i)
    return d, calls


class TestPrefix(unittest.TestCase):
    def test_exact_across_all_three_way_orders(self):
        for order, visible in product(permutations(range(3)), product([0, 1], repeat=3)):
            d, calls = cohort(3)
            orders = list(permutations(range(3)))
            for j, i in enumerate(order):
                if visible[j]:
                    orders = [o for o in orders if o[j] == i]
                possible = {o[j] for o in orders}
                mask = sum(1 << x for x in possible)
                self.assertEqual(d.send(20+j, 0, calls[i] if visible[j] else None),
                                 Answer(calls[i] if len(possible) == 1 else None, mask))

    def test_return_cannot_repair_past_ambiguity(self):
        d, (a, b) = cohort()
        old = d.send(13, 0, None)
        d.returned(14, b)
        self.assertEqual(d.send(15, 0, None), Answer(a, 1))
        self.assertEqual(old, Answer(None, 3))

    def test_no_second_dispatch(self):
        d, (a, b) = cohort()
        d.send(12, 0, a)
        self.assertEqual(d.send(13, 0, None), Answer(b, 2))
        with self.assertRaises(ValueError):
            d.send(14, 0, a)
        with self.assertRaises(ValueError):
            d.snapshot()

    def test_foreign_token_or_generation(self):
        for field in ('generation', 'serial', 'session'):
            d, (a, b) = cohort()
            with self.assertRaises(ValueError):
                d.send(13, 0, a._replace(**{field: 10}))
        d, (a, b) = cohort()
        with self.assertRaises(ValueError):
            d.send(13, 0, a._replace(lane=False))

    def test_return_is_not_exit(self):
        d, (a, b) = cohort()
        d.send(12, 0, a)
        d.returned(13, a)
        self.assertEqual(d.snapshot(), Closed(3, (0, 0)))
        d.finish(14, 0, 1)
        d.start(15, 0, 2)
        self.assertEqual(d.snapshot(), Closed(3, (1, 0)))
        with self.assertRaises(ValueError):
            d.ready(16, a, 1, 1)

    def test_incomplete_or_delegated(self):
        for complete, contained in ((False, True), (True, False)):
            d = Dispatch(1, 2, complete=complete, contained=contained)
            with self.assertRaises(ValueError):
                d.start(0, 0, 1)

    def test_bad_prefix_poisoned(self):
        for bad in (lambda d, a: d.returned(12, a), lambda d, a: d.finish(12, 0, 1),
                    lambda d, a: d.send(12, 1, None), lambda d, a: d.send(11, 0, None),
                    lambda d, a: d.ready(12, a._replace(serial=2), 0, 1)):
            d, (a, b) = cohort()
            with self.assertRaises(ValueError):
                bad(d, a)
            with self.assertRaises(ValueError):
                d.send(20, 0, a)

    def test_limit_no_silent_pruning(self):
        d, _ = cohort(limit=1)
        with self.assertRaises(ValueError):
            d.send(13, 0, None)

    def test_dropped_receipt_recovery(self):
        r = Retirement(3, 2)
        self.assertEqual(r.ingest(1, Closed(3, (0, 0))), ())
        self.assertEqual(r.ingest(2, Closed(3, (0, 2))), ((1, 1, 2),))
        self.assertEqual(r.ingest(3, Closed(3, (0, 1))), ())
        self.assertEqual(r.ingest(4, Closed(3, (0, 2))), ())
        self.assertEqual(r.ingest(5, Closed(3, (1, 2))), ((0, 1, 1),))

    def test_reject_incomparable_or_foreign(self):
        for snapshot in (Closed(3, (0, 1)), Closed(6, (1, 0)), Closed(3, (True, 1)),
                         Closed(3, (0,))):
            r = Retirement(3, 2)
            r.ingest(1, Closed(3, (1, 0)))
            with self.assertRaises(ValueError):
                r.ingest(2, snapshot)
            with self.assertRaises(ValueError):
                r.ingest(3, Closed(3, (1, 1)))
