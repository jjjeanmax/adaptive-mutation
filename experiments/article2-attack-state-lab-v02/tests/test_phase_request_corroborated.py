"""Two summary channels corroborate an earlier outcome, never the current call."""
from itertools import permutations, product
from time import perf_counter_ns
import unittest

from phase_request_checked import receive
from phase_request_corroborated import PairTotals
from phase_request_history import Completion, Query
from phase_request_reconciled import CompletedGroups
from phase_request_total import Total, Window, reconcile


W = Window('0', 0, 10)
T = Total(W, ('a', 'b'), 2, 10)
R = T._replace(keys=('b', 'a'), received=12)


class Corroboration(unittest.TestCase):
    def test_exhaustive_single_fault_and_correct_recovery(self):
        # Vary the true outcomes, every subset hidden, and every possible
        # in-range wrong total on either side. The visible bits are trusted.
        for n in range(1, 6):
            names = tuple(map(str, range(n)))
            for truth in product((False, True), repeat=n):
                left = Total(W, names, sum(truth), 10)
                right = Total(W, names[::-1], sum(truth), 12)
                for hidden in product((False, True), repeat=n):
                    known = {k: None if h else b for k, h, b in zip(names, hidden, truth)}
                    expected = reconcile(W, known, left, 13)
                    result = PairTotals(10).advance(13, (left,), (right,))
                    self.assertEqual(result, (left._replace(received=12),))
                    self.assertEqual(reconcile(W, known, result[0], 13), expected)
                    for j, k in enumerate(names):
                        if k in expected.updates:
                            self.assertTrue(hidden[j])
                            self.assertIs(expected.updates[k], truth[j])
                    for wrong in range(n + 1):
                        if wrong == sum(truth):
                            continue
                        for a, b in ((left._replace(successes=wrong), right),
                                     (left, right._replace(successes=wrong))):
                            gate = PairTotals(10)
                            self.assertEqual(gate.advance(13, (a,), (b,)), ())
                            self.assertEqual(gate.stats['conflict'], 1)

    def test_correlated_fault_is_not_detectable(self):
        # Both outcomes are successes. Both sources undercount by one.
        wrong = T._replace(successes=1)
        pair = PairTotals(10).advance(13, (wrong,), (R._replace(successes=1),))
        known = dict(a=True, b=None)
        self.assertEqual(reconcile(W, known, T, 13).updates, {'b': True})
        self.assertEqual(reconcile(W, known, pair[0], 13).updates, {'b': False})

    def test_strict_arrival_and_both_delivery_orders(self):
        for a, b in ((T, R), (R, T)):
            gate = PairTotals(10)
            self.assertEqual(gate.advance(10, (a,), (b,)), ())
            self.assertFalse(gate.pending)
            # A report stamped at tick 10 may first be used at tick 11.
            self.assertEqual(gate.advance(11, (a,) if a == T else (),
                                          (b,) if b == T else ()), ())
            self.assertEqual(gate.advance(12, (), ()), ())
            self.assertEqual(gate.advance(13, (a,) if a == R else (),
                                          (b,) if b == R else ()),
                             (a._replace(received=12),))
            self.assertFalse(gate.pending)
            late = T._replace(received=13)
            self.assertEqual(gate.advance(14, (late,), (late,)), ())
            self.assertEqual(gate.stats['agree'], 1)

    def test_age_is_checked_at_use_not_just_receipt(self):
        for tick in (39, 40, 100):
            gate = PairTotals(10, max_age=30)
            self.assertEqual(gate.advance(11, (T,), ()), ())
            self.assertEqual(bool(gate.advance(tick, (), (R,))), tick < 40)
            self.assertEqual(gate.stats['expired'], int(tick >= 40))
            self.assertFalse(gate.pending)
        self.assertEqual(PairTotals(10, 30).advance(40, (T,), (R,)), ())
        gate = PairTotals(10, 30)
        self.assertEqual(gate.advance(11, (T,), ()), ())
        self.assertEqual(gate.advance(40, (), ()), ())
        self.assertFalse(gate.pending)

    def test_delivery_cannot_be_backdated(self):
        gate = PairTotals(10)
        self.assertEqual(gate.advance(12, (), ()), ())
        self.assertEqual(gate.advance(13, (T,), (R,)), ())
        self.assertEqual(gate.stats['unavailable'], 1)
        self.assertFalse(gate.advance(14, (), ()))

    def test_duplicate_sender_invalidates_batch_even_if_numbers_agree(self):
        for a, b in (((T, T), (R,)), ((T,), (R, R)),
                     ((T, T._replace(successes=1)), (R,))):
            gate = PairTotals(10)
            self.assertEqual(gate.advance(13, a, b), ())
            self.assertEqual(gate.stats['invalid'], 1)
            self.assertFalse(gate.pending)
        gate = PairTotals(10)
        self.assertEqual(gate.advance(11, (T,), ()), ())
        self.assertEqual(gate.advance(13, (R,), (R,)), ())
        retry = T._replace(received=13)
        self.assertEqual(gate.advance(14, (retry,), (retry,)), ())

    def test_order_and_isolation_of_scopes_and_windows(self):
        first = T
        second = Total(Window('1', 0, 10), ('c',), 0, 10)
        third = Total(Window('0', 10, 20), ('d',), 1, 20)
        for a in permutations((first, second, third)):
            for b in permutations((R, second, third)):
                gate = PairTotals(10)
                out = gate.advance(21, a, b)
                self.assertCountEqual(out, (T._replace(received=12), second, third))
                self.assertEqual(gate.stats['agree'], 3)
        for other in (R._replace(window=Window('1', 0, 10)),
                      R._replace(window=Window('0', 10, 20), received=20)):
            self.assertEqual(PairTotals(10).advance(21, (T,), (other,)), ())

    def test_wrong_membership_is_final(self):
        gate = PairTotals(10)
        self.assertEqual(gate.advance(13, (T,), (R._replace(keys=('a', 'c')),)), ())
        self.assertEqual(gate.stats['membership'], 1)
        retry = T._replace(received=13)
        self.assertEqual(gate.advance(14, (retry,), (retry,)), ())
        self.assertFalse(gate.pending)

    def test_invalid_shapes_cannot_produce_a_total(self):
        for bad in (None, tuple(T), T._replace(received=9), T._replace(received=10.0),
                    T._replace(window=Window('0', 1, 11), received=11),
                    T._replace(window=Window('0', 0, 9)),
                    T._replace(window=Window('', 0, 10)),
                    T._replace(keys=('a', 'a')), T._replace(keys=('a', ' ')),
                    T._replace(keys=[], successes=0), T._replace(keys=(), successes=0),
                    T._replace(keys=('a', None)), T._replace(successes=3),
                    T._replace(successes=-1), T._replace(successes=True)):
            gate = PairTotals(10)
            self.assertEqual(gate.advance(13, (bad,), (bad,)), ())
            self.assertFalse(gate.pending)
        for bad in (True, 0, -1, 1.0, None):
            with self.assertRaises(ValueError):
                PairTotals(bad)
            with self.assertRaises(ValueError):
                PairTotals(10, bad)
        gate = PairTotals(10)
        self.assertEqual(gate.advance(11, (T,), ()), ())
        for args in ((11, (), ()), (10, (), ()), (True, (), ()), (13, [], ()), (13, (), None)):
            with self.assertRaises(ValueError):
                gate.advance(*args)
        self.assertEqual(gate.advance(13, (), (R,)), (T._replace(received=12),))

    def test_agreement_does_not_override_primary_records(self):
        for report, reason in ((T, 'resolved'), (T._replace(keys=('a', 'c')), 'membership'),
                               (T._replace(successes=0), 'conflict')):
            h = CompletedGroups(([{} for _ in range(6)], 530000), {}, 10, 30)
            gate = PairTotals(10, 30)
            self.assertTrue(h.advance(1, gate.advance(1, (), ())))
            state = h.state
            group = []
            for name in ('a', 'b'):
                q = Query(name, 's', 1, 'GET')
                start = perf_counter_ns()
                receive(state, state.version, 1, q, q, start, True, state.owner,
                        q, start, True, 0, 0)
                group.append((Completion(q, 's', 200, name == 'a'), None))
            self.assertTrue(h.finish(1, tuple(group), complete=True))
            self.assertEqual(gate.advance(11, (report,), ()), ())
            self.assertIsNone(state.owner.partial.rows['s'][-1][-1])
            self.assertTrue(h.advance(13, gate.advance(13, (), (report._replace(received=12),))))
            self.assertEqual(gate.stats['agree'], 1)
            self.assertEqual(h.stats[reason], 1)
            self.assertEqual(state.owner.partial.rows['s'][-1][-1],
                             0 if reason == 'resolved' else None)
