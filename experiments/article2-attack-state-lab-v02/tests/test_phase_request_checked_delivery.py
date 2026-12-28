"""Compatibility and invalid-input checks using only synthetic local observations."""
from importlib.util import module_from_spec, spec_from_file_location
import multiprocessing as mp
from pathlib import Path
import sysconfig
from time import perf_counter_ns
import unittest
from unittest.mock import patch

from phase_request_decision_counter import DecisionCounter, LIMIT
from phase_request_during_work import DuringWork
from phase_request_early_receipt import ReportSlot
from phase_request_single_slot import guard

NAME = 'phase_request_checked_delivery'
OUT = Path(__file__).resolve().parents[3] / '.venv' / 'local269'
TARGET = OUT / (NAME + sysconfig.get_config_var('EXT_SUFFIX'))
if TARGET.is_file():
    spec = spec_from_file_location(NAME, TARGET)
    fast = module_from_spec(spec)
    spec.loader.exec_module(fast)


@unittest.skipUnless(TARGET.is_file(), 'build_phase_checked_delivery.py required')
class CheckedDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.ctx = mp.get_context('spawn')
        self.slot = ReportSlot(self.ctx)
        self.sender = fast.Publisher(self.slot)
        self.counter = DecisionCounter()
        self.worker = fast.Receiver(self.slot, self.counter)

    def test_wire_in_both_directions(self):
        # A run of control jobs can create a serial gap between observed groups.
        self.sender.publish(7, 1, 1, 2, 8)
        with self.assertRaises(RuntimeError):
            self.sender.publish(8, 2, 1, 2, 16)
        self.assertEqual(self.slot.take(7, 1, 1)[:2], (2, 8))
        with self.assertRaises(ValueError):
            self.sender.publish(7, 2, 2, 3, 32)
        counter = DecisionCounter(11)
        worker = fast.Receiver(self.slot, counter)
        for i in range(1, 64):
            start = perf_counter_ns()
            worker.begin(11+i, i, start)
            self.assertEqual((worker.applied, worker.spent, worker.attempts), (None, 0, 0))
            self.assertIs(worker.observe(False), False)
            (self.slot if i % 2 else self.sender).publish(11+i, i, start, start, i)
            self.assertIs(worker.observe(i % 2 == 0), True)
            probe, received, use, end, issued, mask, chosen, hit = worker.applied
            self.assertTrue(start <= probe <= received <= use <= end)
            self.assertEqual((issued, mask, chosen, hit), (start, i, i, True))
            self.assertEqual((worker.attempts, counter.totals[i]), (2, 1))
            self.assertGreaterEqual(worker.spent, end - probe)
            with self.assertRaises(ValueError):
                worker.observe(True)
        self.assertEqual(self.slot._sent, self.slot._seen)
        self.assertEqual(sum(counter.totals), 63)

    def test_differential_clock_and_attempts(self):
        # Deterministic paired comparisons, including a final miss and a late hit.
        for hits in (None, 1, 3, 9):
            with self.subTest(hits=hits):
                left, right = ReportSlot(self.ctx), ReportSlot(self.ctx)
                a = DecisionCounter(clock=iter([310, 340]).__next__)
                b = DecisionCounter(clock=iter([310, 340]).__next__)
                old, new = DuringWork(left, a), fast.Receiver(right, b)
                new.begin(1, 1, 100)
                with patch('phase_request_during_work.perf_counter_ns', return_value=200), \
                        patch('phase_request_operation_slot.now', return_value=200), \
                        patch.object(fast, 'perf_counter_ns', return_value=200):
                    for j in range(1, 10):
                        if j == hits:
                            left.publish(1, 1, 100, 120, 35)
                            fast.Publisher(right).publish(1, 1, 100, 120, 35)
                        self.assertEqual(old.observe(1, 1, 100, j == 9), new.observe(j == 9))
                        self.assertEqual((old.applied, old.attempts, old.spent, a.totals),
                                         (new.applied, new.attempts, new.spent, b.totals))
                        if new.applied:
                            break

    def test_late_audit_never_replaces_fallback(self):
        start = perf_counter_ns()
        self.worker.begin(1, 1, start)
        self.assertTrue(self.worker.observe(True))
        self.assertEqual(self.worker.applied[4:], (start, 63, 63, False))
        self.assertEqual(self.worker.applied[1], 0)
        self.sender.publish(1, 1, start, start, 32)
        self.assertEqual(self.slot.receive(1, 1)[:3], (start, start, 32))
        self.assertEqual((self.counter.totals[32], self.counter.totals[63]), (0, 1))
        self.worker.begin(2, 2, perf_counter_ns())
        self.assertFalse(self.worker.observe(False))

    def test_expiry_and_end_of_write(self):
        for use in (LIMIT, LIMIT + 1):
            slot = ReportSlot(self.ctx)
            counter = DecisionCounter(clock=iter((use, LIMIT + 2)).__next__)
            worker = fast.Receiver(slot, counter)
            worker.begin(1, 1, 1)
            fast.Publisher(slot).publish(1, 1, 1, 2, 4)
            with patch.object(fast, 'perf_counter_ns', return_value=3):
                worker.observe(False)
            chosen = 4 if use == LIMIT else 63
            self.assertEqual(worker.applied, (3, 3, use, LIMIT+2, 2, 4, chosen, True))
            self.assertEqual(counter.totals[chosen], 1)

    def test_bad_arguments_do_not_consume(self):
        for i in range(5):
            for value in (0, -1, 2**64, True, 1.0, None):
                args = [1, 1, 1, 2, 1]
                args[i] = value
                with self.assertRaises(ValueError):
                    self.sender.publish(*args)
        for args in ((1, 1, 4, 3, 1), (1, 1, 1, 1, 64)):
            with self.assertRaises(ValueError):
                self.sender.publish(*args)
        with self.assertRaises(ValueError):
            self.worker.observe(False)
        for args in ((True, 1, 1), (1, 1.0, 1), (1, 1, -1), (1, 1, 2**64),
                     (2, 1, 1), (1, 2, 1), (1, 1, False)):
            with self.assertRaises(ValueError):
                self.worker.begin(*args)
        self.worker.begin(1, 1, 1)
        with self.assertRaises(ValueError):
            self.worker.begin(1, 1, 1)
        with self.assertRaises(ValueError):
            self.worker.observe(1)
        self.assertEqual(self.worker.attempts, 0)
        self.sender.publish(1, 1, 1, 1, 4)
        self.worker.observe(True)
        with self.assertRaises(ValueError):
            self.worker.begin(2, 2, 1)
        self.assertEqual(sum(self.counter.totals), 1)

    def test_corruption_and_wrong_identity_even_with_valid_checksum(self):
        for index, replacement in ((0, 3), (1, 5), (2, 2), (3, 2), (3, 2**64-1),
                                   (4, 0), (4, 64), (5, 0)):
            slot = ReportSlot(self.ctx)
            worker = fast.Receiver(slot, self.counter)
            worker.begin(1, 1, 3)
            fast.Publisher(slot).publish(1, 1, 3, 4, 8)
            slot._data[index] = replacement
            if index != 5:
                slot._data[5] = guard(*slot._data[:5])
            with self.assertRaises(ValueError):
                worker.observe(False)
            self.assertIsNone(worker.applied)
            self.assertEqual((slot._seen, sum(self.counter.totals)), (0, 0))

    def test_wire_word_limits(self):
        n = 2**64 - 1
        self.sender.publish(n, n, n-1, n, 63)
        self.assertEqual(self.slot._data[:], [n, n, n-1, n, 63, guard(n, n, n-1, n, 63)])

    def test_invalid_layout(self):
        self.slot._data = self.ctx.RawArray('Q', 5)
        with self.assertRaises(ValueError):
            fast.Publisher(self.slot)
        with self.assertRaises(ValueError):
            fast.Receiver(self.slot, self.counter)
