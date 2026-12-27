from concurrent.futures import Future
import unittest
from unittest.mock import patch

from phase_request_runtime_exit231b import RuntimeExits, Signal
from phase_task_completion import ALL, Task


A = Task('numeric', 'session', '1', 'A', 'clock', 'sum')
NEW = A._replace(version='2')
B = A._replace(scope='B')


class SharedExitTest(unittest.TestCase):
    def test_delayed_callback_preserves_new_generation_and_neighbor(self):
        monitor = RuntimeExits()
        f1, f2, f3 = Future(), Future(), Future()
        monitor.register(A, f1)
        monitor.register(B, f2)
        f1.set_result(42)
        monitor.register(NEW, f3)
        notice = monitor.receive()
        self.assertEqual(notice.task, A)
        self.assertIsNone(monitor.deliver(notice._replace(task=NEW)))
        self.assertIsNone(monitor.deliver(Signal(A, notice.observed_ns)))
        self.assertEqual(monitor.deliver(notice).task, A)
        self.assertIsNone(monitor.deliver(notice))
        self.assertEqual(monitor.review(A, 8).remaining, ALL)
        for t in (B, NEW):
            self.assertEqual(monitor.review(t, 8).remaining, 8)
        f3.set_exception(ArithmeticError())
        self.assertEqual(monitor.deliver(monitor.receive()).task, NEW)
        self.assertEqual(monitor.review(NEW, 8).remaining, ALL)
        self.assertEqual(monitor.review(B, 8).remaining, 8)
        self.assertTrue(f2.cancel())
        self.assertEqual(monitor.deliver(monitor.receive()).task, B)

    def test_missing_receipt_never_proves_completion_or_liveness(self):
        monitor = RuntimeExits()
        done = Future()
        done.set_result(1)
        monitor.register(A, done)
        self.assertIsNotNone(monitor.receive())  # drop this receipt before delivery
        self.assertIsNone(monitor.receive())
        self.assertEqual(monitor.review(A, 8).status, 'unknown')
        self.assertEqual(monitor.review(NEW, 8).status, 'unbound')
        self.assertIsNone(monitor.deliver(None))

    def test_unique_binding_and_session(self):
        monitor, future = RuntimeExits(), Future()
        monitor.register(A, future)
        for task, job in [(A, Future()), (NEW, future), (NEW, object()),
                          (NEW._replace(clock='other'), Future()),
                          (NEW._replace(session='other'), Future())]:
            with self.assertRaises(ValueError):
                monitor.register(task, job)
        with self.assertRaises(ValueError):
            monitor.receive(float('inf'))
        with self.assertRaises(ValueError):
            monitor.review(A, True)
        with self.assertRaises(ValueError):
            RuntimeExits(capacity=True)

    def test_callback_before_binding_and_strict_clock(self):
        monitor = RuntimeExits(capacity=1, margin_ns=3)
        future = Future()
        future.set_exception(ArithmeticError())
        with patch('phase_request_runtime_exit231b.now', side_effect=[100, 101, 107, 108]):
            monitor.register(A, future)
            self.assertIsNotNone(monitor.deliver(monitor.receive()))
            self.assertEqual(monitor.review(A, 8).status, 'unknown')
            self.assertEqual(monitor.review(A, 8).status, 'completed')
        with self.assertRaises(ValueError):
            monitor.register(NEW, Future())
