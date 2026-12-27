from concurrent.futures import Future
import unittest

from phase_request_nested_exit232b import NestedExits
from phase_task_completion import Task


TASK = Task('numeric', 'session', '1', 'A', 'mono', 'sum')


class NestedTest(unittest.TestCase):
    def test_parent_exit_child_missing_then_refresh(self):
        monitor = NestedExits()
        a, b = Future(), Future()
        monitor.register(TASK, (a, b), certified_size=2, subscribed=(True, False))
        a.set_result(1)
        signal = monitor.receive()
        self.assertIsNone(monitor.deliver(signal))
        self.assertIsNone(monitor.refresh(TASK))
        self.assertEqual(monitor.review(TASK, 8).status, 'unknown')
        b.set_exception(ArithmeticError())
        self.assertIsNone(monitor.receive())
        self.assertEqual(monitor.review(TASK, 8).status, 'unknown')
        self.assertEqual(monitor.refresh(TASK).task, TASK)
        self.assertIsNone(monitor.deliver(signal))
        self.assertIsNone(monitor.refresh(TASK))
        self.assertEqual(monitor.review(TASK, 8).status, 'completed')

    def test_missing_membership_and_unrelated_generation(self):
        monitor = NestedExits()
        a = Future()
        a.set_result(1)
        monitor.register(TASK, (a,), certified_size=2, subscribed=(True,))
        self.assertIsNone(monitor.deliver(monitor.receive()))
        self.assertIsNone(monitor.refresh(TASK))
        self.assertEqual(monitor.review(TASK, 8).status, 'incomplete')
        self.assertEqual(monitor.review(TASK, 8).remaining, 63)
        with self.assertRaises(ValueError):
            monitor.register(TASK._replace(version='2'), (a,), certified_size=1, subscribed=(True,))
        self.assertEqual(monitor.review(TASK._replace(version='2'), 8).status, 'unbound')

    def test_out_of_order_and_late_duplicate(self):
        monitor = NestedExits()
        new = TASK._replace(version='2')
        a, b, c = Future(), Future(), Future()
        monitor.register(TASK, (a, b), certified_size=2, subscribed=(True, True))
        b.cancel()
        first = monitor.receive()
        self.assertIsNone(monitor.deliver(first))
        a.set_result(42)
        late = monitor.receive()
        monitor.register(new, (c,), certified_size=1, subscribed=(True,))
        self.assertIsNone(monitor.deliver(late._replace(task=new)))
        self.assertEqual(monitor.deliver(late).task, TASK)
        self.assertIsNone(monitor.deliver(late))
        self.assertEqual(monitor.review(new, 8).remaining, 8)

    def test_reject_ambiguous_enrollment(self):
        monitor = NestedExits()
        a = Future()
        with self.assertRaises(ValueError):
            monitor.register(TASK, (a, a), certified_size=2, subscribed=(True, True))
        with self.assertRaises(ValueError):
            monitor.register(TASK, (a,), certified_size=True, subscribed=(True,))
        monitor.register(TASK, (a,), certified_size=None, subscribed=(False,))
        a.set_result(1)
        self.assertIsNone(monitor.refresh(TASK))
        self.assertEqual(monitor.review(TASK, 8).status, 'incomplete')
