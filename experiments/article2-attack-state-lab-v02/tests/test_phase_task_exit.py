import multiprocessing as mp
import unittest
from unittest.mock import patch

from phase_task_completion import ALL, Task
from phase_task_exit import DedicatedExits


A = Task('service', 's', '1', 'scope', 'mono', 'operation')
B = A._replace(version='2')


def work(ready, finish, code):
    ready.set()
    if not finish.wait(30):
        raise SystemExit(99)
    raise SystemExit(code)


class DedicatedTest(unittest.TestCase):
    def child(self, code=0):
        ctx = mp.get_context('spawn')
        ready, finish = ctx.Event(), ctx.Event()
        child = ctx.Process(target=work, args=(ready, finish, code))
        child.start()

        def release():
            finish.set()
            try:
                child.sentinel
            except ValueError:
                return
            child.join(10)
            self.assertFalse(child.is_alive())
            child.close()

        self.addCleanup(release)
        self.assertTrue(ready.wait(10))
        return child, finish

    def test_lost_message_and_early_exit_are_scoped_and_sticky(self):
        a, stop_a = self.child(7)
        b, stop_b = self.child()
        exits = DedicatedExits(((A, a), (B, b)))
        self.assertEqual(exits.collect(), ())
        for t in (A, B):
            self.assertEqual(exits.review(t, 8).status, 'unknown')
        stop_a.set()
        first, = exits.collect(timeout=10)
        self.assertEqual(first.task, A)
        self.assertLessEqual(first.source_ns, first.available_ns)
        a.join(10)
        self.assertEqual(a.exitcode, 7)
        self.assertEqual(exits.collect(), ())
        self.assertEqual(exits.review(A, 8).remaining, ALL)
        self.assertEqual(exits.review(A, 8).status, 'completed')
        self.assertEqual(exits.review(B, 8).remaining, 8)
        self.assertEqual(exits.review(B, 8).status, 'unknown')
        self.assertEqual(exits.review(A._replace(version='3'), 8).status, 'unbound')
        stop_b.set()
        second, = exits.collect(timeout=10)
        self.assertEqual(second.task, B)
        self.assertEqual(exits.collect(), ())
        b.join(10)
        self.assertEqual(b.exitcode, 0)
        for t in (A, B):
            self.assertEqual(exits.review(t, 8).remaining, ALL)

    def test_handle_and_task_are_one_to_one(self):
        with self.assertRaises(ValueError):
            DedicatedExits([])
        with self.assertRaises(ValueError):
            DedicatedExits([(A, object())])
        with self.assertRaises(ValueError):
            DedicatedExits([(A, mp.get_context('spawn').Process())])
        a, _ = self.child()
        with self.assertRaises(ValueError):
            DedicatedExits([(A, a), (B, a)])
        with self.assertRaises(ValueError):
            DedicatedExits([(A, a), (A, a)])
        exits = DedicatedExits([(A, a)])
        with self.assertRaises(ValueError):
            exits.review(A, True)
        with self.assertRaises(ValueError):
            exits.collect(timeout=-1)
        with self.assertRaises(ValueError):
            exits.collect(timeout=float('nan'))

    def test_receipt_must_be_strictly_prior_under_clock_margin(self):
        a, stop = self.child()
        exits = DedicatedExits([(A, a)], margin_ns=10)
        stop.set()
        a.join(10)
        self.assertEqual(a.exitcode, 0)
        with patch('phase_task_exit.perf_counter_ns', side_effect=[100, 101, 121, 122]):
            self.assertEqual(len(exits.collect(timeout=2)), 1)
            self.assertEqual(exits.review(A, 8).status, 'unknown')
            self.assertEqual(exits.review(A, 8).status, 'completed')

    def test_wait_failure_is_not_an_exit(self):
        a, _ = self.child()
        exits = DedicatedExits([(A, a)])
        with patch('phase_task_exit.wait', side_effect=OSError):
            self.assertEqual(exits.collect(), ())
        self.assertEqual(exits.review(A, 8).status, 'unavailable')
        self.assertEqual(exits.review(A, 8).remaining, ALL)

    def test_closed_handle_cannot_move_to_another_generation(self):
        a, stop = self.child()
        exits = DedicatedExits([(A, a)])
        stop.set()
        a.join(10)
        self.assertEqual(a.exitcode, 0)
        a.close()
        self.assertEqual(exits.collect(), ())
        self.assertEqual(exits.review(A, 8).status, 'unavailable')
