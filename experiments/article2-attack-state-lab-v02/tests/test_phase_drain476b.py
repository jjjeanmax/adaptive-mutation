import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from phase_drain476b import Dedicated, Receiver


class DrainTests(unittest.TestCase):
    def test_exact_generation(self):
        r = Receiver()
        a, b = r.enroll(), r.enroll()
        self.assertIsNone(r.receive(Receiver().enroll()))
        self.assertIsInstance(r.receive(a), int)
        self.assertIsNone(r.receive(a))
        self.assertTrue(r.retained(b))
        self.assertFalse(r.retained(a))

    def test_drains_queue_before_notification(self):
        gate, done = Event(), Event()
        pool = Dedicated()
        seen = []
        with pool.pool, ThreadPoolExecutor(1) as supervisor:
            first = pool.pool.submit(gate.wait, 5)
            second = pool.pool.submit(done.set)
            future = supervisor.submit(pool.drain, lambda: seen.append(done.is_set()))
            try:
                self.assertFalse(future.done())
            finally:
                gate.set()
            future.result(timeout=5)
            self.assertTrue(first.result())
            self.assertIsNone(second.result())
            self.assertEqual(seen,[True])
            self.assertRaises(RuntimeError,pool.pool.submit,done.set)
            self.assertRaises(RuntimeError,pool.drain,done.set)

    def test_no_assumption_about_other_pool(self):
        event = Event()
        pool = Dedicated()
        with ThreadPoolExecutor(1) as other, pool.pool:
            work = other.submit(event.wait,5)
            try:
                self.assertRaises(TypeError,pool.drain,None)
                seen = []
                pool.drain(lambda:seen.append(work.done()))
                self.assertEqual(seen,[False])
            finally:
                event.set()

    def test_duplicate_delivery(self):
        receiver = Receiver()
        key = receiver.enroll()
        with ThreadPoolExecutor(2) as pool:
            receipts = list(pool.map(receiver.receive,[key]*10))
        self.assertEqual(sum(r is not None for r in receipts),1)
