import unittest

from phase_dispatch_queue436 import EMPTY, Match, Queue, Registration


class QueueTest(unittest.TestCase):
    def test_partial_tie(self):
        q = Queue()
        a, b = Registration(2, 1, 1), Registration(2, 2, 2)
        self.assertEqual(q.batch(3, [a, b]), (EMPTY,)*5)
        self.assertEqual(q.batch(4, []), (EMPTY,)*5)
        self.assertEqual(q.batch(5, []), (EMPTY,)*5)

    def test_equal_task_distinct_sessions(self):
        q = Queue()
        a, b = Registration(2, 1, 1), Registration(2, 2, 1)
        self.assertEqual(q.batch(3, [a, b], 2), (Match(None, 1),)*5)
        self.assertEqual(q.batch(4, [])[1:4], (EMPTY,)*3)

    def test_tied_launch_missing(self):
        q = Queue()
        self.assertEqual(q.batch(10, [Registration(1, 1, 3)], 2)[1:4], (EMPTY,)*3)
        self.assertEqual(q.batch(11, [])[1:4], (EMPTY,)*3)

    def test_fifo_lifo_time(self):
        q = Queue()
        a, b = Registration(1, 1, 7), Registration(2, 2, 9)
        self.assertEqual(q.batch(61, [b, a]), (Match(2,9), Match(1,7), Match(2,9), EMPTY, EMPTY))
        self.assertEqual(q.batch(62, []), (Match(2,9), Match(2,9), EMPTY, EMPTY, Match(2,9)))
        self.assertEqual(q.batch(63, []), (EMPTY,)*5)

    def test_delay_and_strict_watermark(self):
        q = Queue()
        a, b = Registration(4, 1, 7), Registration(3, 2, 9)
        with self.assertRaises(ValueError):
            q.batch(4, [a])
        self.assertEqual(q.batch(5, [a])[3], Match(1,7))
        with self.assertRaises(ValueError):
            q.batch(5, [])
        self.assertEqual(q.batch(6, [b])[3], Match(2,9))
