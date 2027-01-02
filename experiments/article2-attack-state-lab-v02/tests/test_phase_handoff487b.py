import unittest
from queue import Empty, Queue

from phase_handoff487b import Lifetime


class Payload:
    def __init__(self, x):
        self.x = x


class LifetimeTest(unittest.TestCase):
    def setUp(self):
        self.sub = Lifetime()
        self.key = object()

    def test_queue_and_live_receiver(self):
        q = Queue()
        value = Payload(3)
        self.sub.subscribe(self.key, value)
        q.put(value)
        del value
        self.assertRaises(Empty, self.sub.apply, 0)
        current = q.get()
        self.assertRaises(Empty, self.sub.apply, 0)
        del current
        self.assertTrue(self.sub.apply(0, lambda: 10))
        self.assertEqual(self.sub.stamps[self.key, 'released'], 10)
        self.assertFalse(self.sub.subscribed(self.key))

    def test_copy_does_not_keep_input_alive(self):
        value = Payload(3)
        self.sub.subscribe(self.key, value)
        copy = Payload(value.x)
        del value
        self.assertTrue(self.sub.apply(0))
        self.assertEqual(copy.x, 3)

    def test_two_receivers_and_cache(self):
        one = two = cache = Payload(3)
        self.sub.subscribe(self.key, one)
        del one, two
        self.assertRaises(Empty, self.sub.apply, 0)
        del cache
        self.assertTrue(self.sub.apply(0))

    def test_distinct_equal_values_and_replays(self):
        a, b = Payload(1), Payload(1)
        sibling = object()
        self.sub.subscribe(self.key, a)
        self.sub.subscribe(sibling, b)
        self.sub.signal(object(), 'root')
        self.assertFalse(self.sub.apply(0))
        self.sub.signal(self.key, 'root')
        self.sub.signal(self.key, 'root')
        self.assertTrue(self.sub.apply(0))
        self.assertFalse(self.sub.apply(0))
        self.assertRaises(ValueError, self.sub.signal, self.key, 'released')
        del a
        self.assertTrue(self.sub.apply(0))
        self.assertTrue(self.sub.subscribed(sibling))
        self.assertRaises(ValueError, self.sub.subscribe, self.key, b)
