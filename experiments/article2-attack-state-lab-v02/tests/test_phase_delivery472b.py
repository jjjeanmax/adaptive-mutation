from types import SimpleNamespace
import unittest

from phase_consumer472 import Consumer
from phase_delivery472b import Delivery


class TestDelivery(unittest.TestCase):
    def setUp(self):
        self.m = SimpleNamespace(all={0, 1}, rows=[
            {op: (mask, {None: 1-i}) for op in 'CR'}
            for i, mask in enumerate((1, 32))])
        self.a, self.b = Consumer(self.m), Consumer(self.m, 1)
        self.x, self.y = self.a.reserve('R'), self.b.reserve('R')
        self.box = Delivery(self.x, self.y)
        self.received = []

    def test_second_copy(self):
        self.assertEqual(self.box.early, 33)
        self.assertEqual(self.box.send(self.x, self.received.append), (1, True))
        self.assertEqual(self.box.send(self.y, self.received.append), (32, False))
        self.assertEqual(self.received, [self.x])
        self.assertEqual((self.a.state, self.b.state), (1, 1))

    def test_reverse(self):
        for d in (self.y, self.x):
            self.box.send(d, self.received.append)
        self.assertEqual(self.received, [self.x])

    def test_stale(self):
        self.box.close()
        for d in (self.x, self.a.reserve('R'), None):
            with self.assertRaises(ValueError):
                self.box.send(d, self.received.append)
        self.assertFalse(self.received)

    def test_reentrant(self):
        def receive(d):
            with self.assertRaises(ValueError):
                self.box.send(d, self.received.append)
        self.box.send(self.x, receive)
        self.assertFalse(self.received)

    def test_deny_once(self):
        self.box.send(self.y, self.received.append)
        with self.assertRaises(ValueError):
            self.box.send(self.y, self.received.append)
        self.assertFalse(self.received)

    def test_no_retry_after_callback_error(self):
        def unavailable(d):
            raise OSError()
        with self.assertRaises(OSError):
            self.box.send(self.x, unavailable)
        with self.assertRaises(ValueError):
            self.box.send(self.x, self.received.append)

    def test_not_read(self):
        self.box.close()
        d = self.b.reserve('C')
        self.assertEqual(Delivery(d).send(d, self.received.append), (32, True))

    def test_ambiguous(self):
        self.box.close()
        self.m.rows[0]['R'] = (33, {})
        d = self.a.reserve('R')
        self.assertEqual(Delivery(d).send(d, self.received.append), (33, True))
