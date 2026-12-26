from multiprocessing import get_context
import unittest

from phase_request_shared_delivery import GroupDelivery, HEADER


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.slot = GroupDelivery(get_context('spawn'),[[1,2],[1,1]])
        self.key = 0,1,1,2
        self.data = HEADER.pack(*self.key)+bytes([1,16])

    def test_exactly_once(self):
        self.slot.publish(self.data)
        self.assertEqual(self.slot.probe(*self.key),self.data)
        self.assertIsNone(self.slot.probe(*self.key))
        self.assertEqual(self.slot.audit(*self.key),self.data)
        with self.assertRaises(ValueError):
            self.slot.publish(self.data)

    def test_missed_then_published(self):
        self.assertIsNone(self.slot.probe(*self.key))
        self.slot.publish(self.data)
        self.assertIsNone(self.slot.probe(*self.key))
        self.assertEqual(self.slot.audit(*self.key),self.data)

    def test_foreign_and_corrupted_packet(self):
        self.slot.publish(self.data)
        self.assertIsNone(self.slot.probe(1,1,1,1))
        self.assertIsNone(self.slot.probe(0,True,1,2))
        self.slot._buffer[self.slot._layout[0,1][2]+1] = 1
        self.assertIsNone(self.slot.probe(*self.key))

    def test_busy_never_blocks(self):
        self.slot.publish(self.data)
        with self.slot._lock:
            self.assertIsNone(self.slot.probe(*self.key))
        self.assertIsNone(self.slot.probe(*self.key))

    def test_message_shape(self):
        for bad in (b'',self.data[:-1],self.data+b'x',self.data[:-1]+bytes([0]),
                    self.data[:-1]+bytes([64]),HEADER.pack(0,1,0,2)+bytes([1,2])):
            with self.assertRaises(ValueError):
                self.slot.publish(bad)
        self.assertIsNone(self.slot.probe(*self.key))
