import unittest

from phase_request_receiver_slot import ReceiverSlot, Group, LIMIT


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.items = [[] for _ in range(64)]
        self.key = Group(3,5,8,2)
        self.slot = ReceiverSlot(self.key,self.items)
        self.masks = bytes([1,32])

    def send(self):
        return self.slot.publish(self.key,self.masks,clock=lambda:20)

    def test_consumed_destinations_are_the_prepared_objects(self):
        r = self.send()
        self.assertIs(self.slot.consume(self.key,10,clock=lambda:21),r)
        self.assertIs(r.targets[1],self.items[32])
        with self.assertRaises(ValueError):
            self.send()
        with self.assertRaises(ValueError):
            self.slot.consume(self.key,10)

    def test_missing_and_late_cannot_be_retried(self):
        self.assertIsNone(self.slot.consume(self.key,10))
        self.send()
        with self.assertRaises(ValueError):
            self.slot.consume(self.key,10,clock=lambda:21)

    def test_nonblocking(self):
        self.send()
        with self.slot._guard:
            self.assertIsNone(self.slot.consume(self.key,10,clock=lambda:21))

    def test_bad_values_and_binding(self):
        for i in range(4):
            bad = list(self.key)
            bad[i] += 1
            with self.assertRaises(ValueError):
                self.slot.publish(Group(*bad),self.masks)
        for masks in (b'',bytes([0,2]),bytes([5,64]),bytearray(self.masks)):
            with self.assertRaises(ValueError):
                self.slot.publish(self.key,masks)
        self.send()
        self.assertIsNone(self.slot.consume(self.key._replace(group=6),10,clock=lambda:30))

    def test_strict_expiry(self):
        for now,expected in [(19,False),(20,True),(9+LIMIT,True),(10+LIMIT,False)]:
            slot = ReceiverSlot(self.key,self.items)
            slot.publish(self.key,self.masks,clock=lambda:20)
            self.assertEqual(slot.consume(self.key,10,clock=lambda:now) is not None,expected)
