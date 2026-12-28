import multiprocessing as mp
import unittest

from phase_request_single_slot import SingleSlot, HEADER


class SingleSlotTests(unittest.TestCase):
    def setUp(self):
        self.channel = SingleSlot(mp.get_context('spawn'))
        self.msg = HEADER.pack(12,1,1,2,63)

    def test_roundtrip(self):
        c = self.channel
        c.send_bytes(self.msg)
        with self.assertRaises(RuntimeError):
            c.send_bytes(HEADER.pack(13,2,2,3,1))
        self.assertEqual(c.receive(12,1)[:3],(1,2,63))
        with self.assertRaises(ValueError):
            c.send_bytes(self.msg)
        with self.assertRaises(ValueError):
            c.receive(12,1)
        c.send_bytes(HEADER.pack(16,1,8,10,7))
        self.assertEqual(c.receive(16,1)[:3],(8,10,7))

    def test_wrong_position(self):
        self.channel.send_bytes(self.msg)
        with self.assertRaises(ValueError):
            self.channel.receive(12,2)

    def test_wrong_serial(self):
        self.channel.send_bytes(self.msg)
        with self.assertRaises(ValueError):
            self.channel.receive(11,1)

    def test_bad_mask_and_clock(self):
        for start,end,mask in [(1,2,0),(1,2,64),(9,7,1)]:
            with self.assertRaises(ValueError):
                self.channel.send_bytes(HEADER.pack(1,1,start,end,mask))
        self.channel.send_bytes(HEADER.pack(1,1,1,2**64-1,4))
        with self.assertRaises(ValueError):
            self.channel.receive(1,1)

    def test_damaged_buffer(self):
        for j in range(6):
            slot = SingleSlot(mp.get_context('spawn'))
            slot.send_bytes(self.msg)
            slot._data[j] ^= 1
            with self.assertRaises(ValueError):
                slot.receive(12,1)

    def test_empty(self):
        with self.assertRaises(TimeoutError):
            self.channel.receive(1,1,timeout_ns=1000)
