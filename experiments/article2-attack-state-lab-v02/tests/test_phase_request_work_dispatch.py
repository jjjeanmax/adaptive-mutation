"""Single producer, one outstanding numerical job, no actual services."""
import multiprocessing
import unittest

from phase_request_work_dispatch import WORK,WorkDispatch


class Dispatch(unittest.TestCase):
    def make(self):
        return WorkDispatch(multiprocessing.get_context('spawn'),None)

    def test_round_trip(self):
        d = self.make()
        for serial,pos in ((1,1),(2,2),(3,1)):
            d.send_bytes(WORK.pack(serial,pos,3))
            start,stamp = d.receive(serial,pos)
            self.assertEqual(start,3)
            self.assertGreaterEqual(stamp,start)

    def test_overwrite(self):
        d = self.make()
        d.send_bytes(WORK.pack(1,1,1))
        with self.assertRaises(RuntimeError):
            d.send_bytes(WORK.pack(2,2,2))
        self.assertEqual(d.receive(1,1)[0],1)

    def test_previous_or_skipped(self):
        d = self.make()
        for i,j in [(0,1),(2,1),(1,0)]:
            with self.assertRaises(ValueError):
                d.send_bytes(WORK.pack(i,j,0))

    def test_mismatch_and_future(self):
        for i,j,t in [(1,2,1),(2,1,1),(1,1,2**64-1)]:
            d = self.make()
            d.send_bytes(WORK.pack(1,1,t))
            with self.assertRaises(ValueError):
                d.receive(i,j)
