import multiprocessing as mp
import unittest

from phase_request_single_slot import HEADER
from phase_request_operation_slot import OperationSlot


class InFlightTests(unittest.TestCase):
    def setUp(self):
        self.slot = OperationSlot(mp.get_context('spawn'))

    def test_absence_then_audit(self):
        self.assertIsNone(self.slot.take(42,1,1))
        self.slot.send_bytes(HEADER.pack(42,1,1,2,8))
        self.assertEqual(self.slot.receive(42,1)[:3],(1,2,8))
        with self.assertRaises(ValueError):
            self.slot.take(42,1,1)

    def test_not_reusable(self):
        self.slot.send_bytes(HEADER.pack(42,1,1,2,8))
        self.assertEqual(self.slot.take(42,1,1)[:2],(2,8))
        with self.assertRaises(ValueError):
            self.slot.take(42,1,1)

    def test_no_capture_of_a_different_job(self):
        for wrong in [(42,1,0),(41,1,1),(42,2,1)]:
            slot = OperationSlot(mp.get_context('spawn'))
            slot.send_bytes(HEADER.pack(42,1,1,2,16))
            with self.assertRaises(ValueError):
                slot.take(*wrong)
