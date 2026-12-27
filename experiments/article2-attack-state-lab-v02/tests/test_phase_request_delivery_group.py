from multiprocessing import get_context
from time import perf_counter_ns
import unittest
from unittest.mock import patch

from phase_request_delivery_group import GroupDelivery, LIMIT

PAIR = ((1,63),(32,4))
CLOCK = 'phase_request_delivery_group.now'


class DeliveryGroupTests(unittest.TestCase):
    def setUp(self):
        self.slot = GroupDelivery(get_context('spawn'),2)
        self.start = perf_counter_ns()

    def test_one_success_even_for_other_position(self):
        ticket = self.slot.open_group(1,self.start,2)
        self.assertIsNone(ticket.probe_group(0))
        self.slot.publish(1,self.start,PAIR)
        self.assertEqual(ticket.probe_group(0),PAIR)
        self.assertIsNone(ticket.probe_group(1))

    def test_lock_does_not_block_and_no_third_probe(self):
        ticket = self.slot.open_group(1,self.start,2)
        self.slot.publish(1,self.start,PAIR)
        with self.slot._lock:
            self.assertIsNone(ticket.probe_group(0))
            self.assertIsNone(ticket.probe_group(0))
        self.assertIsNone(ticket.probe_group(0))
        self.assertIsNone(ticket.probe_group(True))
        self.assertEqual(ticket.probe_group(1),PAIR)

    def test_ticket_invalidated_across_modes(self):
        ticket = self.slot.open_group(1,self.start,2)
        self.slot.publish(1,self.start,PAIR)
        self.slot.open(2,self.start,2)
        self.assertIsNone(ticket.probe_group(0))
        with self.assertRaises(ValueError):
            self.slot.open_group(2,self.start,2)

    def test_strict_age_and_clock(self):
        ticket = self.slot.open_group(1,self.start,2)
        self.slot.publish(1,self.start,PAIR)
        with patch(CLOCK,return_value=self.start+LIMIT):
            self.assertIsNone(ticket.probe_group(0))
        self.assertIsNone(ticket.probe_group(1))

    def test_shape_and_binding(self):
        self.slot.publish(1,self.start,PAIR)
        ticket = self.slot.open_group(1,self.start,1)
        self.assertIsNone(ticket.probe_group(0))
        ticket = self.slot.open_group(2,self.start,2)
        self.assertIsNone(ticket.probe_group(1))
        self.slot.publish(2,self.start+1,PAIR)
        self.assertIsNone(ticket.probe_group(1))

    def test_corrupted_pair_is_not_delivered(self):
        ticket = self.slot.open_group(1,self.start,2)
        self.slot.publish(1,self.start,PAIR)
        self.slot._cell[5] = 0
        self.assertIsNone(ticket.probe_group(0))


if __name__=='__main__':
    unittest.main()
