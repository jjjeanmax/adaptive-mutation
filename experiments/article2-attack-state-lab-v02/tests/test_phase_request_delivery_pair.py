"""One local producer and one numerical consumer, with an explicit barrier."""
from multiprocessing import get_context
from time import perf_counter_ns
import unittest
from unittest.mock import patch

from phase_request_delivery_pair import LIMIT, PairDelivery


CTX = get_context('spawn')
PAIR = ((1, 63), (32, 4))
CLOCK = 'phase_request_delivery_pair.now'


def read_group(slot, pipe):
    pipe.send('ready')
    serial, start, n = pipe.recv()
    ticket = slot.open(serial, start, n)
    pipe.send(tuple(ticket.probe(j) for j in range(n)))
    pipe.close()


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.slot = PairDelivery(CTX, 2)

    def test_spawn(self):
        parent, child = CTX.Pipe()
        worker = CTX.Process(target=read_group, args=(self.slot, child))
        worker.start()
        child.close()
        try:
            self.assertTrue(parent.poll(15))
            self.assertEqual(parent.recv(), 'ready')
            start = perf_counter_ns()
            self.assertGreaterEqual(self.slot.publish(3, start, PAIR), start)
            parent.send((3, start, 2))
            self.assertTrue(parent.poll(15))
            self.assertEqual(parent.recv(), PAIR)
        finally:
            parent.close()
            worker.join(15)
            if worker.is_alive():
                worker.terminate()
                worker.join(5)
        self.assertEqual(worker.exitcode, 0)

    def test_one_hit_per_request(self):
        start = perf_counter_ns()
        ticket = self.slot.open(1, start, 2)
        self.assertIsNone(ticket.probe(0))
        self.slot.publish(1, start, PAIR)
        self.assertEqual(ticket.probe(0), PAIR[0])
        self.assertIsNone(ticket.probe(0))
        self.assertEqual(ticket.probe(1), PAIR[1])
        self.assertIsNone(ticket.probe(1))

    def test_second_miss_is_final(self):
        start = perf_counter_ns()
        ticket = self.slot.open(1, start, 2)
        self.assertIsNone(ticket.probe(0))
        self.assertIsNone(ticket.probe(0))
        self.slot.publish(1, start, PAIR)
        self.assertIsNone(ticket.probe(0))
        with self.slot._lock:
            self.assertIsNone(ticket.probe(1))
        self.assertEqual(ticket.probe(1), PAIR[1])

    def test_header_mismatch_and_old_ticket(self):
        start = perf_counter_ns()
        for header in ((2, start, 2), (1, start+1, 2), (1, start, 1)):
            slot = PairDelivery(CTX)
            slot.publish(1, start, PAIR)
            self.assertIsNone(slot.open(*header).probe(0))
        old = self.slot.open(1, start, 2)
        self.slot.publish(1, start, PAIR)
        new = self.slot.open(2, start, 1)
        self.assertIsNone(old.probe(0))
        self.assertIsNone(new.probe(0))
        self.slot.publish(2, start, (PAIR[1],))
        self.assertEqual(new.probe(0), PAIR[1])
        for serial in (1, 2):
            with self.assertRaises(ValueError):
                self.slot.open(serial, start, 1)
            with self.assertRaises(ValueError):
                self.slot.publish(serial, start, PAIR)

    def test_bad_arguments(self):
        for cap in (True, 1.0, -1, 0, 4097):
            with self.assertRaises(ValueError):
                PairDelivery(CTX, cap)
        for serial, start in ((0, 0), (False, 1), (1, True), (1, -1), (1.0, 0),
                              (1, 0.0), (2**64, 0), (1, 2**64)):
            with self.assertRaises(ValueError):
                self.slot.open(serial, start, 1)
            with self.assertRaises(ValueError):
                self.slot.publish(serial, start, PAIR)
        for width in (0, 3, 1.0, True):
            with self.assertRaises(ValueError):
                self.slot.open(1, 0, width)
        for pairs in (list(PAIR), (), PAIR*2, ([2, 1],), ((1,),), ((1, 1, 1),),
                      ((0, 1),), ((1, 64),), ((1, True),), ((2.0, 3),)):
            with self.assertRaises(ValueError):
                self.slot.publish(1, 0, pairs)
        start = perf_counter_ns()
        ticket = self.slot.open(1, start, 2)
        self.slot.publish(1, start, PAIR)
        for index in (-1, 2, False, 1.0, None):
            self.assertIsNone(ticket.probe(index))
        self.assertEqual(ticket.probe(0), PAIR[0])

    def test_malformed_cell_or_future_stamp(self):
        for word in (0, 63, 64, 4097):
            slot = PairDelivery(CTX)
            start = perf_counter_ns()
            slot.publish(1, start, PAIR)
            slot._cell[4] = word
            self.assertIsNone(slot.open(1, start, 2).probe(0))
        with patch(CLOCK, return_value=200):
            self.slot.publish(1, 100, PAIR)
            self.slot._cell[3] = 201
            self.assertIsNone(self.slot.open(1, 100, 2).probe(0))

    def test_deadline_and_clock_regression(self):
        with patch(CLOCK, return_value=100):
            ticket = self.slot.open(1, 100, 2)
            self.assertEqual(self.slot.publish(1, 100, PAIR), 100)
            with self.assertRaises(ValueError):
                self.slot.open(2, 101, 2)
        with patch(CLOCK, return_value=100+LIMIT-1):
            self.assertEqual(ticket.probe(0), PAIR[0])
        with patch(CLOCK, return_value=100+LIMIT):
            self.assertIsNone(ticket.probe(1))
        with patch(CLOCK, return_value=99):
            with self.assertRaises(ValueError):
                self.slot.publish(2, 100, PAIR)
            with self.assertRaises(ValueError):
                self.slot.open(2, 100, 2)
        with patch(CLOCK, return_value=100+2*LIMIT):
            self.slot.publish(2, 100+LIMIT, PAIR)
            self.assertIsNone(self.slot.open(2, 100+LIMIT, 2).probe(1))
