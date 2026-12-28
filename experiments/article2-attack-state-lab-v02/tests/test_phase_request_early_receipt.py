from array import array
import multiprocessing as mp
import unittest
from unittest.mock import patch

from phase_request_early_receipt import ReportSlot, ReadyWorker, parts
from phase_request_decision_counter import DecisionCounter
from phase_request_during_work import DuringWork


class EarlierTests(unittest.TestCase):
    def setUp(self):
        ctx = mp.get_context('spawn')
        self.source = ReadyWorker(ctx, None)
        self.phase = ReportSlot(ctx)

    def test_exact_work(self):
        for size in (4096,65536):
            data = array('I', range(size//4))
            blocks = parts(data)
            self.assertEqual(list(map(len, blocks)), [32,96]+[128]*(size//512-1))
            self.assertEqual([x for b in blocks for x in b], list(data))
        with self.assertRaises(ValueError):
            parts(array('I', range(257)))

    def test_consumed_once(self):
        self.source.offer(1,1,1)
        with self.assertRaises(RuntimeError):
            self.source.offer(2,2,2)
        self.assertEqual(self.source.receive(1,1)[0], 1)
        with self.assertRaises(ValueError):
            self.source.receive(1,1)
        self.source.offer(2,1,3)
        self.assertEqual(self.source.receive(2,1)[0], 3)

    def test_bad_dispatch(self):
        for args in [(1,0,1),(2,1,1),(1,True,1),(1,1,-1),(1,1,2**64)]:
            with self.assertRaises(ValueError):
                self.source.offer(*args)
        self.source.offer(1,1,1)
        with self.assertRaises(ValueError):
            self.source.receive(1,2)

    def test_spin_ends(self):
        with patch('phase_request_early_receipt.now', side_effect=[1, 900000]), \
                patch.object(self.source, '_ready') as flag:
            flag.acquire.return_value = False
            with self.assertRaises(TimeoutError):
                self.source.receive(1,1)
            flag.acquire.assert_called_with(timeout=12)

    def test_direct_publish_and_integrity(self):
        self.phase.publish(1,1,2,3,8)
        with self.assertRaises(RuntimeError):
            self.phase.publish(2,2,3,4,8)
        self.assertEqual(self.phase.take(1,1,2)[:2], (3,8))
        for args in [(1,1,2,3,8),(2,1,3,2,8),(2,1,2,3,True),(2,1,2,3,64)]:
            with self.assertRaises(ValueError):
                self.phase.publish(*args)
        self.phase.publish(2,2,3,4,1)
        self.phase._data[4] = 2
        with self.assertRaises(ValueError):
            self.phase.take(2,2,3)

    def test_no_retry_after_application(self):
        with patch('phase_request_operation_slot.now', return_value=7):
            c = DecisionCounter(clock=lambda:10)
            o = DuringWork(self.phase, c)
            self.assertFalse(o.observe(1,1,2,False))
            self.phase.publish(1,1,2,3,8)
            self.assertTrue(o.observe(1,1,2,False))
            self.assertEqual(o.attempts,2)
            self.assertEqual(c.totals[8],1)
            with self.assertRaises(ValueError):
                o.observe(1,1,2,True)

    def test_no_early_value(self):
        c = DecisionCounter(clock=lambda:10)
        o = DuringWork(self.phase, c)
        for i in range(9):
            o.observe(1,1,2,i==8)
        self.assertEqual(o.attempts,9)
        self.assertEqual(c.totals[63],1)
        self.phase.publish(1,1,2,3,1)
        self.phase.receive(1,1)
        self.assertEqual(c.totals[1],0)
