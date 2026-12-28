"""Synthetic slot and clock checks. No trial archive or live service."""
import multiprocessing as mp
import unittest
from unittest.mock import patch

from phase_request_return_slot import ReturnSlot, TimedDispatch, SPIN_NS


def sample(serial=1, pos=1):
    return (serial,pos,100,150,155,165,170,175,180,123,159,8,8,True,1,18,1024)


def child_send(slot):
    slot.send(sample(), 50, 0)


class ResultTests(unittest.TestCase):
    def setUp(self):
        self.ctx = mp.get_context('spawn')
        self.slot = ReturnSlot(self.ctx)
        self.dispatch = TimedDispatch(self.ctx,None)

    def test_round_trip_across_processes(self):
        p = self.ctx.Process(target=child_send,args=(self.slot,))
        p.start()
        try:
            self.assertEqual(self.slot.receive(1,1,100,123,10),(sample(),50,0))
        finally:
            p.join(10)
            if p.is_alive():
                p.terminate()
                p.join(5)
        self.assertEqual(p.exitcode,0)

    def test_sequence_and_overwrite(self):
        with self.assertRaises(ValueError):
            self.slot.send(sample(2),50,0)
        self.slot.send(sample(),50,0)
        with self.assertRaises(RuntimeError):
            self.slot.send(sample(2),50,0)
        with self.assertRaises(ValueError):
            self.slot.receive(2,1,100,123,0)
        self.assertEqual(self.slot.receive(1,1,100,123,0),(sample(),50,0))
        with self.assertRaises(ValueError):
            self.slot.receive(1,1,100,123,0)
        self.slot.send(sample(2),50,0)
        self.assertEqual(self.slot.receive(2,1,100,123,0),(sample(2),50,0))

    def test_wrong_job_or_answer(self):
        for pos,start,value in [(2,100,123),(1,99,123),(1,100,124)]:
            slot = ReturnSlot(self.ctx)
            slot.send(sample(),50,0)
            with self.assertRaises(ValueError):
                slot.receive(1,pos,start,value,0)

    def test_corruption(self):
        for index in (0,12,32,115,144,-1):
            slot = ReturnSlot(self.ctx)
            slot.send(sample(),50,0)
            slot._data[index] ^= 1
            with self.assertRaises(ValueError):
                slot.receive(1,1,100,123,0)

    def test_invalid_fallback(self):
        with self.assertRaises(ValueError):
            self.slot.send(sample(),50,2)
        self.slot.send(sample(),50,1)
        with self.assertRaises(ValueError):
            self.slot.receive(1,1,100,123,0)

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            self.slot.receive(1,1,100,123,0)

    def test_polling_before_or_after_dispatch(self):
        for serial,begin in enumerate((50,101),1):
            self.dispatch.offer(serial,1,100)
            with patch('phase_request_return_slot.now',side_effect=[begin,150]):
                self.assertEqual(self.dispatch.receive(serial,1),(100,150))
            self.assertEqual((self.dispatch.poll_start,self.dispatch.fallback),(begin,0))
        with self.assertRaises(ValueError):
            self.dispatch.receive(2,1)

    def test_exact_budget_then_block(self):
        self.dispatch.offer(1,1,100)
        with patch('phase_request_return_slot.now',
                   side_effect=[50,50+SPIN_NS-1,50+SPIN_NS,60+SPIN_NS]), \
                patch.object(self.dispatch,'_ready') as flag:
            flag.acquire.side_effect = [False,False,True]
            self.assertEqual(self.dispatch.receive(1,1),(100,60+SPIN_NS))
            self.assertEqual(self.dispatch.fallback,1)
            self.assertEqual(flag.acquire.call_count,3)
            flag.acquire.assert_called_with(timeout=12)

    def test_reject_foreign_command(self):
        self.dispatch.offer(1,1,100)
        with self.assertRaises(ValueError):
            self.dispatch.receive(1,2)
