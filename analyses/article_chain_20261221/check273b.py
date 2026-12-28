"""Protocol transitions and stale/foreign record rejection, no timing claims."""
import multiprocessing as mp
from time import perf_counter_ns as now
from unittest import TestCase

import live273b as live


class Ownership(TestCase):
    def setUp(self):
        ctx = mp.get_context('spawn')
        self.word = ctx.RawArray('i',1)
        self.slot = live.ReportSlot(ctx)
        live.attach(self.slot,self.word)
        self.pub = live.delivery().Publisher(self.slot)
        self.reader = live.delivery().Receiver(self.slot,live.prev.prev.DecisionCounter())

    def test_no_second_write(self):
        t=now()
        self.pub.publish(1,1,t,t,16)
        with self.assertRaises(RuntimeError):
            self.pub.publish(2,2,t,t,8)
        self.reader.begin(1,1,t)
        self.assertTrue(self.reader.observe(False))
        self.assertEqual(self.word[0],0)
        self.assertEqual(self.reader.applied[-3:],(16,16,True))

    def test_final_miss_and_audit(self):
        t=now()
        self.reader.begin(1,1,t)
        self.assertFalse(self.reader.observe(False))
        self.assertTrue(self.reader.observe(True))
        self.assertEqual(self.reader.applied[-2:],(63,False))
        self.pub.publish(1,1,t,t,1)
        self.assertEqual(self.slot.receive(1,1)[:3],(t,t,1))
        self.assertEqual(self.word[0],0)

    def test_corruption(self):
        t=now()
        self.reader.begin(1,1,t)
        self.pub.publish(1,1,t,t,16)
        self.slot._data[4]=8
        with self.assertRaises(ValueError):
            self.reader.observe(False)

    def test_reorder(self):
        t=now()
        self.reader.begin(1,1,t)
        self.pub.publish(2,2,t,t,4)
        with self.assertRaises(ValueError):
            self.reader.observe(False)

    def test_unmatched_and_invalid(self):
        with self.assertRaises(RuntimeError):
            self.slot._ready.release()
        self.word[0]=4
        with self.assertRaises(ValueError):
            self.slot._ready.acquire(False)
        with self.assertRaises(ValueError):
            self.slot._empty.acquire(True)
