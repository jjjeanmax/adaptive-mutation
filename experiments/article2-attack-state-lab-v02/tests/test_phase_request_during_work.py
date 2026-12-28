from time import perf_counter_ns
import unittest

from phase_request_during_work import DuringWork
from phase_request_decision_counter import DecisionCounter


class Source:
    def __init__(self,ready):
        self.ready = ready
        self.reads = 0

    def take(self,serial,pos,start):
        self.reads += 1
        if self.reads==self.ready:
            return start,49,perf_counter_ns()
        return None


class Boundaries(unittest.TestCase):
    def test_receipt_stops_polls_including_ambiguous(self):
        for ready in (1,2,7):
            counter = DecisionCounter()
            observer = DuringWork(Source(ready),counter)
            start = perf_counter_ns()
            for j in range(1,ready+1):
                self.assertEqual(observer.observe(1,1,start,j==7),j==ready)
            self.assertEqual((observer.attempts,counter.totals[49]),(ready,1))
            self.assertEqual(sum(counter.totals),1)
            with self.assertRaises(ValueError):
                observer.observe(1,1,start,True)

    def test_missing_last_is_unknown(self):
        c = DecisionCounter()
        observer = DuringWork(Source(8),c)
        start = perf_counter_ns()
        for j in range(1,8):
            observer.observe(1,1,start,j==7)
        self.assertEqual((observer.attempts,c.totals[63]),(7,1))
        self.assertFalse(observer.applied[-1])

    def test_bad_boundary(self):
        o = DuringWork(Source(1),DecisionCounter())
        with self.assertRaises(ValueError):
            o.observe(1,1,1,0)
        self.assertEqual(o.attempts,0)
