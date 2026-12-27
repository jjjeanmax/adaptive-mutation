"""Tests for attribution under alternating faults, independently of labels."""
from itertools import product
import unittest

from phase_request_task_sources import Observation, Attribution, Task, UNKNOWN
from phase_request_task_counts import Prefix, TaskCounts


class Depth:
    def infer(self, rows, *_):
        mask = 32 if rows is None else 1 << min(4,len(rows))
        return mask,mask


A,B = JOBS = Task('s','a',1),Task('s','b',1)


def obs(x, a=A, b=B):
    return Observation(str(x),'GET',0,1,a,b)


class CountTests(unittest.TestCase):
    def setUp(self):
        self.current = TaskCounts(Depth(),JOBS)

    def put(self, i, a=A, b=B, proof=None):
        answer, = self.current.issue(i,(obs(i,a,b),),proof)
        self.assertTrue(self.current.close(((str(i),200,None),)))
        return answer

    def test_constant_misses_mixed_path(self):
        fixed = Attribution(Depth(),JOBS)
        for t,(left,right) in enumerate(((A,B),(B,A))):
            self.put(t,left,right)
            fixed.begin(t,obs(t,left,right))
            self.assertTrue(fixed.close(((str(t),left,right,200),)))
        self.assertEqual(fixed.begin(2,obs(2,A,A)).possible,(2,2))
        self.assertEqual(self.put(2,A,A,Prefix(JOBS,1,(2,0),1)),(4,4))
        self.assertGreater(self.current.pruned,0)

    def test_union_matches_all_paths(self):
        for i in range(5):
            answer = self.put(i)
            bits = 0
            for path in product([A,B],repeat=i):
                for job in JOBS:
                    bits |= 32 if i and job not in path else 1 << path.count(job)
            self.assertEqual(answer,(bits,bits))

    def test_total_is_not_an_order(self):
        self.put(0)
        self.put(1)
        self.put(2,A,A,Prefix(JOBS,1,(1,1),1))
        self.assertEqual(len(self.current.states),2)

    def test_closed_group_never_revised(self):
        group = (obs(0),obs(1,A,A))
        sent = self.current.issue(0,group)
        self.assertEqual(sent,((1,1),(1,1)))
        self.assertTrue(self.current.close((('0',None,None),('1',202,None))))
        self.assertEqual(self.put(2,A,A,Prefix(JOBS,0,(1,1),0)),(2,2))
        self.assertEqual(sent,((1,1),(1,1)))

    def test_bad_prefix(self):
        for wrong in (Prefix(JOBS,1,(1,0),2),Prefix(JOBS,1,(0,0),1),
                      Prefix(JOBS,0,(1,0),1),Prefix(JOBS[::-1],1,(1,0),1),
                      Prefix(JOBS,1,(True,0),1),Prefix(JOBS,1,(1,0),0)):
            self.setUp()
            self.put(1)
            self.assertEqual(self.current.issue(2,(obs(2),),wrong),(UNKNOWN,))
            self.assertEqual(self.current.reason,'invalid_counter')

    def test_common_fault(self):
        self.put(0,B,B)
        self.assertEqual(self.current.issue(1,(obs(1),),Prefix(JOBS,0,(1,0),0)),(UNKNOWN,))
        self.assertEqual(self.current.reason,'conflict')
        self.assertEqual(self.current.issue(2,(obs(2),)),(UNKNOWN,))

    def test_no_late_oracle(self):
        self.current.issue(0,(obs(0),))
        self.assertFalse(self.current.close((('0',200,A),)))
        self.assertEqual(self.current.reason,'unexpected_resolution')

    def test_restoration(self):
        self.assertEqual(self.current.issue(0,(obs(0,None,None),)),(UNKNOWN,))
        self.assertTrue(self.current.close((('0',200,A),)))
        self.assertEqual(self.put(1,A,A),(2,2))

    def test_overflow(self):
        self.current = TaskCounts(Depth(),JOBS,1)
        self.current.issue(0,(obs(0),))
        self.assertFalse(self.current.close((('0',200,None),)))
        self.assertEqual(self.current.reason,'capacity')
        self.assertEqual(self.current.issue(1,(obs(1),)),(UNKNOWN,))

    def test_reuse(self):
        self.put(0)
        self.assertEqual(self.current.issue(1,(obs(0),)),(UNKNOWN,))
        self.assertEqual(self.current.reason,'order_or_scope')
