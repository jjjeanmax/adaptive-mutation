from itertools import product
import unittest

from phase_request_queue_counts import QueueCounts, Admission, project
from phase_request_task_sources import Observation, Task, UNKNOWN


class Model:
    def infer(self, rows, *_):
        return (2,2) if rows else (1,1)


A,B = JOBS = Task("s","a",1),Task("s","b",1)


def query(n,x=A,y=B):
    return Observation(str(n),"GET",0,1,x,y)


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.o = QueueCounts(Model(),JOBS)
        self.o.issue(1,(query(0,A,A),))
        self.assertTrue(self.o.close((("0",200,None),)))
        self.batch = (query(1),query(2,B,B))
        self.sample = Admission(JOBS,frozenset(("1","2")),(1,1),20)

    def ask(self,sample):
        return self.o.issue_at(2,self.batch,None,sample,sent=10,decision=21)

    def test_exact(self):
        for size in range(1,6):
            for pattern in product(((A,A),(B,B),(A,B),(None,None)),repeat=size):
                group = tuple(query(i,*p) for i,p in enumerate(pattern))
                for n in range(size+1):
                    candidates = [s for s in product(JOBS,repeat=size) if s.count(A)==n
                        and all(x!=y or x is None or x==v
                                for (x,y),v in zip(pattern,s,strict=True))]
                    expected = None if not candidates else tuple(
                        tuple(v for v in JOBS if any(s[i]==v for s in candidates))
                        for i in range(size))
                    self.assertEqual(project(JOBS,group,(n,size-n)),expected)

    def test_resolution(self):
        self.assertEqual(self.ask(self.sample),((2,2),(1,1)))
        self.assertTrue(self.o.close((("1",200,None),("2",200,None))))
        self.assertEqual(len(self.o.states),1)

    def test_ambiguous(self):
        self.batch = (query(1),query(2))
        self.assertEqual(self.ask(self.sample),((3,3),(3,3)))

    def test_fallback(self):
        for sample in (None,self.sample._replace(arrived=21),self.sample._replace(arrived=50)):
            self.setUp()
            self.assertEqual(self.ask(sample),((3,3),(1,1)))
            self.assertFalse(self.o.reason)

    def test_bad_evidence(self):
        for kw in [dict(totals=(True,1)),dict(totals=(0,1)),dict(totals=(2,0)),
                   dict(requests=frozenset(("0","2"))),dict(jobs=JOBS[::-1]),dict(arrived=9)]:
            self.setUp()
            self.assertEqual(self.ask(self.sample._replace(**kw)),(UNKNOWN,UNKNOWN))
            self.assertTrue(self.o.reason)

    def test_unknown_not_filled(self):
        self.batch = (query(1,None,None),query(2,B,B))
        self.assertEqual(self.ask(self.sample),(UNKNOWN,(1,1)))
        self.assertFalse(self.o.close((("1",200,B),("2",200,None))))
        self.assertEqual(self.o.reason,"closure_counts")

    def test_common_fault(self):
        self.batch = (query(1,B,B),query(2,B,B))
        self.assertEqual(self.ask(self.sample),(UNKNOWN,UNKNOWN))
        self.assertEqual(self.o.reason,"admission")
