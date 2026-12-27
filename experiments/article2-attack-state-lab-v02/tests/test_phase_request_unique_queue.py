from random import Random
import unittest

from phase_request_task_counts import Prefix
from phase_request_queue_counts import QueueCounts, Admission
from phase_request_task_sources import Task, Observation, UNKNOWN
from phase_request_unique_queue import UniqueQueue


class Model:
    def infer(self,h,*args):
        return UNKNOWN if h is None else (1<<(len(h)%6),1<<(sum(v for v,_,_ in h)%6))


A,B = JOBS = Task("s","a",1),Task("s","b",1)


class Tests(unittest.TestCase):
    def test_paired(self):
        fast = stopped = 0
        for seed in range(12):
            rng = Random(seed)
            old,new = [cls(Model(),JOBS) for cls in (QueueCounts,UniqueQueue)]
            totals = [0,0]
            for i in range(90):
                before = Prefix(JOBS,i-1,tuple(totals),i-1) if i else None
                requests,records = [],[]
                n = rng.randrange(1,5)
                decision = 10*i+4
                counts = [0,0]
                for j in range(n):
                    lane = rng.randrange(2)
                    counts[lane] += 1
                    totals[lane] += 1
                    a = JOBS[lane]
                    b = a if rng.randrange(4) else JOBS[1-lane]
                    missing = rng.randrange(20)==0
                    name = f'{i}/{j}'
                    requests.append(Observation(name,rng.choice(('POST','GET')),0,1,
                                                None if missing else a,b))
                    records.append((name,rng.choice((200,None,404)),a if missing else None))
                sample = Admission(JOBS,frozenset(r[0] for r in records),tuple(counts),
                                   decision-(rng.randrange(6)!=0))
                def step(obj):
                    return obj.issue_at(i,tuple(requests),before,sample,sent=10*i,decision=decision)
                self.assertEqual(step(new),step(old))
                self.assertEqual(new.close(tuple(records)),old.close(tuple(records)))
                self.assertEqual(new.reason,old.reason)
                if old.reason:
                    self.assertEqual(new.reason,'capacity')
                    stopped += 1
                    break
                self.assertEqual(set(new.states),set(old.states))
                self.assertEqual(new.seen,old.seen)
            fast += new.fast_groups
        self.assertGreater(fast,0)
        self.assertGreater(stopped,0)

    def test_faults(self):
        q = Observation('x','GET',1,1,A,B)
        sample = Admission(JOBS,frozenset(('x',)),(1,0),3)
        for bad in (sample._replace(totals=(True,0)),sample._replace(jobs=JOBS[::-1]),
                    sample._replace(requests=frozenset(('y',)))):
            p = UniqueQueue(Model(),JOBS)
            self.assertEqual(p.issue_at(1,(q,),None,bad,sent=1,decision=4),(UNKNOWN,))
            self.assertTrue(p.reason)
        for invalid in (('x',True,None),('y',200,None),('x',200,A)):
            p = UniqueQueue(Model(),JOBS)
            p.issue_at(1,(q,),None,sample,sent=1,decision=4)
            self.assertFalse(p.close((invalid,)))
            self.assertTrue(p.reason)

    def test_stopped_after_unique(self):
        p = UniqueQueue(Model(),JOBS)
        q = Observation('x','GET',1,1,A,B)
        sample = Admission(JOBS,frozenset(('x',)),(1,0),3)
        p.issue_at(1,(q,),None,sample,sent=1,decision=4)
        self.assertTrue(p.close((('x',200,None),)))
        self.assertEqual(p.issue_at(2,(q,),None,sample,sent=1,decision=4),(UNKNOWN,))
        self.assertTrue(p.reason)
