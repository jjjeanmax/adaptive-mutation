import json
from pathlib import Path
from random import Random
import unittest

from phase_request_dispatch_tree import DispatchModel, DispatchQueue, compile_tree
from phase_request_task_counts import Prefix
from phase_request_task_intake import TaskModel, Task, UNKNOWN, METHOD, COUNT
from phase_request_task_sources import Observation
from phase_request_queue_counts import QueueCounts, Admission
from phase_request_handler_history import WIDTH
from phase_request_path_model import PathModel


A,B = JOBS = Task('s','a',1),Task('s','b',1)
MODEL = json.loads((Path(__file__).resolve().parents[3]/
    'analyses/article_chain_20261221/model222.json').read_bytes())


class DispatchTests(unittest.TestCase):
    def test_feature_ranges(self):
        # Exercise every branch coordinate, including missing lags.
        for i in range(WIDTH):
            model = dict(MODEL,phase=[[i,-1,1,2],[-1,1000000,0,0,0,0,0],
                                      [i,1,3,4],[-1,0,1000000,0,0,0,0],[-1,0,0,1000000,0,0,0]])
            a,b = TaskModel(model),DispatchModel(model)
            for n in range(49):
                h = tuple((j%2,j%3,j%(5*COUNT)) for j in range(n))
                for method in METHOD:
                    self.assertEqual(a.infer(h,method,0,2),b.infer(h,method,0,2))

    def test_fold(self):
        leaf = [-1,0,0,1000000,0,0,0]
        self.assertEqual(compile_tree(dict(MODEL,phase=[[0,1,1,2],leaf,leaf])),
                         (((-1,(4,4)),),0))
        for bad in ([[0,0,0,1],leaf], [[WIDTH,0,1,1],leaf], [[-1,4,0,0,0,0,0]]):
            with self.assertRaises(ValueError):
                compile_tree(dict(MODEL,phase=bad))

    def test_outputs(self):
        direct,new = TaskModel(MODEL),DispatchModel(MODEL)
        rng = Random(228)
        for size in list(range(49))*28:
            h = tuple((rng.randrange(2),rng.randrange(3),rng.randrange(COUNT*5))
                      for _ in range(size))
            for method in METHOD:
                for kind in range(COUNT):
                    service = rng.randrange(5)
                    self.assertEqual(direct.infer(h,method,service,kind),
                                     new.infer(h,method,service,kind))
        self.assertEqual(new.infer((),'GET',1,0),UNKNOWN)
        self.assertEqual(new.infer(None,'GET',1,2),UNKNOWN)
        self.assertEqual(new.infer((),'GET',1,3),direct.infer((),'GET',1,3))

    def test_interleaved(self):
        rng = Random(2280)
        singles = 0
        for period in range(16):
            ref = QueueCounts(PathModel(MODEL),JOBS)
            alt = DispatchQueue(DispatchModel(MODEL),JOBS)
            totals = [0,0]
            prev = -1
            for i in range(100):
                at = prev+rng.choice((1,1000,250000001))
                prefix = Prefix(JOBS,prev,tuple(totals),prev) if i else None
                requests,done,counts = [],[],[0,0]
                for j in range(rng.choice((1,1,1,2,3))):
                    name = f'{i}/{j}'
                    lane = rng.randrange(2)
                    a = JOBS[lane]
                    b = a if rng.randrange(3) else JOBS[1-lane]
                    missing = rng.randrange(8)==0
                    requests.append(Observation(name,rng.choice(('GET','POST')),rng.randrange(5),
                                                rng.randrange(COUNT),None if missing else a,b))
                    done.append((name,rng.choice((None,200,401)),a if missing else None))
                    counts[lane] += 1
                    totals[lane] += 1
                sample = Admission(JOBS,frozenset(r.request for r in requests),tuple(counts),
                                   3 if rng.randrange(6) else 5)
                def issue(q):
                    return q.issue_at(at,tuple(requests),prefix,sample,sent=1,decision=5)
                self.assertEqual(issue(ref),issue(alt))
                self.assertEqual(ref.close(tuple(done)),alt.close(tuple(done)))
                self.assertEqual(ref.reason,alt.reason)
                self.assertEqual(ref.states,set(alt.states))
                if ref.reason:
                    break
                prev = at
            singles += alt.singles
        self.assertGreater(singles,100)

    def test_bad_evidence(self):
        q = Observation('r','GET',1,2,A,A)
        sample = Admission(JOBS,frozenset(('r',)),(1,0),3)
        for bad in (sample._replace(totals=(True,0)),sample._replace(totals=(0,1)),
                    sample._replace(requests=frozenset(('bad',))),sample._replace(jobs=JOBS[::-1])):
            obs = DispatchQueue(DispatchModel(MODEL),JOBS)
            self.assertEqual(obs.issue_at(0,(q,),None,bad,sent=1,decision=4),(UNKNOWN,))
            self.assertTrue(obs.reason)
            self.assertEqual(obs.singles,0)
