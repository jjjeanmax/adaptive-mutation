import json
from pathlib import Path
from random import Random
import unittest

from phase_request_direct_transfer import OrderedBatch, DirectTransfer
from phase_request_prior_transfer import PriorTransfer, Transfer
from phase_request_queue_counts import Admission
from phase_request_task_sources import Task, Observation
from phase_request_dispatch_tree import DispatchModel
from phase_request_compact_tree import CompactModel


A, B = JOBS = Task('s', 'a', 1), Task('s', 'b', 1)
MODEL = json.loads((Path(__file__).resolve().parents[3]/
    'analyses/article_chain_20261221/model222.json').read_bytes())


class DirectTests(unittest.TestCase):
    def test_scoped_one_shot(self):
        names = ('a', 'b')
        batch = OrderedBatch(names)
        sel = batch.choose_and_take(batch,names,((1,1),(1,1)))
        sel[0][1] += 3
        self.assertEqual(sel[1][1],0)
        with self.assertRaises(RuntimeError):
            batch.choose_and_take(batch,names,((1,1),(1,1)))
        for bad in ((), ('x','x'), ('',), (3,)):
            with self.assertRaises(ValueError):
                OrderedBatch(bad)

    def test_wrong_owner_order_or_mask(self):
        names = ('a', 'b')
        good = ((4,63),(1,1))
        for owner, order, pairs in ((False,names,good), (True,names[::-1],good),
                    (True,names,good[:1]), (True,names,((True,1),good[1])),
                    (True,names,((64,1),good[1])), (True,names,((1,0),good[1]))):
            b = OrderedBatch(names)
            sel = b.choose_and_take(b if owner else object(), order,pairs)
            self.assertEqual(sel, ([(63,63),0],[(63,63),0]))

    def test_fused_stream(self):
        rng = Random(230)
        base = PriorTransfer(DispatchModel(MODEL), JOBS)
        fast = DirectTransfer(CompactModel(MODEL), JOBS)
        tick = 0
        for g in range(1200):
            tick += rng.choice((20,30,31,250000000,250000001))
            n = 1 if g%5 else 2
            lanes = tuple(rng.randrange(2) for _ in range(n))
            ops,done,events = [],[],[]
            for i,lane in enumerate(lanes):
                name = str(g)+'-'+str(i)
                task = JOBS[lane]
                late = g%37==0
                k = rng.randrange(7)
                method = 'POST' if k in (3,4) else 'GET'
                other = JOBS[1-lane] if n==1 and g%11==0 else task
                ops.append(Observation(name,method,0,k,None if late else task,
                                       None if late else other))
                done.append((name,rng.choice((200,200,401,None)),task if late else None))
                if k==4:
                    events.append(Transfer(name,task,tick))
            sample = Admission(JOBS,frozenset(q.request for q in ops),
                               (lanes.count(0),lanes.count(1)),1)
            outcomes = []
            for stream in (base,fast):
                outcomes.append(stream.issue_at(tick,tuple(ops),None,sample,sent=0,decision=2))
                self.assertTrue(stream.close(tuple(done),tuple(events)),stream.reason)
            self.assertEqual(*outcomes)
            for attr in ('states','previous','series','seen','fast_groups','singles'):
                self.assertEqual(getattr(base,attr),getattr(fast,attr),attr)

    def test_bad_receipt(self):
        for rec in ((), (('z',200,None),), (('a',False,None),), (('a',200,A),)):
            fast = DirectTransfer(DispatchModel(MODEL),JOBS)
            q = Observation('a','GET',0,1,A,A)
            sample = Admission(JOBS,frozenset(('a',)),(1,0),1)
            fast.issue_at(0,(q,),None,sample,sent=0,decision=2)
            self.assertFalse(fast.close(rec))
            self.assertEqual(fast.previous,[None,None])
