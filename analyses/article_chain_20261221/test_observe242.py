"""Execution and resumption invariants. All samples are numerical fixtures."""
from dataclasses import replace
import unittest

import live241d as d
import resume242 as r
from phase_request_execution_frame import ExecutionFrames
from phase_request_resume_frame import restart_masks, can_resume
from phase_request_opening_scope import Change


class Frames(unittest.TestCase):
    def test_is_not_equal(self):
        x = ExecutionFrames()
        work = [1,2]
        f = x.open('w',1,work,0)
        self.assertFalse(x.check(f,work.copy(),1,0))
        self.assertFalse(x.check(replace(f),work,1,0))
        self.assertFalse(x.check(ExecutionFrames().open('w',1,work,0),work,1,0))
        self.assertFalse(x.check(f,work,2,2))
        self.assertTrue(x.check(f,work,3,2))
        with self.assertRaises(ValueError):
            x.check(f,work,2,0)

    def test_no_reopening_or_overwrite(self):
        x = ExecutionFrames()
        v = object()
        f = x.open('a',1,v,1)
        g = x.open('b',1,v,2)
        self.assertTrue(x.current(f) and x.current(g))
        self.assertTrue(x.retire(f,3))
        self.assertFalse(x.retire(f,4))
        with self.assertRaises(ValueError):
            x.open('a',1,v,5)
        fresh = x.open('a',2,v,6)
        self.assertFalse(x.retire(f,7))
        self.assertTrue(x.current(fresh) and x.current(g))
        self.assertFalse(x.check(f,v,9,0))

    def test_union_is_not_a_majority_vote(self):
        class Fake:
            def infer(self, hist, *args):
                return (2,3) if len(hist)==1 else (1,1)
        self.assertEqual(restart_masks(Fake(),(1,2,3),'GET',1,1), ((3,3),(1,1)))
        for past,kind in [((),1), ((1,),0)]:
            self.assertEqual(restart_masks(Fake(),past,'GET',1,kind),((63,63),)*2)

    def test_boundaries(self):
        at = 100+r.GAP
        for now,event,confirmed,ok in [(at+2,None,True,False),(at+3,None,True,True),
                (at+3,Change(1,60,98),True,False),(at+3,Change(1,60,97),True,True),
                (at+3,None,False,False)]:
            self.assertIs(can_resume(now,100,event,2,confirmed),ok)


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.s = r.Session('s',0,d.observe239.model(),original=True)
        self.array = [3,4]
        self.frames = []
        for i in range(2):
            d.seat(self.s,(i,1,i,10+i*10,11+i*10))
            self.frames.append(self.s.open_frame(slot=f'w{i}',generation=1,
                                                 operand=self.array,at=12+i*10))

    def issue(self, j=0, show=0, stamp=60, twice=False):
        s = self.s
        start = 100*j
        t = dict(issued=40+start,bind=41+start,accepted=42+start,
                 entered=50+start,source=(0,1),intake=0,before='k',
                 fields=55+start,local_seen=65+start,local_issue=70+start)
        if show is not None:
            for _ in range(1+twice):
                s.observe(token=d.token(j),frame=self.frames[show],
                          operand=self.array,at=stamp+start)
        return d.local_answer(s,d.bind(j,t),j,t)

    def finish(self):
        d.prev.close({'s':self.s},0,dict(before='k',closed=90),{'who':0})

    def test_an_answer_for_every_observation(self):
        answer = self.issue(show=None)
        self.assertEqual((answer['main'],answer['fixed'],answer['task']), (63,63,None))
        self.finish()
        self.assertFalse(self.s._closed_frames)

    def test_preissue_conflict(self):
        answer = self.issue(show=1)
        self.assertEqual((answer['binding'],answer['task']),('conflict',None))
        self.assertEqual(answer['main'],63)
        self.assertFalse(self.s.claimed)
        self.assertFalse(self.s.authority)

    def test_no_ambiguity_by_order(self):
        self.assertEqual(self.issue(twice=True)['binding'],'conflict')

    def test_strict_clock(self):
        self.assertEqual(self.issue(stamp=50)['binding'],'late')

    def test_active_requires_instance_and_live_time(self):
        initial = self.issue()
        self.assertEqual(initial['main'],63)
        self.assertFalse(self.s.usable(token='c0',frame=self.frames[0],operand=self.array,at=80))
        self.finish()
        result = self.issue(1)
        self.assertEqual(result['main'].bit_count(),1)
        self.assertFalse(self.s.active(d.observe239.job(result),'c1',180))
        def use(f,a,t):
            return self.s.usable(token='c1',frame=f,operand=a,at=t)
        self.assertFalse(use(self.frames[1],self.array,181))
        self.assertFalse(use(self.frames[0],list(self.array),182))
        self.assertTrue(use(self.frames[0],self.array,183))
        self.assertTrue(self.s.retire(self.frames[0],at=184))
        self.assertFalse(use(self.frames[0],self.array,185))
        self.assertEqual(self.s.valid_until['s','c1'],184)

    def test_parallel_jobs_with_shared_array(self):
        s = self.s
        for i in range(2):
            s.feed(dict(d.bind(i,dict(issued=40,bind=41)),**d.owner(i)))
        rows = []
        for i in range(2):
            s.observe(token=d.token(i),frame=self.frames[0],operand=self.array,at=60)
        for i in range(2):
            c = dict(token=d.token(i),method='GET',service=0,before=f'k{i}',kind=6)
            s.feed(dict(op='work',session='s',at=65,issued=52,until=150,
                        slot=f'w{i}',generation=1,**c))
            rows.append(dict(c,available=59))
        a,b = s.feed(dict(op='issue',session='s',at=70,calls=rows,receipts=[],change=None))
        self.assertEqual(a['binding'],'source')
        self.assertEqual(b['binding'],'conflict')
        self.assertIsNone(b['task'])
        self.assertEqual(s.claimed,{'c0':('t',1,'a0')})
