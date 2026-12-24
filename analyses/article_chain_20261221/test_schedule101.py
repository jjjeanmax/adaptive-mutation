"""Passive request schedules, binding, clock and completion checks."""
from pathlib import Path
import random
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live101
from phase_schedule import Schedule, STEP, DUE, resolve, MODES
from test_live98 import row

KEY = ('s'*12,'a'*12)


def drive(log, offsets, name):
    policy = Schedule(name, offsets)
    out = {}
    for i, (q,onset,confidence) in enumerate(log):
        for start,value,reason in policy.update(KEY,i+4,q,onset,confidence,final=i+1==len(log)):
            if start in out:
                raise ValueError('duplicate')
            out[start] = (i+4,value)
    return out


class TestSchedule(unittest.TestCase):
    def test_confirmed_3(self):
        self.assertEqual(resolve('combo',(3,)*4,(3,),3,3,2000),3)
        self.assertIsNone(resolve('agree',(3,)*4,(3,),3,3,2000))
        self.assertEqual(resolve('combo',(),(6,3),6,6,0),3)
        self.assertEqual(resolve('combo',(),(4,3),3,6,0),6)

    def test_continuing_4(self):
        for p,q in ((949999,6),(950000,4)):
            self.assertEqual(resolve('combo',(),(4,4,4),6,6,p),q)
        self.assertEqual(resolve('combo',(),(4,4,4),6,4,920000),4)
        self.assertEqual(resolve('combo',(),(4,4,4),4,6,920000),4)
        self.assertEqual(resolve('agree',(),(4,4,4),6,6,920000),4)

    def test_independent_schedules(self):
        rng = random.Random(101)
        log = [(rng.randrange(7),rng.randrange(7),rng.randrange(1000001)) for _ in range(477)]
        for name in MODES:
            all_ticks = drive(log,(0,1,2,3),name)
            self.assertEqual(len(all_ticks),477)
            for offset in range(4):
                alone = drive(log,(offset,),name)
                self.assertEqual(alone,{t:r for t,r in all_ticks.items() if t%4==offset})
                self.assertTrue(all(0<=end-t<=2 for t,(end,_) in alone.items()))

    def test_close_and_gap(self):
        s = Schedule()
        self.assertFalse(s.update(KEY,4,6,6,0))
        self.assertFalse(s.update(KEY,5,6,6,0))
        pending = s.update(KEY,6,6,6,0,available=False)
        self.assertEqual(pending,[(k,6,'missing_source') for k in (4,5,6)])
        self.assertEqual(s.active[KEY][1:],((),6,()))
        self.assertEqual(s.update(KEY,7,6,6,0,final=True),[(7,6,'no_followup')])
        self.assertFalse(s.active)
        with self.assertRaises(ValueError):
            s.update(KEY,4,3,3,0)

    def test_same_session(self):
        s = Schedule()
        side = (KEY[0],'b'*12)
        for t in range(4,13):
            first = s.update(KEY,t,3,3,0,final=t==12)
            other = s.update(side,t,0,0,0,final=t==12)
            self.assertEqual(first,[(t,3,'observed')])
            self.assertEqual(other,[(t,0,'observed')])
        self.assertEqual(s.closed,{KEY,side})

    def test_bounds(self):
        for offsets in ((),(0,0),(True,),(-1,),(4,)):
            with self.assertRaises(ValueError):
                Schedule(offsets=offsets)
        s=Schedule()
        for args in ((KEY,5,0,0,0),(KEY,4,0,0,1000001),(KEY,4,True,0,0),(KEY,4,0,0,-1)):
            with self.assertRaises(ValueError):
                s.update(*args)
        self.assertFalse(s.active)

    @staticmethod
    def answer(t=4):
        return dict(session=KEY[0],task=KEY[1],tick=t,final=False,current=3,onset=3,
                    confidence=1,source='observed',responses={m:[[t,3,'observed']] for m in MODES})

    def test_clock_after_check(self):
        for extra,want in [(0,3),(1,6)]:
            clock=4*STEP+DUE+extra
            _,accepted=live101.Consumer().accept(self.answer(),4*STEP+2,lambda:clock)
            for m in MODES:
                self.assertEqual(accepted[m],[(4,want)])

    def test_terminal(self):
        ack=self.answer()
        ack['final']=True
        receiver=live101.Consumer()
        _,accepted=receiver.accept(ack,4*STEP,lambda:4*STEP)
        self.assertTrue(all(accepted[m]==[(4,6)] for m in MODES))
        with self.assertRaises(ValueError):
            receiver.accept(self.answer(5),5*STEP,lambda:5*STEP)

    def test_missing_duplicate_or_unbound_response(self):
        for rows in ([[3,3,'observed']],[[4,3,'observed']]*2,[[4,1,'observed']]):
            ack = self.answer()
            ack['responses']['agree']=rows
            with self.assertRaises(ValueError):
                live101.Consumer().accept(ack,4*STEP,lambda:4*STEP)
        c=live101.Consumer()
        for t in (4,5,6):
            ack=self.answer(t)
            ack['responses']['combo']=[]
            if t==6:
                with self.assertRaises(ValueError):
                    c.accept(ack,t*STEP,lambda:t*STEP)
            else:
                c.accept(ack,t*STEP,lambda:t*STEP)

    def test_interleaved_worker(self):
        stream = live101.Stream()
        c = live101.Consumer()
        counts = {}
        for t in range(4,27):
            for task in ('a','b'):
                r=row(t,task,final=t==26,traffic=True,missing='http' if t==8 and task=='a' else None)
                msg = stream.update(r)
                _,out = c.accept(msg,t*STEP,lambda:t*STEP+10)
                for m,answers in out.items():
                    for start,q in answers:
                        k=(m,task,start)
                        self.assertNotIn(k,counts)
                        counts[k]=q
                        if t==26 or task=='a' and 8<=t<24:
                            self.assertEqual(q,6)
        self.assertEqual(len(counts),23*2*2)
        self.assertTrue(all(not s.active for s in stream.policies.values()))
