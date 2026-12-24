"""Passive two-task replay and exact timing controls. No incident labels here."""
from itertools import product
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live100
import choice100
import why100
import score100
import fresh100
import sensitivity100
import delivery100
from phase_entry import Entry, MODES
from test_live98 import row


def consume(log,mode):
    state = Entry(mode)
    replies = []
    for i,raw in enumerate(log):
        result = state.update(('s','a'),i+4,raw[3],raw[4],final=i==len(log)-1)
        if result.value is not None:
            replies.append((i,result.value))
    return replies


class EntryTest(unittest.TestCase):
    def test_completion_expiry(self):
        step = live100.STEP
        ack = dict(session='s'*12,task='t'*12,kind='decision',decision=True,
                   final=False,tick=4,cut_ns=4*step,source_status='observed',
                   current=4,interval=4,possible=[4],request_ns=4*step,
                   deadline_ns=9*step,reason='immediate')
        for done,expected in [(9*step,[4]),(9*step+1,list(range(6)))]:
            receiver = delivery100.Consumer()
            def clock():
                self.assertIn(('s'*12,'t'*12),receiver.receiver.last)
                return done
            result = receiver.update(ack,4*step+1,clock)
            self.assertEqual(result['possible'],expected)
            self.assertEqual(result['checked_ns'],done)
            self.assertEqual(ack['possible'],[4])
        with self.assertRaises(ValueError):
            delivery100.Consumer().update(ack,5*step,lambda:4*step)

    def test_terminal_unequivocal_and_status(self):
        c = delivery100.Consumer()
        s = live100.Stream()
        for t in range(4,8):
            done = t*live100.STEP+10
            result = c.update(s.update(row(t,final=t==7)),done-1,lambda:done)
            if t==7:
                self.assertEqual(result['possible'],list(range(6)))
        self.assertFalse(s.policy.active)

    def test_receipt_offsets_separate(self):
        log = [[1,0,0,1,1] for _ in range(477)]
        raw = [[1,2,1 if i%4==0 else -1] for i in range(477)]
        raw[0] = [50_000_001,54_000_000,1]
        replies,busy,clock = sensitivity100.replay(log,raw)
        self.assertEqual(len(replies),120)
        self.assertEqual(busy,[4_000_000])
        self.assertEqual(clock[1],254_000_002)
        self.assertEqual(replies[0],(0,1,250_000_001,254_000_000))

    def test_reordered_and_repeated_times(self):
        def ev(t,r):
            return dict(occurred_s=t,received_s=r)
        values = fresh100.latest([(.2,[ev(.18,.19)]),(.25,[ev(.10,.22)]),
                                  (.30,[ev(.18,.28)]),(.35,[ev(.28,.31)])])
        self.assertEqual(values,[.18,.18,.18,.28])
        self.assertRaises(ValueError,fresh100.latest,[(.20,[ev(.12,.20)])])

    def test_no_new_observation(self):
        log = [[0,0,0,4,4]]*3
        self.assertEqual(fresh100.select(log,[1,1,1],0,'both',(1,4)),(2,6))
        self.assertEqual(fresh100.select(log,[1,1,2],0,'both',(1,4)),(2,4))
        self.assertEqual(fresh100.select(log,[1,2],0,'both',(1,4)),(1,4))
        self.assertEqual(fresh100.select(log,[1,1,1],0,'both',(0,4)),(0,4))

    def test_advancing_time_for_continuation(self):
        log = [[0,0,0,3,3]]*7
        self.assertEqual(fresh100.select(log,[1]*7,4,'keep3',(5,3)),(5,3))
        self.assertEqual(fresh100.select(log,[1]*4+[2],4,'keep3',(5,3)),(4,3))
        self.assertEqual(fresh100.select(log,[1]*7,4,'repeat3',(5,3)),(4,3))

    def test_prefix_replay(self):
        for m in MODES:
            for h in ([],[4,3,6,0],[6,0,3,4],[4,4,0,4]):
                for c in product(range(7),repeat=3):
                    for onset in range(7):
                        log = [[0,0,0,q,onset] for q in (*h,*c)]
                        end = len(h)
                        expected = choice100.choose(log,end,m)
                        self.assertEqual(consume(log,m)[-1],expected)
                        if m=='entry34':
                            off,q = why100.choose(log,end,m)
                            self.assertEqual(expected,(off+end,q))

    def test_no_future_information(self):
        log = [[0,0,0,q,z] for q,z in [(3,6),(3,3),(4,4),(4,6),(4,4),(5,5),(5,6)]]
        for rule in choice100.RULES:
            for i in (0,4):
                j,q = choice100.choose(log,i,rule)
                self.assertEqual(choice100.choose(log[:j+1],i,rule),(j,q))

    def test_interleaved_and_drop(self):
        s = Entry()
        a,b = ('s','a'),('s','b')
        for t in range(4,8):
            s.update(a,t,4,4)
            s.update(b,t,3,3)
        self.assertIsNone(s.update(a,8,4,4).value)
        self.assertEqual(s.update(b,8,4,4).value,4)
        self.assertEqual(s.update(a,9,4,4,available=False).value,6)
        self.assertIsNone(s.update(b,9,4,4,available=False).request)
        for t in (10,11,12):
            self.assertEqual(s.update(a,t,4,4,final=t==12).value,4 if t==12 else None)
        s.update(b,10,6,6,final=True)
        self.assertFalse(s.active)

    def test_invalid_is_atomic(self):
        s = Entry()
        for key,tick,c in [(('s','a'),4,True),(('s','a'),4,7),(('s',''),4,1),(('s','a'),5,0)]:
            with self.assertRaises(ValueError):
                s.update(key,tick,c,1)
        self.assertFalse(s.active)

    def test_missing_and_pending(self):
        for losses in product([True,False],repeat=8):
            s = Entry()
            output = []
            for t,drop in enumerate(losses,4):
                a = s.update(('s','a'),t,4,6,available=not drop,final=t==11)
                if a.value is not None:
                    output.append(a.request)
                    if drop:
                        self.assertEqual(a.value,6)
            self.assertEqual(output,[4,8])
            self.assertFalse(s.active)

    def test_receiver_boundary(self):
        step = live100.STEP
        a = dict(session='s'*12,task='t'*12,kind='decision',decision=True,
                 final=False,tick=4,cut_ns=4*step,source_status='observed',
                 current=4,interval=4,possible=[4],request_ns=4*step,
                 deadline_ns=9*step,reason='immediate')
        for delta,final,q in [(0,False,[4]),(1,False,list(range(6))),(0,True,list(range(6)))]:
            ack = live100.Receiver().update(dict(a,final=final),9*step+delta)
            self.assertEqual(ack['possible'],q)
        with self.assertRaises(ValueError):
            live100.Receiver().update(dict(a,interval=6),4*step+1)

    def test_real_model_missing_source(self):
        s = live100.Stream()
        result = s.update(row(4,missing='auth'))
        self.assertTrue(result['decision'])
        self.assertEqual(result['possible'],list(range(6)))
        for i in range(5,10):
            s.update(row(i,traffic=True,final=i==9))
        self.assertFalse(s.policy.active)
        with self.assertRaises(ValueError):
            s.update(row(4))

    def test_transition_start(self):
        cut = score100.START
        at = [i*cut+1 for i in range(1,121)]
        ts = [0,cut+10,2*cut+100]
        qs = [3,4,5]
        base,c = score100.transitions(ts,qs,[3,4,5]+[6]*117,at)
        self.assertEqual(c['q34']['paired'],1)
        self.assertEqual(c['q45']['paired'],1)
        at[1] = ts[-1]
        _,later = score100.transitions(ts,qs,[3,4,5]+[6]*117,at,base)
        self.assertEqual(later['q34']['lost_hit'],1)
        self.assertEqual(later['q45']['lost_paired'],1)
        self.assertEqual(later['q45']['hit'],1)
