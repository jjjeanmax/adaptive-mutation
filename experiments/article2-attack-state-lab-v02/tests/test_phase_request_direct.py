import random
import unittest

from phase_request_direct import DirectHistory, adjusted, predict
from phase_request_early_history import NotifiedHistory
from phase_request_handler_history import CATALOG, FORWARD
from phase_request_opening_scope import (Q2, Q3, AGE_Q2, Trail, Change, widen)
from phase_request_opening_line import Retained
from phase_request_worker_history import Call, Result, Seen, GAP
from phase_request_task_intake import UNKNOWN


class Model:
    def infer(self, past, verb, service, kind):
        if not past:
            return UNKNOWN
        return (49 if kind==FORWARD else 2 << (service%3), 1 << (past[-1][1]+1))


def initial(cls):
    t = cls(Model())
    calls = (Call('first','x','GET',1,CATALOG), Call('second','y','POST',0,FORWARD))
    t.select(10,calls,(),(0,1))
    t.reconcile(calls,(Result('first','a',200,False),Result('second','b',200,True)))
    return t


PROOF = (Seen('first','a',11),Seen('second','b',12))


class DirectTests(unittest.TestCase):
    def test_equal_for_mismatch_and_old_or_missing_origin(self):
        for at in (20, 10+GAP,11+GAP):
            for r in ((), PROOF[:1],PROOF[1:], PROOF):
                for fields in ((0,), (1,), (-1,), (True,), (None,), (), None):
                    calls = (Call('next','a','POST',0,FORWARD),)
                    slow, fast = initial(NotifiedHistory),initial(DirectHistory)
                    self.assertEqual(slow.select(at,calls,r,fields),fast.select(at,calls,r,fields))
                    self.assertEqual(slow.live,fast.live)
                    self.assertEqual(slow.pending,fast.pending)

    def test_retired_duplicate_unordered_and_untrusted(self):
        item = Call('next','b','GET',1,CATALOG)
        for t,q,r in [(10,item,()),(20,item._replace(before='x'),()),
                      (20,item._replace(token='first'),()),(20,item._replace(kind=True),()),
                      (20,item, (Seen('first','a',20),)),(20,item,[PROOF[0]])]:
            machine = initial(DirectHistory)
            with self.assertRaises(ValueError):
                machine.select(t,(q,),r,(1,))
            with self.assertRaises(ValueError):
                machine.select(50,(item,),(),(1,))

    def test_same_stream_and_change_with_gaps(self):
        rng = random.Random(237)
        fast, slow = initial(DirectHistory), initial(NotifiedHistory)
        at = 14
        for i in range(500):
            at += rng.choice((1,10,100,GAP,GAP+1))
            who = rng.randrange(2)
            v = rng.choice(('GET','POST'))
            q = Call(str(i),'ab'[who],v,rng.randrange(2),FORWARD if v=='POST' else CATALOG)
            shown = q if i%2 else q._replace(before='ba'[who])
            r = PROOF if i==0 else ()
            notice = (at-1,at-1) if i==41 else None
            answer = slow.select(at,(shown,),r,(who,),notice=notice)
            self.assertEqual(answer,fast.select(at,(shown,),r,(who,),notice=notice))
            done = (Result(str(i),q.before,rng.choice((200,None,400)),True),)
            for machine in (slow,fast):
                machine.reconcile((q,),done)
            self.assertEqual(slow.past,fast.past)
            self.assertEqual(slow.series,fast.series)
            self.assertEqual(slow.live,fast.live)

    def test_boundary_and_unchanged_control(self):
        kept = Retained()
        at = AGE_Q2+10
        kept.last = at-1
        kept.trails = (Trail(at-1,1,3,-1,0,10),Trail())
        q = Call('next','x','POST',1,FORWARD)
        self.assertEqual(adjusted((Q2,1),q,at,0,kept,None),(Q2|Q3,1))
        self.assertEqual(adjusted((Q2,1),q,at,True,kept,None),(Q2,1))
        self.assertEqual(adjusted((Q2,1),q,at+GAP,0,kept,None),(Q2,1))

    def test_fused_equals_widen_for_all_masks(self):
        kept = Retained()
        at = AGE_Q2+50
        kept.last = at-1
        for past in (Trail(),Trail(at-1,1,3,-1,0,10),Trail(at-2,1,0,42,0,-1),
                     Trail(at-2,0,0,42,4,-1)):
            kept.trails = (past,Trail())
            for note in (None,Change(1,45,46),Change(0,45,at),Change(0,40,44)):
                for verb in ('GET','POST'):
                    q = Call('next','x',verb,1,0)
                    add = kept.additions(at,0,verb,1,note)
                    for mask in range(1,64):
                        self.assertEqual(adjusted((mask,2),q,at,0,kept,note),
                                         (widen(mask,add,boundary=True),2))

    def test_missing_proof_shape_does_not_confirm(self):
        q = Call('next','a','GET',0,CATALOG)
        self.assertEqual(predict(initial(DirectHistory),Retained(),20,(q,),PROOF,
                                 (),None,None),(UNKNOWN,))


if __name__=='__main__':
    unittest.main()
