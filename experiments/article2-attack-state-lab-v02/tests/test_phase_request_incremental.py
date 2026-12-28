"""Differential checks for the optional passive incremental observer."""
from pathlib import Path
import random
import sys
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_continuation import ContinuationHistory
from phase_request_outcome_history import Note
from phase_request_opening_scope import Change
from phase_request_two_lines import GAP

OUT = Path(__file__).resolve().parents[3]/'.venv'/'local265'
sys.path.insert(0,str(OUT))
try:
    from phase_request_incremental import Incremental
except ModuleNotFoundError as e:
    if e.name!='phase_request_incremental':
        raise
    Incremental = None
finally:
    sys.path.pop(0)


def model(bit):
    return dict(phase=[[-1,*[1_000_000 if x==bit else 0 for x in range(6)]]],
                owner=[[-1,1_000_000,0]],threshold=50,cuts=[50]*6,lookup=[63]*7)


@unittest.skipIf(Incremental is None,'build_phase_incremental.py required')
class IncrementalTests(unittest.TestCase):
    def simulate(self,phase):
        rng = random.Random(265+phase)
        rules = {('GET',15):(True,1),('POST',34):(False,0)}
        source = model(phase)
        observers = [ContinuationHistory(CompletionModel(source),rules),Incremental(source,rules)]
        tokens = [{},{}]
        at = 0
        names = ['a','b']
        notices = []
        change = None
        for i in range(800):
            step = rng.choice([0,0,1,10_000_000,GAP//4,GAP,GAP+1])
            at += step
            if phase%2 and i==400:
                if not step:
                    at += 1
                change = Change(0,at-1,at-1)
                notice = (at-1,at-1)
            else:
                notice = None
            receipts,notes = [],[]
            if step or notice:
                for r,before in notices:
                    if rng.randrange(7):
                        receipts.append(Seen(r.token,r.after,at-1))
                    if rng.randrange(3):
                        msg = Note(r.token,before,r.after,at-1,at-1,bool(rng.randrange(2)))
                        notes.append(msg)
                        if rng.randrange(4)==0:
                            notes.append(msg._replace(ok=not msg.ok))
                notices.clear()
            k = rng.randrange(2)
            v = rng.choice(('GET','POST'))
            kind = rng.choice([0,0,1,2,5,6] if v=='GET' else [0,0,3,4,6])
            q = Call(str(i),names[k],v,rng.randrange(2),kind)
            answers = [o.continuation(at,q,tuple(receipts),notes=tuple(notes),change=change,
                    notice=notice,proof=d.get(q.before)) for o,d in zip(observers,tokens)]
            self.assertEqual(answers[0],answers[1],(phase,i))
            witness = rng.choice((None,True,False)) if v=='POST' and kind in (0,3) else None
            if witness is True:
                names[k]='line'+str(i)
            mark = rng.choice((None,200,401,409)) if witness is None else (
                    rng.choice((None,200)) if witness else rng.choice((None,401)))
            result = Result(q.token,names[k],mark,bool(rng.randrange(2)) if witness is None else False)
            notices.append((result,q.before))
            returned = []
            for o,d in zip(observers,tokens):
                ticket = o.close(result,witness,size=15 if v=='GET' else 34,
                                 access_source=witness is not None)
                returned.append(ticket is not None)
                if q.before!=result.after:
                    d.pop(q.before,None)
                    d[result.after] = ticket
                self.assertFalse(o.broken)
            self.assertEqual(returned[0],returned[1])
            ref,fast=observers
            for lane,(rows,last,transfer,trail,series) in enumerate(fast.snapshot()):
                t=ref.tracker
                self.assertEqual(rows,list(t.past[lane]),(phase,i,lane))
                self.assertEqual((last,transfer),(t.last[lane],t.transfer[lane]
                    if t.transfer[lane] is not None else -1))
                if last>=0:
                    self.assertEqual(trail,tuple(ref.kept.trails[lane]))
                if t.series[lane]:
                    verb,start,_,ticks,scale=t.series[lane]
                    self.assertEqual(series,(int(verb=='POST'),start,ticks,scale,
                                             int(t.interrupted[lane])))

    def test_histories_and_masks(self):
        for phase in range(6):
            with self.subTest(phase=phase):
                self.simulate(phase)

    def test_corrupt_input_never_reopens(self):
        for at,q in [(True,Call('1','a','GET',0,1)),(2**63,Call('1','a','GET',0,1)),
                     (1,Call('1','a','GET',-1,1)),(1,Call(' ','a','GET',0,1)),
                     (1,Call('2','a','GET',0,7))]:
            o = Incremental(model(0),{})
            self.assertEqual(o.continuation(at,q).joint,63)
            self.assertTrue(o.broken)
            self.assertEqual(o.continuation(2,Call('next','a','GET',0,1)).joint,63)

    def test_duplicate_and_foreign_receipt(self):
        for wrong in (True,False):
            o = Incremental(model(4),{})
            q = Call('one','a','POST',0,4)
            self.assertEqual(o.continuation(1,q).joint,63)
            o.close(Result('one','a',200,True))
            if wrong:
                self.assertEqual(o.continuation(3,q._replace(token='two'),
                                 (Seen('different','a',2),)).joint,63)
            else:
                self.assertEqual(o.continuation(3,q).joint,63)
                self.assertTrue(o.broken)
