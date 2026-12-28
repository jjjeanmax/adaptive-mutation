"""Passive numerical streams. No files, clocks, requests or external services."""
import unittest

from phase_request_arrival import Call,Result,Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG,COUNT,OPEN,DESCRIBE
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
from phase_request_routine_chain import RoutineChain,Chain,compatible
from phase_request_two_lines import GAP,DEPTH,SCALE,ALL


class RoutineTests(unittest.TestCase):
    def make(self,wait=True,reason=409,checked=False):
        model = CompletionModel(dict(phase=[[-1,0,0,0,SCALE,0,0]],owner=[[-1,SCALE,0]],
                  threshold=50,cuts=[50]*6,lookup=[ALL]*COUNT))
        o = RoutineChain(model,{})
        if wait:
            o.chain(1,Call('retry','a','POST',0,OPEN))
            o.close(Result('retry','a',reason,False),False if reason==401 else None,
                    access_source=checked)
        o.chain(11,Call('open','a','POST',0,OPEN),
                (Seen('retry','a',2),) if wait else ())
        o.close(Result('open','b',200,False),True)
        self.assertFalse(o.broken)
        return o

    def first(self,o,at=21,code=200,kind=CATALOG,service=0,confirm=True):
        v = o.chain(at,Call('one','b','GET',service,kind),
                    (Seen('open','b',12),) if confirm else ())
        self.assertEqual(v.support,0)
        self.assertEqual(v.bounded,v.original)
        o.close(Result('one','b',code,False))
        self.assertFalse(o.broken)

    def next_read(self,o,at=31,**kwargs):
        v = o.chain(at,Call('two','b','GET',0,CATALOG),**kwargs)
        self.assertFalse(o.broken)
        return v

    def test_second(self):
        o = self.make()
        self.first(o)
        v = self.next_read(o)
        self.assertEqual((v.original,v.bounded,v.sliding,v.support),(8,9,9,7))

    def test_no_retry(self):
        o = self.make(False)
        self.first(o)
        self.assertEqual(self.next_read(o).support,0)

    def test_attested_failure(self):
        o = self.make(reason=401,checked=True)
        self.first(o)
        v = self.next_read(o)
        self.assertEqual((v.support,v.original,v.bounded,v.untrusted),(4,8,8,9))

    def test_unattested_failure(self):
        o = self.make(reason=401)
        self.first(o)
        self.assertEqual(self.next_read(o).support,7)

    def test_strict_clock(self):
        for at,expected in [(11+GAP,7),(12+GAP,2),(22+GAP,0),(21,0)]:
            o = self.make()
            self.first(o)
            self.assertEqual(self.next_read(o,at).support,expected)

    def test_discontinuity(self):
        for variation in [dict(code=409),dict(code=None),dict(kind=0),dict(service=1),
                          dict(kind=DESCRIBE),dict(confirm=False)]:
            o = self.make()
            self.first(o,**variation)
            self.assertEqual(self.next_read(o).support,0)

    def test_change(self):
        for site,expected in [(0,0),(1,7)]:
            o = self.make()
            self.first(o)
            v = self.next_read(o,change=Change(site,23,25))
            self.assertEqual(v.support,expected)

    def test_late_conflict(self):
        for token,expected in [('one',0),('absent',7)]:
            o = self.make()
            self.first(o)
            note = Note(token,'b','b',22,28,False)
            self.assertEqual(self.next_read(o,notes=(note,)).support,expected)

    def test_other_lane_cannot_add_support(self):
        o = self.make()
        self.first(o)
        v = o.chain(31,Call('other','c','GET',0,CATALOG))
        self.assertEqual(v.support,0)
        o.close(Result('other','c',200,False))
        self.assertEqual(self.next_read(o).support,7)

    def test_interleaving_invariant(self):
        support = []
        for side in ('first','last'):
            o = self.make()
            self.first(o)
            for operation in (('other','two') if side=='first' else ('two','other')):
                key = 'b' if operation=='two' else 'c'
                value = o.chain(31,Call(operation,key,'GET',0,CATALOG))
                o.close(Result(operation,key,200,False))
                if key=='b':
                    support.append(value.support)
                else:
                    self.assertEqual(value.support,0)
            self.assertFalse(o.broken)
            support.append(o.chain(41,Call('three','b','GET',0,CATALOG)).support)
        self.assertEqual(support,[7,7,7,7])

    def test_overlap_breaks_future_support(self):
        o = self.make()
        self.first(o)
        self.next_read(o,21)
        o.close(Result('two','b',200,False))
        v = o.chain(31,Call('three','b','GET',0,CATALOG))
        self.assertEqual(v.support,0)

    def test_chain_depth(self):
        call = Call('one','b','GET',0,CATALOG)
        for depth,active in [(DEPTH-2,True),(DEPTH-1,False)]:
            self.assertEqual(compatible(Chain(11,21,'b',0,False,depth),call,31),active)

    def test_stop_keeps_all(self):
        o = self.make()
        self.first(o)
        v = o.chain(19,Call('two','b','GET',0,CATALOG))
        self.assertTrue(o.broken)
        self.assertEqual(v.bounded,ALL)
        self.assertEqual(v.support,0)


if __name__=='__main__':
    unittest.main()
