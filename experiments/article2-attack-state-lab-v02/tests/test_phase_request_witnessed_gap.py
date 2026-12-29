import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, DESCRIBE, UNMAPPED
from phase_request_outcome_history import Note
from phase_request_two_lines import GAP
from phase_request_witnessed_gap import Continuity, Supported


class Core:
    disabled = False

    def issue(self,event,*,subtype):
        self.last = event
        return 1

    def finish(self,*args,**kwargs):
        return True


def step(obj,i,*,kind=CATALOG,site=0,status=200,previous=200,prior=True,
         at=None,notice=None,method='GET',alias='b',double=False):
    at = i*4*GAP if at is None else at
    token = str(i-1)
    call = Call(str(i),alias,method,site,kind)
    stamp = (i-1)*4*GAP+1
    n = (1+int(double)) if prior and i else 0
    event = (at,call,(Seen(token,'b',stamp),)*n,notice,None,
             (Note(token,'b','b',stamp,stamp,previous==200),)*n)
    mask = obj.issue(event)
    if not obj.disabled:
        assert obj.finish(str(i),ordinary=(Result(str(i),alias,status,False),None,10))
    return mask


class TestWitness(unittest.TestCase):
    def test_feature_only(self):
        obj = Supported(Core())
        step(obj,0)
        step(obj,1)
        self.assertEqual(obj.clock.ticks,[0,4*GAP])
        self.assertEqual(obj.clock.features,[0,GAP])
        self.assertEqual(obj.core.last[0],GAP)
        self.assertEqual(obj.clock.map(2*GAP),GAP//2)
        step(obj,2,at=4*GAP+333)
        self.assertEqual(obj.core.last[0],GAP+333)

    def test_no_evidence(self):
        for kwargs in (dict(prior=False),dict(kind=DESCRIBE),dict(site=2),
                       dict(method='POST'),dict(double=True),dict(alias='c'),
                       dict(previous=401),dict(notice=(5,6))):
            obj = Supported(Core())
            step(obj,0)
            step(obj,1,**kwargs)
            self.assertEqual(obj.clock.ticks,obj.clock.features)
            self.assertFalse(obj.clock.repeated)

    def test_tied_or_future(self):
        for t in (1,0):
            obj = Supported(Core())
            step(obj,0)
            self.assertEqual(step(obj,1,at=t),63)
            self.assertTrue(obj.disabled)
            self.assertFalse(obj.clock.repeated)

    def test_retain_only_given_both_on_same_service(self):
        for enabled,site,prior in [(False,0,True),(True,0,True),(True,1,True),(True,0,False)]:
            obj = Supported(Core(),retain=enabled)
            self.assertEqual(step(obj,0,status=401),1)
            self.assertEqual(step(obj,1,status=401,previous=401,site=site,kind=UNMAPPED),1)
            answer = step(obj,2,kind=DESCRIBE,previous=401,prior=prior)
            self.assertEqual(answer,3 if enabled and not site and prior else 1)
            self.assertEqual(step(obj,3,prior=False),1)

    def test_issue_twice_or_finish_without_issue(self):
        obj = Supported(Core())
        self.assertFalse(obj.finish('x'))
        self.assertEqual(obj.issue(None),63)
        obj = Supported(Core())
        ev = (1,Call('x','b','GET',1,CATALOG),(),None,None,())
        self.assertEqual(obj.issue(ev),1)
        self.assertEqual(obj.issue(ev),63)
        self.assertFalse(obj.finish('x'))

    def test_clock_boundaries(self):
        clock = Continuity()
        self.assertEqual(clock.advance(2),clock.advance(2))
        for t in (1,-1,True,2**60):
            with self.assertRaises(ValueError):
                clock.advance(t)
        for t in range(3,4098):
            clock.advance(t)
        with self.assertRaises(ValueError):
            clock.advance(4098)


    def test_notice_only_breaks_current_chain(self):
        from phase_request_opening_scope import Change
        obj = Supported(Core())
        step(obj,0)
        step(obj,1,notice=(5,6))
        self.assertEqual(obj.clock.features[-1],4*GAP)
        call = Call('2','b','GET',0,CATALOG)
        mark = 4*GAP+1
        ev = (8*GAP,call,(Seen('1','b',mark),),(5,6),Change(0,5,6),
              (Note('1','b','b',mark,mark,True),))
        self.assertEqual(obj.issue(ev),1)
        self.assertEqual(obj.clock.features[-1],5*GAP)
