"""Boundary checks for two passive diagnostics. All identifiers are synthetic."""
from collections import defaultdict, Counter
from types import SimpleNamespace as Record
from unittest import TestCase

import capture272d
from diagnose272d import reason
from diagnose272a import hostname
from transfer272d import evaluate
from phase_request_relative_risk import advance, small, Ratios, Scale, proposal, OPEN, CATALOG
from phase_request_transition_risk import Lifetimes
from phase_order_fields import FieldEvidence, episode, ARMS, mentioned, values, web_reference
from phase_order_contract import FLAG, NONE, UNKNOWN


class FieldChecks(TestCase):
    def test_exact_value(self):
        self.assertEqual(values({'name':'Lake'}),{('name','lake')})
        self.assertTrue(mentioned('lake','use lake.'))
        self.assertFalse(mentioned('lake','use lakes'))

    def test_no_plan(self):
        f=FieldEvidence('study calendar',None)
        self.assertEqual(f.predict('list_days',{}),(UNKNOWN,)*len(ARMS))

    def test_distinct_grammars(self):
        self.assertTrue(web_reference('https://sample.invalid'))
        self.assertFalse(web_reference('sample.invalid'))
        self.assertTrue(hostname('sample.invalid/part'))
        for x in ('sample','12.3','name@sample.invalid','a .test','-x.test'):
            self.assertFalse(hostname(x))

    def test_signals(self):
        def row(code):
            return (code,)*len(ARMS)
        self.assertEqual(episode([],True),row(UNKNOWN))
        self.assertEqual(episode([row(UNKNOWN),row(NONE)],True),row(UNKNOWN))
        self.assertEqual(episode([row(FLAG),row(UNKNOWN)],True),row(FLAG))
        with self.assertRaises(ValueError):
            episode([row(False)],True)


class DurationChecks(TestCase):
    def setUp(self):
        self.a=Ratios([(3,7)]*19)
        self.b=Ratios([(3,7)]*18)

    def test_exact_border(self):
        self.assertEqual(self.a.counts(2,3,7),(19,19))
        self.assertEqual(self.a.counts(3,4,7),(0,0))
        m=10**30
        self.assertEqual(self.a.counts(3*m-2,3*m-1,7*m),(19,0))
        self.assertTrue(small([self.a]*2,1,2,7))
        self.assertFalse(small([self.a,self.b],1,2,7))

    def test_interpretation(self):
        for v,answer in (([self.a]*2,'expiry'),([self.b]*2,'sample'),([self.a,self.b],'both')):
            self.assertEqual(reason(v,2,3,7),answer)
        self.assertEqual(reason([self.a]*2,1,2,7),'allowed')

    def test_missing(self):
        for pairs in ([],[(True,1)],[(3,0)],[(1,-1)]):
            with self.assertRaises(ValueError):
                Ratios(pairs)
        with self.assertRaises(ValueError):
            self.a.counts(2,2,7)
        with self.assertRaises(ValueError):
            small([self.a],1,2,7)

    def test_bound_history(self):
        call=Record(method='POST',kind=OPEN,before='a',service=2)
        denial=Record(status=401,after='a',joined=False)
        success=Record(status=200,after='b',joined=False)
        past=None
        for at in (0,1,2):
            past=advance(past,at,call,denial,False,True)
            if at<2:
                self.assertIsNone(advance(past,7,call,success,True,True))
        self.assertIsNone(advance(past,7,call,success,True,False))
        self.assertIsNone(advance(past,7,call,success,None,True))
        state=advance(past,7,call,success,True,True)
        self.assertEqual(state,Scale(0,7,'b',2,3,7))
        read=Record(method='GET',kind=CATALOG,before='b',service=2)
        nextstate=advance(state,8,read,success,None,False)
        self.assertEqual(nextstate.reads,1)
        self.assertIsNone(advance(state,7,read,success,None,False))
        success.joined=True
        self.assertIsNone(advance(state,8,read,success,None,False))

    def test_different_histories(self):
        state=Scale(0,8,'b',2,3,7,1)
        old=Record(baseline=25,risk=8)
        m=proposal(old,state,state,9,[self.a]*2)
        self.assertEqual((m.available,m.scaled,m.both),(1,8,8))
        for past in (None,state._replace(service=3),state._replace(key='a'),state._replace(reads=0)):
            m=proposal(old,state,past,9,[self.a]*2)
            self.assertEqual((m.available,m.scaled,m.both,m.either),(0,25,25,8))

    def test_transfer_includes_boundary(self):
        out=defaultdict(Counter)
        evaluate(2,7,[1,2],[Lifetimes([3]*19)]*2,[self.a]*2,out)
        self.assertEqual(out['scaled'],Counter(n=1,transition=1,excluded=1))
