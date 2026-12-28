"""Neutral histories, two labels. No interaction with the network."""
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_opening_scope import Change, Trail
from phase_request_registration_history import RegistrationHistory, Options, update
from phase_request_transition_contrast import contrast, Contrast
from phase_request_two_lines import ALL, GAP, SCALE


class TransitionTests(unittest.TestCase):
    read = Call('row','b','GET',1,0)
    trail = Trail(20,1,0,20,0,2)

    def test_scoped(self):
        self.assertEqual(contrast(10,self.read,30,self.trail,None),Contrast(10,8,8))

    def test_already_visible(self):
        self.assertEqual(contrast(10,self.read._replace(kind=CATALOG),30,self.trail,None),
                         Contrast(10,10,10))

    def test_different_service(self):
        self.assertEqual(contrast(10,self.read._replace(service=2),30,self.trail,None),
                         Contrast(10,10,8))

    def test_change_received_before_issue(self):
        for seen,expect in [(29,10),(30,8),(31,8)]:
            v = contrast(10,self.read,30,self.trail,Change(1,21,seen))
            self.assertEqual(v.conditioned,expect)

    def test_other_masks(self):
        for i in range(1,64):
            if i!=10:
                self.assertEqual(contrast(i,self.read,30,self.trail,None),Contrast(i,i,i))

    def test_expiry(self):
        self.assertEqual(contrast(10,self.read,20+GAP+1,self.trail,None).conditioned,10)


class ReleaseTests(unittest.TestCase):
    retry = Call('try','a','POST',1,OPEN)
    granted = Call('open','a','POST',1,OPEN)
    ok = Result('open','b',200,False)
    read = Call('row','b','GET',1,0)
    denied = Result('try','a',401,False)

    def observer(self):
        model = CompletionModel(dict(phase=[[-1,0,SCALE,0,0,0,0]],owner=[[-1,SCALE,0]],
                  threshold=50,cuts=[50]*6,lookup=[ALL]*COUNT))
        return RegistrationHistory(model,{})

    def opened(self,code=401,bit=False,source=False):
        o = self.observer()
        o.options(1,self.retry)
        o.close(self.denied._replace(status=code),bit,access_source=source)
        o.options(11,self.granted,(Seen('try','a',2),))
        proof = o.close(self.ok,True)
        self.assertFalse(o.broken)
        return o,proof

    def first(self,*args,at=21):
        o,proof = self.opened(*args)
        r = o.options(at,self.read,(Seen('open','b',12),),proof=proof)
        self.assertFalse(o.broken)
        return r

    def test_no_scope_inferred_from_code(self):
        self.assertEqual(self.first(),Options(2,3,3,3))

    def test_authenticated_adapter(self):
        self.assertEqual(self.first(401,False,True),Options(2,2,3,3))

    def test_lost_reason(self):
        self.assertEqual(self.first(None,None,True),Options(2,3,3,3))

    def test_application_code(self):
        self.assertEqual(self.first(409,None,False),Options(2,3,3,3))

    def test_expiry(self):
        self.assertEqual(self.first(at=11+GAP).untrusted,3)
        v = self.first(at=12+GAP)
        self.assertEqual(v.conditioned,v.untrusted)

    def test_next_read_is_not_first(self):
        o,proof = self.opened()
        o.options(21,self.read,(Seen('open','b',12),),proof=proof)
        o.close(Result('row','b',200,False))
        v = o.options(31,self.read._replace(token='next'),(Seen('row','b',22),))
        self.assertFalse(o.broken)
        self.assertEqual(v.conditioned,v.untrusted)

    def test_mismatch_and_stale(self):
        r = update(None,10,self.retry,self.denied,False,True)
        for key in ('c','a'):
            for site in (1,2):
                for at in (10,11,11+GAP):
                    call = self.granted._replace(before=key,service=site)
                    kept = update(r,at,call,self.ok,True,True)
                    self.assertEqual(kept is not None,key=='a' and site==1 and at==11)

    def test_source_type(self):
        o = self.observer()
        o.options(1,self.retry)
        with self.assertRaises(ValueError):
            o.close(self.denied,False,access_source=1)

    def test_broken_does_not_infer(self):
        o,proof = self.opened()
        answer = o.options(0,self.read,proof=proof)
        self.assertTrue(o.broken)
        self.assertEqual(len(set(answer)),1)

    def test_proof_of_rotation_required(self):
        r = update(None,10,self.retry,self.denied,False,False)
        self.assertIsNone(update(r,11,self.granted,self.ok,None,False))
        self.assertIsNone(update(r,11,self.granted,self.ok,False,False))

    def test_other_tasks(self):
        o,proof = self.opened()
        v = o.options(21,self.read._replace(before='other'),(Seen('open','b',12),))
        self.assertFalse(o.broken)
        self.assertEqual(v.conditioned,v.untrusted)
