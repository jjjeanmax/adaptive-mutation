"""Run receiver and group regressions against the prepared implementation."""
from itertools import product
from unittest.mock import patch
import unittest

import test_phase_request_group_receiver as reference
from phase_request_prepared_receiver import PreparedReceiver, _single
from phase_request_attempt_history import AttemptHistory
from phase_request_fixed_session import Call
from phase_request_worker_history import Result
from phase_request_opening_scope import Change
from phase_request_task_intake import UNKNOWN


class ReceiverRegression(reference.ReceiverRegression):
    def setUp(self):
        target = patch.object(reference.old,'Receiver',PreparedReceiver)
        target.start()
        self.addCleanup(target.stop)


class Compare(reference.Compare):
    def setUp(self):
        target = patch.object(reference,'GroupReceiver',PreparedReceiver)
        target.start()
        self.addCleanup(target.stop)

    def test_orders_by_attempt(self):
        for size in (1,2,3):
            for owners in product((0,1), repeat=size):
                def alternate(events, samples, close):
                    for j,q in enumerate(events[-1]['calls']):
                        if j%2:
                            for d in (*events[:-1],q):
                                if d['token']==q['token']:
                                    d['method']='POST'
                                    if 'kind' in d:
                                        d['kind']=4
                self.compare(alternate,owners)

    def test_unknown_does_not_restore_revoked_request(self):
        with patch.object(reference.old,'Receiver',PreparedReceiver):
            owner,_ = reference.old.prepared()
            owner.revoke('tok40_0')
            args,_,ans = reference.old.issue(owner)
            self.assertEqual(ans[0][:2],UNKNOWN)
            self.assertFalse(owner.record(*args[0],8).accepted)
            self.assertTrue(owner.record(*args[1],8).accepted)


class Conditional(unittest.TestCase):
    def test_equivalent_single_call_refinements(self):
        class Model:
            def infer(self,*args):
                return self.value,8
        m = Model()
        for interrupted in (True,False):
            h = AttemptHistory(m)
            for i in range(1,6):
                q = Call(str(i),'one','POST',0,3 if i<5 else 4)
                status = 200 if i>=4 else 401
                result = Result(str(i),'two' if i==4 else 'one',status,True)
                h.close(i*100000000,[(q,result,(status==200) if i<5 else None)])
                if interrupted:
                    h.interrupt()
                for kind,method,mask in product(range(7),('GET','POST'),(1,2,4,8,16,32,49,63)):
                    m.value = mask
                    call = Call('next','one',method,0,kind)
                    at = h.last+22
                    note = Change(0,at-2,at-1)
                    self.assertEqual(_single(h,at,call,note),h.estimate(at,[call],note)[0])


if __name__=='__main__':
    unittest.main()
