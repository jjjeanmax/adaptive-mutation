import unittest

from phase_request_execution import Execution, Diagnostic
from phase_request_onset import TaskObserver
from test_phase_request_omission_ready import trained
from test_phase_request_once import WORK, ALL, LIMIT


def create():
    scope = WORK[:3]
    owner = TaskObserver(scope,{},({},{},{}),*trained(True)[:3],(100,)*5)
    return Execution(scope,owner)


class ExecutionTest(unittest.TestCase):
    def setUp(self):
        self.items = {'a':[], 'b':[]}
        self.owner = create()
        self.assertTrue(self.owner.reserve(WORK,10,'a',self.items))

    def test_long_reservation_does_not_make_call_old(self):
        self.owner.start(WORK,LIMIT+50,self.items['b'])
        v = self.owner.issue(WORK,LIMIT+51)
        self.assertEqual(v.relation,'conflict')
        self.assertTrue(self.owner.finish(WORK,LIMIT+52,status=200))

    def test_no_second_issue_after_local_end(self):
        self.owner.start(WORK,20,self.items['a'])
        self.owner.issue(WORK,30)
        self.assertTrue(self.owner.finish(WORK,40))
        self.assertEqual(self.owner.issue(WORK,50),Diagnostic())
        self.assertFalse(self.owner.valid)

    def test_reuse_after_cancel(self):
        self.assertTrue(self.owner.cancel(WORK,11))
        self.assertFalse(self.owner.reserve(WORK,12,'a',self.items))

    def test_missing_receipt_for_object(self):
        self.owner.start(WORK,20,None)
        self.assertEqual(self.owner.issue(WORK,30).phases,ALL)
        self.assertTrue(self.owner.finish(WORK,40))

    def test_substitute(self):
        self.owner.start(WORK._replace(version=7),20,self.items['a'])
        self.assertEqual(self.owner.issue(WORK,30),Diagnostic())
        self.assertFalse(self.owner.valid)

    def test_timeout(self):
        self.owner.start(WORK,20,self.items['a'])
        self.assertEqual(self.owner.issue(WORK,20+LIMIT),Diagnostic())
        self.assertTrue(self.owner.finish(WORK,21+LIMIT))

    def test_invalid_prior_order_no_action(self):
        self.owner.start(WORK,10,self.items['a'])
        self.assertFalse(self.owner.valid)
        self.assertEqual(self.owner.issue(WORK,11),Diagnostic())
