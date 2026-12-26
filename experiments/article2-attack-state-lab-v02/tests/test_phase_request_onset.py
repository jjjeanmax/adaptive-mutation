import unittest

from phase_request_onset import TaskObserver, Result
from test_phase_request_omission_ready import trained
from test_phase_request_prefix import get, Link
from test_phase_request_prior_prefix import TABLE


def create():
    return TaskObserver(('s','t',1),{},TABLE,*trained(True)[:3],(100,)*5)


class OnsetTest(unittest.TestCase):
    def test_incomplete(self):
        owner = create()
        owner.begin(10,(get(0),get(1)),complete=False)
        self.assertEqual(owner.issue(11,{}),(Result(),Result()))
        self.assertFalse(owner.valid)

    def test_no_authority_after_retirement(self):
        owner = create()
        owner.begin(0,(get(0),),complete=True)
        owner.issue(1,{})
        self.assertFalse(owner.close((Link('0','a'),),2,{},verified=False))
        owner.begin(3,(get(1),),complete=True)
        self.assertEqual(owner.issue(4,{}),(Result(),))

    def test_immutable_prior(self):
        owner = create()
        owner.begin(10,(get(0),),complete=True)
        prior = owner.issue(11,{},trusted=True)
        self.assertIsInstance(prior[0],Result)
        value = tuple(prior[0])
        self.assertTrue(owner.close((Link('0','a'),),12,{'0':200},verified=True))
        self.assertEqual(tuple(prior[0]),value)
        self.assertTrue(owner.valid)

    def test_bad_order(self):
        for early in (False,True):
            owner = create()
            if early:
                owner.begin(1,(get(0),),complete=True)
                self.assertFalse(owner.close((),2,{},verified=True))
            self.assertEqual(owner.issue(3,{}),(Result(),))
            self.assertFalse(owner.valid)
