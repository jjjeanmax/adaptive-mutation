import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_denial_classes import DenialClasses, Snapshot, compare, evidence, T, X, C, MISSING, GAP, ARMS


class Check(unittest.TestCase):
    def setUp(self):
        self.model = DenialClasses()
        self.now = 0
        self.key = 'k'
        self.ack = ()

    def step(self, op, status=200, *, delay=100, site=0, mask=25, changed=False, verified=True):
        self.now += delay
        token = 'r'+str(self.now)
        call = Call(token,self.key,'POST' if op in 'OHJ' else 'GET',site,
                    {'O':3,'C':2,'X':6,'D':1,'H':4,'J':4,'R':5,'?':0}[op])
        ans = self.model.issue(mask,self.now,call,self.ack,changed=changed,
                               subtype=op if op in 'HJ' else None)
        if op=='O' and status==200:
            self.key += 'x'
        auth = op=='O' and verified
        self.model.close(Result(token,self.key,status,op in 'JR'),
                         status==200 if auth else None,verified=auth)
        self.ack = (Seen(token,self.key,self.now+1),)
        return ans[-1]

    def test_denial_vs_missing(self):
        self.assertEqual(evidence('X',401),X)
        self.assertEqual(evidence('?',401),MISSING)
        self.assertEqual(evidence('C',None),MISSING)
        self.assertEqual(evidence('X',404),0)
        self.assertEqual(evidence('C',401),C)
        self.assertEqual(evidence('O',401),T)

    def test_prefix(self):
        for op in 'CXO':
            self.step(op,401)
        self.step('O')
        self.assertEqual(self.step('C'),25)
        self.assertEqual(self.step('C'),8)
        self.assertEqual(self.step('H'),25)
        self.assertEqual(self.step('C'),25)

    def test_changing_key(self):
        for op in 'CXO':
            self.step(op,401)
        self.step('O')
        self.step('C')
        self.step('O')
        self.assertEqual(self.step('C'),1)

    def test_control(self):
        self.step('O',401)
        self.step('O')
        self.assertEqual(self.step('C'),1)
        self.assertEqual(self.step('H'),1)
        self.assertEqual(self.step('J'),1)
        self.assertEqual(self.step('R'),1)

    def test_cross_site(self):
        self.step('X',401,site=1)
        self.step('C',401)
        self.step('O',401)
        self.step('O')
        self.step('C')
        self.assertEqual(self.step('C'),25)

    def test_no_ack(self):
        self.step('O')
        self.ack = ()
        self.assertEqual(self.step('C'),25)
        self.assertEqual(self.step('C'),25)

    def test_no_witness(self):
        self.step('O',verified=False)
        self.assertEqual(self.step('C'),25)

    def test_missing(self):
        self.step('?',401)
        self.step('O')
        self.assertEqual(self.step('C'),25)

    def test_reset(self):
        self.step('O')
        self.assertEqual(self.step('C',changed=True),25)
        self.step('O')
        self.assertEqual(self.step('C',delay=GAP+1),25)

    def test_tied(self):
        self.step('O')
        self.ack=()
        self.assertEqual(self.step('C',delay=0),25)

    def test_no_new_support_from_full_mask(self):
        self.assertEqual(compare(63,Snapshot(0),'C'),(63,)*len(ARMS))
        self.assertEqual(compare(25,Snapshot(C|X|T,True,True),'C')[-3:],(8,24,8))

    def test_invalid_key(self):
        self.step('O')
        self.ack=(Seen('r100','wrong',101),)
        self.assertEqual(self.step('C'),25)
        self.assertTrue(self.model.stopped)
        self.assertEqual(self.step('C'),25)

    def test_unknown_does_not_transfer(self):
        self.step('O')
        self.assertEqual(self.step('?'),25)
        self.assertEqual(self.step('C'),25)

    def test_future_outcome(self):
        self.step('O')
        self.assertEqual(self.step('C',401),1)
        self.assertEqual(self.step('C'),25)
