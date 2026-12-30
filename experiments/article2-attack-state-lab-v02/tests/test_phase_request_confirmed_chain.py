import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN, FORWARD, READ_REMOTE
from phase_request_ingress import Grant
from phase_request_outcome_history import Note
from phase_request_confirmed_chain import Chain


class Fake:
    disabled = False

    def issue(self,event,*,subtype):
        return self.raw

    def finish(self,*a,**kw):
        return True


class Serial(unittest.TestCase):
    def setUp(self):
        self.model = Chain(Fake())
        self.t = 0
        self.key = 'u'
        self.note = None

    def send(self,kind,raw,status,site=0,sub=None,edit=None,notice=None):
        self.t += 10
        token = str(self.t)
        method = 'POST' if kind in (OPEN,FORWARD) else 'GET'
        q = Call(token,self.key,method,site,kind)
        n = self.note
        if edit:
            n = edit(n)
        event = (self.t,q,(Seen(n.token,n.after,n.received),) if n else (),
                 notice,None,(n,) if n else ())
        self.model.base.raw = raw
        value = self.model.issue(event,subtype=sub)
        ok = status==200
        if kind==OPEN:
            if ok:
                self.key += 'x'
            self.assertTrue(self.model.finish(token,authorizations=(
                Grant(token,q.before,site,self.key,ok),)))
        else:
            self.assertTrue(self.model.finish(token,ordinary=(
                Result(token,self.key,status,False),None,10)))
        self.note = Note(token,q.before,self.key,self.t+1,self.t+1,ok)
        return value

    def test_revision_requires_site_and_prior_q1(self):
        for v,site,out in ((2,0,4),(1,0,1),(2,1,1)):
            self.setUp()
            self.send(CATALOG,v,401)
            self.send(CATALOG,1,401)
            self.assertEqual(self.send(OPEN,1,401,site),out)

    def test_invalid_prior(self):
        for edit in (lambda n:None,lambda n:n._replace(returned=100),
                     lambda n:n._replace(ok=True),lambda n:n._replace(before='v')):
            self.setUp()
            self.send(CATALOG,2,401)
            self.send(CATALOG,1,401)
            self.assertEqual(self.send(OPEN,1,200,edit=edit),1)

    def test_open_result_is_late(self):
        self.assertEqual(self.send(OPEN,4,401),4)
        self.assertEqual(self.send(OPEN,5,200),4)
        self.assertEqual(self.send(CATALOG,11,200),8)
        self.assertEqual(self.send(CATALOG,11,401),8)
        self.assertEqual(self.send(CATALOG,11,200),11)

    def test_only_matching_transfer(self):
        for sub,site,out in (('J',0,32),('H',0,35),('J',1,35)):
            self.setUp()
            self.send(FORWARD,16,200,sub=sub)
            self.assertEqual(self.send(READ_REMOTE,35,200,site),out)

    def test_contradiction_or_reset(self):
        for mask,notice in ((1,None),(63,None),(11,(1,2))):
            self.setUp()
            self.send(CATALOG,8,200)
            self.assertEqual(self.send(CATALOG,mask,200,notice=notice),mask)

    def test_wrong_finish(self):
        self.assertFalse(self.model.finish('unknown'))
        self.assertTrue(self.model.disabled)
        self.assertEqual(self.model.issue(None),63)

    def test_new_attempt(self):
        self.send(CATALOG,8,200)
        self.model = Chain(Fake())
        self.assertEqual(self.send(CATALOG,11,200),11)
