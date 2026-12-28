from unittest import TestCase
from phase_request_owner_mailbox import OwnerMailbox
from phase_request_owner_relation import OwnerVersion, PRESENT, ABSENT, UNKNOWN
from phase_request_demand_assignment import Book, Demand, Request


class TestMailbox(TestCase):
    def setUp(self):
        self.scope = key = ('s','t','epoch','o','version','actor')
        b = Book(key,7,1,55,True,(Demand('a',(1,),1,45),))
        q = Request(key,7,1,'r',1,12,13)
        self.owner = OwnerVersion(key,7,'r',1,18,50,True,PRESENT)
        self.box = OwnerMailbox(b,key,7,q,(),13,16)

    def state(self,t=21,rev=7,token='r'):
        return self.box.diagnostic(self.scope,rev,token,t)

    def test_receive(self):
        self.assertEqual(self.state(17),(UNKNOWN,'compatible',16))
        self.assertTrue(self.box.observe(self.owner,18))
        self.assertEqual(self.state(),(PRESENT,'compatible',17))

    def test_stale(self):
        self.box.observe(self.owner,18)
        for args in (dict(revision=6), dict(scope=self.scope[::-1]), dict(operation='sibling')):
            self.assertFalse(self.box.observe(self.owner._replace(**args,received=19),19))
        self.assertEqual(self.state().owner,PRESENT)
        self.assertEqual(self.state(rev=8).owner,UNKNOWN)
        self.assertEqual(self.state(token='x').owner,UNKNOWN)

    def test_conflict(self):
        self.box.observe(self.owner,18)
        self.assertFalse(self.box.observe(self.owner._replace(received=20,status=ABSENT),20))
        self.assertFalse(self.box.observe(self.owner._replace(received=21),21))
        self.assertEqual(self.state(),(UNKNOWN,UNKNOWN,16))

    def test_expiry(self):
        self.box.observe(self.owner,18)
        self.assertEqual(self.state(44).owner,PRESENT)
        self.assertEqual(self.state(45).owner,UNKNOWN)

    def test_absence_does_not_determine_phase(self):
        self.box.observe(self.owner._replace(status=ABSENT),18)
        self.assertEqual(self.state(),(ABSENT,'compatible',16))

    def test_time_cut(self):
        self.box.observe(self.owner._replace(until=31),18)
        self.assertEqual(self.state(17).owner,UNKNOWN)
        self.assertEqual(self.state(30).owner,PRESENT)
        self.assertEqual(self.state(31).owner,UNKNOWN)

    def test_lost(self):
        self.assertFalse(self.box.observe(None,19))
        self.assertEqual(self.state(),(UNKNOWN,'compatible',16))
        self.assertFalse(self.box.observe(self.owner,19))
        self.assertEqual(self.state().owner,UNKNOWN)
