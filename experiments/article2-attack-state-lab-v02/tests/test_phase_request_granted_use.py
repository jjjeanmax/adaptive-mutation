import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN, UNMAPPED
from phase_request_outcome_history import Note
from phase_request_granted_use import observed, record_read


class GrantedUse(unittest.TestCase):
    def setUp(self):
        self.q = Call('read','new','GET',1,DESCRIBE)
        self.r = Result('read','new',200,False)
        self.s = Seen('read','new',13)
        self.n = Note('read','new','new',12,13,True)
        self.next = Call('next','new','POST',0,OPEN)

    def test_service_use_before_another_kind(self):
        for kind in (CATALOG,DESCRIBE):
            prev = record_read([(self.q._replace(kind=kind),self.r,None,None,False)],11)
            self.assertTrue(observed(prev,10,1,14,self.next,(self.s,),(self.n,)))
            for service,at,n in ((0,14,self.n),(1,13,self.n),
                                 (1,14,self.n._replace(ok=False)),
                                 (1,14,self.n._replace(received=10)),
                                 (1,14,self.n._replace(before='other'))):
                self.assertFalse(observed(prev,10,service,at,self.next,(self.s,),(n,)))

    def test_weak_observation(self):
        for kind,status in ((CATALOG,401),(DESCRIBE,404),(UNMAPPED,200)):
            g = (self.q._replace(kind=kind),self.r._replace(status=status),None,None,False)
            self.assertIsNone(record_read([g],11))
        item = self.q,self.r,None,None,False
        self.assertIsNone(record_read([item,item],11))

    def test_stale_or_repeated(self):
        for current in (self.q,self.next._replace(before='earlier')):
            self.assertFalse(observed((11,self.q),10,1,14,current,(self.s,),(self.n,)))
        self.assertFalse(observed((11,self.q),11,1,14,self.next,(self.s,),(self.n,)))
        self.assertFalse(observed((11,self.q),10,1,14,self.next,(),()))
