import unittest

from phase_request_arrival import Call, Result
from phase_request_first_access import FirstAccess
from phase_request_handler_history import CATALOG, OPEN


class FirstAccessTest(unittest.TestCase):
    def events(self):
        return [(1,Call('x','a','GET',2,CATALOG),(),None,None,()),
                (2,Call('y','a','POST',2,OPEN),(),None,None,())]

    def test_only_widen_on_either_hypothesis(self):
        first,second = self.events()
        for mask in range(1,64):
            m = FirstAccess()
            self.assertEqual(m.issue(first,63,restored=False),63)
            m.close((Result('x','a',401,False),None,25))
            self.assertEqual(m.issue(second,mask,restored=True),mask|5)
            self.assertFalse(m.open)

    def test_other_service_or_key_or_time(self):
        first,second = self.events()
        t,q,s,n,c,b = second
        for e in [(1,q,s,n,c,b),(2,q,s,(0,1),c,b),(2,q,s,n,(2,0,1),b),
                  (2,q._replace(before='other'),s,n,c,b),
                  (2,q._replace(service=3),s,n,c,b)]:
            m = FirstAccess()
            m.issue(first,63,restored=False)
            m.close((Result('x','a',401,False),None,25))
            self.assertEqual(m.issue(e,1,restored=True),1)
            self.assertFalse(m.open)

    def test_no_server_evidence(self):
        first,second = self.events()
        for r in [None,Result('x','a',200,False),Result('x','a',409,False),
                  Result('x','b',401,False),Result('z','a',401,False)]:
            m = FirstAccess()
            m.issue(first,63,restored=False)
            m.close(None if r is None else (r,None,25))
            self.assertEqual(m.issue(second,1,restored=True),1)

    def test_no_recovery(self):
        first,second = self.events()
        m = FirstAccess()
        m.issue(first,63,restored=False)
        m.close((Result('x','a',401,False),None,25))
        self.assertEqual(m.issue(second,4,restored=False),4)
