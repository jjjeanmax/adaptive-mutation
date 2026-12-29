import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG
from phase_request_next_read import observed, record_read
from phase_request_outcome_history import Note


class TestNextRead(unittest.TestCase):
    def setUp(self):
        self.call = Call('x','a','GET',1,CATALOG)
        self.now = self.call._replace(token='y')
        self.reply = Result('x','a',200,False)
        self.step = self.call,self.reply,None,None,False
        self.read = record_read([self.step],7)
        self.s = Seen('x','a',10)
        self.n = Note('x','a','a',8,10,True)

    def test_only_closed_read(self):
        self.assertEqual(self.read,(7,self.call))
        self.assertIsNone(record_read([self.step]*2,7))
        for bad in (dict(token='y'),dict(after='c'),dict(status=401),dict(joined=True)):
            row = self.call,self.reply._replace(**bad),None,None,False
            self.assertIsNone(record_read([row],7))
        self.assertIsNone(record_read([(*self.step[:4],True)],7))

    def test_clock_and_alias(self):
        def check(call,origin=3,at=11):
            return observed(self.read,origin,at,call,(self.s,),(self.n,))
        self.assertTrue(check(self.now))
        for bad in (dict(token='x'),dict(before='b'),dict(service=2),dict(method='POST'),dict(kind=0)):
            self.assertFalse(check(self.now._replace(**bad)))
        self.assertFalse(check(self.now,origin=7))
        self.assertFalse(check(self.now,at=10))

    def test_strict_witness(self):
        def check(seen,notes):
            return observed(self.read,3,11,self.now,seen,notes)
        for bad in (dict(token='a'),dict(before='x'),dict(after='b'),dict(ok=False),
                    dict(returned=6),dict(returned=11),dict(received=9)):
            self.assertFalse(check((self.s,),(self.n._replace(**bad),)))
        for n in (0,2):
            self.assertFalse(check((self.s,)*n,(self.n,)*n))
        self.assertFalse(check((self.s._replace(token='y'),),(self.n,)))
