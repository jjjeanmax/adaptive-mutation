import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN
from phase_request_outcome_history import Note
from phase_request_initial_use import InitialUse


class Initial(unittest.TestCase):
    def setUp(self):
        self.a = Call('a','s','GET',1,DESCRIBE)
        self.b = Call('b','s','GET',2,CATALOG)
        self.c = Call('c','s','POST',2,OPEN)
        self.gate = (0,'a',1,False)
        self.seen = Seen('b','s',4)
        self.note = Note('b','s','s',3,4,True)

    def start(self,mode,status=200,first=None):
        m = InitialUse(mode)
        call = first or self.a
        self.assertFalse(m.accept(1,call,None,(),(),None,None))
        m.close(1,call,Result('a','s',status,False),None,False)
        return m

    def later(self,mode='matched',status=200):
        m = self.start(mode,409)
        self.assertFalse(m.accept(2,self.b,self.gate,(),(),None,None))
        m.close(2,self.b,Result('b','s',status,False),None,False)
        return m

    def test_server_return_requires_explicit_mode_and_initial_description(self):
        for mode,code,kind,goal in [('positive',200,DESCRIBE,False),
                    ('returned',200,DESCRIBE,True),('matched',200,DESCRIBE,False),
                    ('both',200,DESCRIBE,True),('returned',401,DESCRIBE,False),
                    ('returned',200,CATALOG,False)]:
            m = self.start(mode,code,self.a._replace(kind=kind))
            self.assertIs(m.accept(3,self.b,self.gate,(),(),None,None),goal)

    def test_no_secondary_reused_after_conflict(self):
        for a,b in [(self.seen._replace(token='a'),self.note),
                    (self.seen,self.note._replace(returned=1)),
                    (self.seen,self.note._replace(before='other')),
                    (self.seen,self.note._replace(ok=False)),
                    (self.seen,self.note._replace(received=3))]:
            m = self.later()
            self.assertFalse(m.accept(5,self.c,self.gate,(a,),(b,),None,None))
            self.assertFalse(m.open)

    def test_only_same_earlier_matched_operation(self):
        for code in (200,401,404,409):
            for mode in ('matched','positive','returned','both'):
                m = self.later(mode,code)
                ok = m.accept(5,self.c,self.gate,(self.seen,),
                              (self.note._replace(ok=code==200),),None,None)
                self.assertEqual(ok,mode in ('matched','both') or
                                 (mode=='positive' and code==200))
                self.assertFalse(m.open)

    def test_no_future_and_no_multiple_confirmation(self):
        for t,n in [(4,1),(3,1),(5,2),(2,0)]:
            m = self.later()
            self.assertFalse(m.accept(t,self.c,self.gate,(self.seen,)*n,
                                      (self.note,)*n,None,None))
            self.assertFalse(m.open)

    def test_no_reentry(self):
        for t,q,gate,notice,change in [
                (1,self.b,self.gate,None,None),(2,self.a,self.gate,None,None),
                (2,self.b,(0,'a',1,True),None,None),
                (2,self.b,(0,'z',1,False),None,None),
                (2,self.b,(0,'a',2,False),None,None),
                (2,self.b._replace(before='foreign'),self.gate,None,None),
                (2,self.b,self.gate,(0,1),None),(2,self.b,self.gate,None,(0,0,1))]:
            m = self.start('both')
            self.assertFalse(m.accept(t,q,gate,(),(),notice,change))
            self.assertFalse(m.open)

    def test_ordinary_only(self):
        for result,bit,access in [(Result('a','s',200,False),True,True),
                    (Result('a','s',200,True),None,False),
                    (Result('a','other',200,False),None,False),
                    (Result('x','s',200,False),None,False)]:
            m = InitialUse('both')
            m.close(1,self.a,result,bit,access)
            self.assertFalse(m.open)
        with self.assertRaises(ValueError):
            InitialUse('default')
