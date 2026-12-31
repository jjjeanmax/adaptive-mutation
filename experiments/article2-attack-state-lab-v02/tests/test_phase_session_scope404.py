import unittest

from phase_login_origins import ACCESS, BOTH, ROUTINE
from phase_session_scope404 import Notice, direct, candidate, conditional_action


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.scope=object()
        self.a=Notice(self.scope,object(),0,1,ACCESS,8,9)
        self.b=Notice(self.scope,object(),5,6,ROUTINE)

    def test_direct_is_local(self):
        self.assertTrue(direct("1","1",True))
        for bad in (None,"",0,"0","  ",True):
            self.assertFalse(direct(bad,bad,True))
        self.assertFalse(direct("1","1",False))
        self.assertFalse(direct("1","2",True))

    def test_foreign_scope(self):
        self.assertIsNone(candidate(object(),2,3,[self.a]))
        self.assertIsNone(candidate(None,2,3,[self.a._replace(scope=None)]))

    def test_no_tie_break(self):
        self.assertIsNone(candidate(self.scope,1,1,[self.a]))
        self.assertIsNone(candidate(self.scope,8,11,[self.a,self.b]))
        self.assertIsNone(candidate(self.scope,8,11,[self.b,self.a]))

    def test_end_must_be_available(self):
        self.assertIsNone(candidate(self.scope,9,9,[self.a,self.b]))
        self.assertEqual(candidate(self.scope,9,10,[self.a,self.b]),self.b)
        self.assertIsNone(candidate(self.scope,9,11,[self.a._replace(end_received=None),self.b]))

    def test_old_start_and_redaction(self):
        self.assertIs(candidate(self.scope,3,12,[self.a,self.b]).session,self.a.session)
        self.assertIsNone(candidate(self.scope,2,3,[self.a]).end)
        self.assertIsNone(candidate(self.scope,2,13,[self.a]).end_received)

    def test_duplicate_handle(self):
        self.assertIsNone(candidate(self.scope,10,12,[self.a,self.b._replace(session=self.a.session)]))

    def test_invalid_time(self):
        for start,end in ((4,3),(-1,6),(True,9),(3,3.0)):
            self.assertIsNone(candidate(self.scope,start,end,[self.a]))
        self.assertIsNone(candidate(self.scope,2,5,[self.a._replace(end=0,end_received=0,opened=1)]))

    def test_missing_open_counterexample(self):
        self.assertIsNone(candidate(self.scope,6,7,[self.a,self.b]))
        self.assertIs(candidate(self.scope,6,7,[self.a]).session,self.a.session)

    def test_conditional_only(self):
        for mask in (8,32):
            self.assertEqual(conditional_action('3','3',True,self.a,mask),mask)
            for n in (self.b,None,self.a._replace(hypothesis=BOTH)):
                self.assertEqual(conditional_action('3','3',True,n,mask),40)
            self.assertEqual(conditional_action('3','4',True,self.a,mask),40)
        self.assertEqual(conditional_action('3','3',True,self.a,4),40)
