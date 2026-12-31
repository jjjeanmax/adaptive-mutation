from dataclasses import replace
import unittest
from phase_parallel_context import (Change, Registration, Execution, Finish,
                                    PriorPatterns, inspect)

CTX=Change(7,8,2,'change','request','revision')
MAIN=Registration(1,'verify',CTX,10)
PEER=Registration(2,'cleanup',CTX,12)
JOB=Execution(7,1,1,13)
OTHER=Execution(7,2,1,14)


class ParallelTests(unittest.TestCase):
    def view(self,peer=PEER,at=40,records=(),mask=8,margin=0):
        return inspect(JOB,mask,at,[MAIN,peer],records,margin=margin)

    def test_sibling_cannot_end_target(self):
        for mask in range(1,64):
            e,done=self.view(records=[Finish(OTHER,20,True)],mask=mask)
            self.assertEqual(e.local_status,'unknown')
            self.assertEqual(e.remaining,mask)
            self.assertEqual(e.exact,{2})
            self.assertEqual(done,{OTHER})

    def test_job_attempt_repository_required(self):
        for k in ('repository','job','run','attempt'):
            e,_=self.view(records=[Finish(replace(JOB,**{k:99}),25,True)])
            self.assertEqual(e.remaining,8)
        e,_=self.view(records=[Finish(JOB,26,False)])
        self.assertEqual(e.remaining,63)
        self.assertEqual(e.local_status,'completed')

    def test_one_missing_field_is_unknown(self):
        for name in ('source','actor','event','branch','revision'):
            e,_=self.view(replace(PEER,change=replace(CTX,**{name:None})))
            self.assertEqual((e.exact,e.uncertain),(set(),1))
        e,_=self.view(replace(PEER,change=replace(CTX,actor=5,branch=None)))
        self.assertEqual((e.exact,e.uncertain),(set(),0))
        self.assertEqual(e.by_version,{2})
        self.assertFalse(e.by_initiator)

    def test_before_strict_margin(self):
        e,done=self.view(at=16,margin=2,records=[Finish(OTHER,15,True)])
        self.assertFalse(e.exact or done)
        e,done=self.view(at=19,margin=2,records=[Finish(OTHER,15,True),Finish(JOB,15,True)])
        self.assertEqual(e.exact,{2})
        self.assertFalse(done)
        self.assertEqual(e.remaining,8)
        e,done=self.view(at=20,margin=2,records=[Finish(OTHER,15,True),Finish(JOB,15,True)])
        self.assertEqual(done,{OTHER})
        self.assertEqual(e.remaining,63)
        with self.assertRaises(ValueError):
            self.view(at=10)

    def test_duplicates_and_errors(self):
        with self.assertRaises(ValueError):
            self.view(replace(PEER,run=1))
        with self.assertRaises(ValueError):
            self.view(records=[Finish(OTHER,22,True),Finish(OTHER,22,False)])
        self.assertFalse(self.view(records=[Finish(OTHER,22,False)])[1])
        self.assertFalse(self.view(records=[Finish(replace(OTHER,attempt=2),22,True)])[1])
        self.assertFalse(self.view(replace(PEER,workflow=MAIN.workflow))[0].exact)
        self.assertFalse(self.view(replace(PEER,change=replace(CTX,target=8)))[0].exact)
        with self.assertRaises(ValueError):
            Execution(True,1,1,1)

    def test_no_parallel_peeking(self):
        h=PriorPatterns()
        a=(7,'verify',frozenset(['check']))
        b=(7,'verify',frozenset(['check','clean']))
        self.assertEqual(h.batch(1,[a,a]),(None,None))
        self.assertEqual(h.batch(2,[b,b,a]),(True,True,False))
        self.assertEqual(h.batch(3,[(7,'verify',None)]),(None,))
        self.assertEqual(h.batch(4,[(7,'verify',frozenset()),b]),(None,False))
        with self.assertRaises(ValueError):
            h.batch(4,[b])
        self.assertEqual(h.batch(5,[(9,'verify',a[2])]),(None,))

    def test_noninterference(self):
        e,done=self.view(records=[Finish(OTHER,20,True)])
        more=[Finish(OTHER,20,True),Finish(OTHER,99,False),Finish(JOB,40,True)]
        self.assertEqual((e,done),self.view(records=more))
        self.assertEqual((e,done),inspect(JOB,8,40,[MAIN,PEER,replace(PEER,arrived=60)],more))
